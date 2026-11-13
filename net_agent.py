"""net_agent: 導入した機器で動いているものを集め、同じセグメントの net_view へ報告する。

- 標準ライブラリのみ。Windows / Linux（Ubuntu）/ macOS / Docker に対応（Python 3.8 以降）。
- 送る相手は、同じセグメントへの問い合わせ（UDP ブロードキャスト）で見つける。宛先の設定は要らない。
- 探索も接続もしない。この機器が自分で集めた情報を、見つけた net_view へ1回送るだけ。

使い方:
    python net_agent.py            集めて報告する（普段はこれを定期実行する）
    python net_agent.py --print    集めた内容を表示するだけ（送らない）
    python net_agent.py --monitor 192.0.2.10   問い合わせを使わず、宛先を指定する
    python net_agent.py --install  30分ごとの定期実行を登録する（Windows: タスクスケジューラ / Linux: systemd / macOS: launchd）
"""
import json
import os
import re
import socket
import subprocess
import sys
import threading
import time

PORT = 47654
# 配布物を作るとき、tools/package_agents.py がこの値をコミットの版（短い ID、未コミットの変更があれば +dirty）に置き換える。
# 報告に載り、画面で、どの版が動いているかを確認できる
AGENT_VERSION = "dev"
DISCOVER = b"NETVIEW?1"
REPLY = b"NETVIEW!1"
MAX_ITEMS = 300
TASK_NAME = "net_agent"
IS_WINDOWS = sys.platform.startswith("win")
IS_MAC = sys.platform == "darwin"
OS_NAME = "windows" if IS_WINDOWS else "macos" if IS_MAC else "linux"


# ---- コマンド実行 ----------------------------------------------------------
def run(cmd, timeout=40, merge=False):
    """(終了コード, 出力)。実行できないときは (None, 理由)。merge: バージョン表示を標準エラーに出すコマンド用に、両方を返す。"""
    kw = {}
    if IS_WINDOWS:
        kw["creationflags"] = 0x08000000   # CREATE_NO_WINDOW
    try:
        p = subprocess.run(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,   # 標準入力の無い実行（定期実行）でも動くよう、空を明示する
                           timeout=timeout, **kw)
    except (OSError, subprocess.SubprocessError) as e:
        return None, str(e)
    if p.returncode == 0:
        return 0, _decode(p.stdout + (p.stderr if merge else b""))
    return p.returncode, _decode(p.stderr or p.stdout)


def _decode(b):
    for enc in ("utf-8", "cp932"):
        try:
            return b.decode(enc)
        except UnicodeDecodeError:
            continue
    return b.decode("utf-8", "replace")


# ---- 解析（純粋な関数。コマンドの出力例でテストする） ----------------------------
WIN_SYSTEM_PATHS = ("\\windows defender\\", "\\windowsapps\\", "\\microsoft\\edgeupdate\\", "\\microsoft shared\\")
APT_LIBRARY = re.compile(
    r"^(lib|python3[-.]|fonts-|language-pack|linux-|gnome-|ibus-|xserver-|grub-|shim-|m17n|ubuntu-)"
    r"|(-dev|-data|-doc|-docs|-common|-dbg)$"
    r"|^(base-files|bash|bsdutils|coreutils|dash|diffutils|efibootmgr|efivar|findutils|grep|gzip|hostname|init"
    r"|login|ncurses-base|ncurses-bin|util-linux|sed|tar|mount)$", re.I)
WIN_NOISE_TASKS = ("googleupdate", "microsoftedgeupdate", "onedrive", "adobe acrobat update",
                   "platformexperiencehelper")
# Linux の OS 標準サービス。名前が短く紛れやすいものは完全一致、系統で分かるものは前方一致で外す。
LINUX_SERVICE_NAMES = frozenset((
    "cron", "dbus", "gdm", "gdm3", "polkit", "rsyslog", "snapd", "apparmor", "irqbalance", "multipathd",
    "udisks2", "thermald", "upower", "bluetooth", "colord", "avahi-daemon", "accounts-daemon",
    "networkd-dispatcher", "unattended-upgrades", "packagekit", "fwupd", "wpa_supplicant", "networkmanager",
    "modemmanager", "rtkit-daemon", "switcheroo-control", "power-profiles-daemon", "open-vm-tools", "vgauth",
    "qemu-guest-agent", "lvm2-monitor", "atd"))
LINUX_SERVICE_PREFIXES = ("systemd-", "getty@", "serial-getty@", "user@", "user-runtime-dir@", "snapd.",
                          "fwupd-", "lvm2-", "dbus-", "ssh@")
LINUX_TIMER_PREFIXES = (
    "apt-daily", "dpkg-db-backup", "e2scrub", "fstrim", "logrotate", "man-db", "motd-news", "systemd-",
    "update-notifier", "ua-timer", "snapd", "fwupd", "sysstat", "apport", "anacron", "mdcheck", "mdmonitor",
    "plocate", "esm-cache", "ubuntu-advantage", "phpsessionclean",
)
LINUX_CRON_FILES = ("e2scrub_all", "popularity-contest", "sysstat", "mdadm", ".placeholder", "0anacron")
LINUX_CRON_SCRIPTS = ("0anacron", ".placeholder", "apt-compat", "dpkg", "logrotate", "man-db", "mdadm",
                      "sysstat", "popularity-contest", "bsdmainutils", "cracklib-runtime", "google-chrome")
TRIGGER_LABELS = {"Daily": "毎日", "Weekly": "毎週", "Monthly": "毎月", "Time": "1回", "Logon": "ログオン時",
                  "Boot": "起動時", "Idle": "アイドル時", "Event": "イベント発生時", "Registration": "登録時",
                  "SessionStateChange": "セッション変更時"}
_CLEAN = re.compile("[\x00-\x1f\x7f-\x9f  ‪-‮⁦-⁩﻿]")


def clean(text):
    """制御文字・BOM・向きを変える文字を取り除く（画面で見出しを偽装されないように）。"""
    return _CLEAN.sub("", text) if isinstance(text, str) else text


def clean_all(value):
    """報告の中の全部の文字列を clean する。"""
    if isinstance(value, str):
        return clean(value)
    if isinstance(value, list):
        return [clean_all(v) for v in value]
    if isinstance(value, dict):
        return {k: clean_all(v) for k, v in value.items()}
    return value


def _say(text):
    """標準出力があれば出す（コンソールの無い実行では何もしない）。"""
    if sys.stdout is not None:
        print(text, flush=True)   # 常駐ではパイプ（systemd のログ）に出るので、溜めずにすぐ出す


def is_system_service_path(path, windir=None):
    """Windows の標準サービス（OS が持つもの）か。実行ファイルの場所で見分ける。"""
    if not path:
        return True   # ドライバなど実行ファイルの無いもの
    low = path.strip().strip('"').lower()
    windir = (windir or os.environ.get("SystemRoot", "C:\\Windows")).lower().rstrip("\\") + "\\"
    return low.startswith(windir) or any(p in low for p in WIN_SYSTEM_PATHS)


def parse_win_services(text, windir=None):
    items = _json_list(text)
    out = []
    for s in items:
        path = s.get("PathName") or ""
        if is_system_service_path(path, windir):
            continue
        running = str(s.get("State", "")).lower() == "running"
        if not running and str(s.get("StartMode", "")).lower() != "auto":
            continue   # 停止していて自動起動でもないものは、通常の姿なので載せない
        out.append({"name": s.get("Name", ""), "display": s.get("DisplayName", ""),
                    "state": "running" if running else "stopped", "path": path})
    return sorted(out, key=lambda x: x["name"].lower())[:MAX_ITEMS]


WIN_RESULT_RUNNING = 0x41301
WIN_RESULT_NEVER = 0x41303
WIN_RESULT_REFUSED = 0x800710E0   # 「管理者または操作者が要求を拒否しました」。多重起動を無視する設定のとき、2つ目の起動で出る
WIN_PERIOD_DAYS = {"Daily": 1, "Weekly": 7, "Monthly": 31}   # 実行の間隔が決まっている種類（「N日ごと」は :N で掛ける）
OVERDUE_GRACE = 3 * 3600   # 予定の間隔にこれだけの余裕を足して、それでも動いていなければ「予定どおりでない」


def _epoch(v):
    """エポック秒の数値を文字列に（0・None・負は「無し」で空文字）。"""
    try:
        v = int(v)
    except (TypeError, ValueError):
        return ""
    return str(v) if v > 0 else ""


def win_result(code):
    """タスクスケジューラの最終結果コード → (結果, 補足)。結果は ok / fail / running / never / unknown。"""
    try:
        code = int(code) & 0xFFFFFFFF
    except (TypeError, ValueError):
        return "unknown", ""
    if code == 0:
        return "ok", ""
    if code == WIN_RESULT_RUNNING:
        return "running", ""
    if code == WIN_RESULT_NEVER:
        return "never", ""
    if code == WIN_RESULT_REFUSED:   # 動いている最中に再起動を求められて断った（常駐の見張りの正常な動き）
        return "running", ""
    if 0x41300 <= code <= 0x4131F:   # SCHED_S_*（成功側の情報コード。失敗ではない）
        return "unknown", "0x%X" % code
    return "fail", "0x%X" % code


def win_period(sched):
    """Sched（例 "Daily:2,Logon"）から、実行の間隔（秒）。間隔の決まらないもの（ログオン時など）は None。"""
    best = None
    for part in str(sched).split(","):
        kind, _, n = part.strip().partition(":")
        if kind not in WIN_PERIOD_DAYS:
            continue
        sec = WIN_PERIOD_DAYS[kind] * (int(n) if n.isdigit() and int(n) > 0 else 1) * 86400
        best = sec if best is None else min(best, sec)
    return best


def parse_win_tasks(text, now=None):
    now = time.time() if now is None else now
    out = []
    for t in _json_list(text):
        name = t.get("Name", "")
        if any(n in name.lower() for n in WIN_NOISE_TASKS):
            continue
        kinds = [TRIGGER_LABELS.get(k.strip().partition(":")[0], k.strip().partition(":")[0])
                 for k in str(t.get("Sched", "")).split(",") if k.strip().partition(":")[0]]
        state = str(t.get("State", ""))
        last, nxt = _epoch(t.get("Last")), _epoch(t.get("Next"))
        result, detail = win_result(t["Result"]) if t.get("Result") is not None else ("unknown", "")
        if result == "never":
            last = ""
        period = win_period(t.get("Sched", ""))
        enabled = state.lower() != "disabled"
        overdue = bool(enabled and period and last and now - int(last) > period + OVERDUE_GRACE)
        out.append({"name": name, "source": "タスクスケジューラ", "state": state,
                    "schedule": "・".join(kinds), "command": t.get("Cmd", ""),
                    "last_run": last, "next_run": nxt, "result": result, "detail": detail,
                    "overdue": "1" if overdue else ""})
    return sorted(out, key=lambda x: x["name"].lower())[:MAX_ITEMS]


def parse_systemctl_services(text):
    """`systemctl list-units --type=service --no-legend --plain` の出力。"""
    out = []
    for line in text.splitlines():
        parts = line.split(None, 4)
        if len(parts) < 4 or not parts[0].endswith(".service"):
            continue
        name = parts[0][: -len(".service")]
        low = name.lower()
        if low in LINUX_SERVICE_NAMES or low.startswith(LINUX_SERVICE_PREFIXES):
            continue
        sub = parts[3]
        # 動作中のほかに、失敗したもの・再起動を繰り返しているものも載せる（障害の手掛かりになる）
        state = {"running": "running", "failed": "failed", "auto-restart": "restarting"}.get(sub)
        if state is None:
            continue
        out.append({"name": name, "display": parts[4].strip() if len(parts) > 4 else "", "state": state,
                    "path": ""})
    return sorted(out, key=lambda x: x["name"].lower())[:MAX_ITEMS]


def parse_systemctl_timers(text):
    """`systemctl list-timers --all --no-legend --plain` の出力。最後の2列が「タイマー」「起動するサービス」。"""
    out = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 2 or not parts[-2].endswith(".timer"):
            continue
        unit = parts[-2][: -len(".timer")]
        if unit.lower().startswith(LINUX_TIMER_PREFIXES):
            continue
        # 次の実行予定が無い（n/a）タイマーは、止まっている
        out.append({"name": unit, "source": "systemd タイマー", "state": "Disabled" if parts[0] in ("n/a", "-") else "",
                    "schedule": "", "command": parts[-1]})
    return out[:MAX_ITEMS]


def parse_show(text):
    """`systemctl show` の「キー=値」の出力を辞書に。"""
    out = {}
    for line in text.splitlines():
        k, sep, v = line.partition("=")
        if sep:
            out[k.strip()] = v.strip()
    return out


def _systemd_time(value):
    """"Thu 2026-10-29 20:40:02 JST" のような時刻をエポック秒に（無い・読めないときは 0）。この機器のローカル時刻として読む。"""
    m = re.search(r"(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)", value or "")
    if not m:
        return 0
    try:
        return int(time.mktime(time.strptime(m.group(1), "%Y-%m-%d %H:%M:%S")))
    except (ValueError, OverflowError):
        return 0


def apply_timer_status(task, timer_show, service_show, now=None):
    """タイマーの最終実行・次回予定・結果を、定期処理の項目に書き足す。"""
    now = time.time() if now is None else now
    last, nxt = _systemd_time(timer_show.get("LastTriggerUSec")), _systemd_time(timer_show.get("NextElapseUSecRealtime"))
    if not nxt:   # 起動からの経過で動くタイマーは、次の予定が別の項目に入る
        nxt = _systemd_time(timer_show.get("NextElapseUSecMonotonic"))
    res = service_show.get("Result", "")
    status = service_show.get("ExecMainStatus", "")
    if service_show.get("ActiveState") in ("activating", "active"):
        result, detail = "running", ""
    elif res == "success":
        result, detail = "ok", ""
    elif res:
        result, detail = "fail", "%s%s" % (res, " (終了コード %s)" % status if status not in ("", "0") else "")
    else:
        result, detail = "unknown", ""
    if not last:
        result, detail = "never", ""
    if timer_show.get("ActiveState") not in (None, "", "active"):
        task["state"] = "Disabled"   # 止まっているタイマー（一覧の表示だけでは分からないことがある）
    enabled = task["state"].lower() != "disabled"
    # 次の予定が過ぎているのに動いていない（15分以上）ものは、予定どおりでない
    overdue = bool(enabled and nxt and now - nxt > 900)
    task.update({"last_run": _epoch(last), "next_run": _epoch(nxt), "result": result, "detail": detail,
                 "overdue": "1" if overdue else ""})
    return task


CRON_ALIASES = {"@hourly": "0 * * * *", "@daily": "0 0 * * *", "@midnight": "0 0 * * *",
                "@weekly": "0 0 * * 0", "@monthly": "0 0 1 * *", "@yearly": "0 0 1 1 *", "@annually": "0 0 1 1 *"}
CRON_LOOKBACK = 7 * 86400   # 予定の直近の時刻を探す範囲（これより間隔の長いものは判定しない）
CRON_GRACE = 600            # 予定の時刻からこれだけは、まだ実行されていなくても待つ


def _cron_field(spec, lo, hi):
    """cron の1欄を、許す値の集合に。読めなければ None。"""
    values = set()
    for part in spec.split(","):
        rng, _, step = part.partition("/")
        if step and not step.isdigit():
            return None
        step = int(step) if step else 1
        if step <= 0:
            return None
        if rng == "*":
            a, b = lo, hi
        elif re.fullmatch(r"\d+", rng):
            a = b = int(rng)
            if step > 1:
                b = hi   # "5/10" は5から10おき
        elif re.fullmatch(r"\d+-\d+", rng):
            a, b = (int(x) for x in rng.split("-"))
        else:
            return None   # 名前（mon, jan）などは判定しない
        if a < lo or b > hi or a > b:
            return None
        values.update(range(a, b + 1, step))
    return values


def cron_last_expected(sched, now):
    """cron の予定のうち、直近（grace を引いた時点より前）の時刻をエポック秒で。決められなければ None。"""
    sched = CRON_ALIASES.get(sched.strip().lower(), sched.strip())
    fields = sched.split()
    if len(fields) != 5:
        return None
    mi, ho, dom, mon, dow = (_cron_field(f, lo, hi) for f, (lo, hi) in zip(
        fields, ((0, 59), (0, 23), (1, 31), (1, 12), (0, 7))))
    if None in (mi, ho, dom, mon, dow):
        return None
    dow = {d % 7 for d in dow}
    dom_any, dow_any = fields[2] == "*", fields[4] == "*"
    t = int(now - CRON_GRACE) // 60 * 60
    for _ in range(CRON_LOOKBACK // 60):
        tm = time.localtime(t)
        by_dom, by_dow = tm.tm_mday in dom, (tm.tm_wday + 1) % 7 in dow   # tm_wday は月曜が0、cron は日曜が0
        if dom_any and dow_any:
            day_ok = True
        elif dom_any:
            day_ok = by_dow
        elif dow_any:
            day_ok = by_dom
        else:
            day_ok = by_dom or by_dow   # 日と曜日を両方指定したときは、どちらかに合えばよい
        if tm.tm_min in mi and tm.tm_hour in ho and tm.tm_mon in mon and day_ok:
            return t
        t -= 60
    return None


def parse_cron_log(text):
    """`journalctl -t CRON -o short-unix` の出力 → {コマンド: 最後に実行された時刻, "":最も古い記録の時刻}。"""
    runs, oldest = {}, None
    for line in text.splitlines():
        m = re.match(r"^(\d+(?:\.\d+)?)\s+\S+\s+\S*CRON\S*:\s+\(([^)]*)\)\s+CMD\s+\((.*)\)\s*$", line, re.I)
        if not m:
            continue
        ts = float(m.group(1))
        cmd = m.group(3).strip()
        runs[cmd] = max(ts, runs.get(cmd, 0))
        oldest = ts if oldest is None else min(oldest, ts)
    return runs, oldest


def apply_cron_status(task, runs, oldest, now=None):
    """cron の項目に、ログから分かる最終実行と、予定どおりに動いたかを書き足す。ログが読めなければ「不明」。"""
    now = time.time() if now is None else now
    task.update({"last_run": "", "next_run": "", "result": "unknown", "detail": "", "overdue": ""})
    if not runs:
        task["detail"] = "実行の記録（cron のログ）を読めません"
        return task
    cmd = task["command"].strip()
    last = runs.get(cmd) or max((v for k, v in runs.items() if cmd.startswith(k) or k.startswith(cmd)), default=None)
    expected = cron_last_expected(task["schedule"], now)
    if last:
        task["last_run"] = _epoch(last)
        task["result"] = "ran"   # cron は終了コードを残さない。実行されたことだけが分かる（成功とは言えない）
    if expected and (last or (oldest and oldest <= expected - 60)):   # ログが予定の時刻までさかのぼれるときだけ、無いことを異常とする
        if not last or last < expected - 120:
            task["overdue"] = "1"
            task["result"] = "unknown"
    elif not last and expected:
        task["detail"] = "直近のログに実行の記録がありません"
    return task


def parse_cron(text, source, with_user=False):
    """crontab の行。コメントと環境変数の設定は読み飛ばす。with_user: /etc/cron.d 形式（ユーザー列がある）。"""
    out = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or re.match(r"^[A-Za-z_][A-Za-z0-9_]*\s*=", line):
            continue
        if line.startswith("@"):
            parts = line.split(None, 2 if with_user else 1)
            sched, rest = parts[0], parts[1:]
        else:
            parts = line.split(None, 6 if with_user else 5)
            if len(parts) < (7 if with_user else 6):
                continue
            sched, rest = " ".join(parts[:5]), parts[5:]
        user = ""
        if with_user and rest:
            user, rest = rest[0], rest[1:]
        cmd = " ".join(rest)
        out.append({"name": source + (" (%s)" % user if user else ""), "source": "cron", "state": "",
                    "schedule": sched, "command": cmd})
    return out


def parse_apt_manual(manual_text, initial_status_text=None):
    """手動で入れたパッケージ。OS の導入時点で入っていたものは、分かれば除く。"""
    names = [n.strip() for n in manual_text.splitlines() if n.strip()]
    if initial_status_text:
        initial = set(re.findall(r"^Package:\s*(\S+)", initial_status_text, re.M))
        names = [n for n in names if n not in initial]
    names = [n for n in names if not APT_LIBRARY.search(n)]   # ライブラリ・資料・言語/フォント類は、導入したソフトではない
    return [{"name": n, "version": "", "vendor": ""} for n in sorted(names)[:MAX_ITEMS]]


def parse_docker_ps(text):
    """`docker ps -a --format "{{.Names}}|{{.Image}}|{{.Status}}|{{.Ports}}|{{.Label ...project}}"` の出力。"""
    out = []
    for line in text.splitlines():
        parts = line.rstrip("\n").split("|")
        if len(parts) < 4 or not parts[0].strip():
            continue
        out.append({"name": parts[0].strip(), "image": parts[1].strip(), "status": parts[2].strip(),
                    "ports": parts[3].strip(), "project": parts[4].strip() if len(parts) > 4 else ""})
    return out[:MAX_ITEMS]


VERSION_RE = re.compile(r"\d+(?:\.\d+)+[\w.+~:-]*")
# バージョンを調べる主なミドル・言語処理系（入っているものだけが報告に載る）。(表示名, コマンド)
RUNTIME_PROBES = (
    ("Python", ("python3" if not IS_WINDOWS else "python", "--version")), ("Node.js", ("node", "--version")),
    ("Java", ("java", "-version")), (".NET", ("dotnet", "--version")), ("PHP", ("php", "-v")),
    ("nginx", ("nginx", "-v")), ("Docker", ("docker", "--version")), ("Git", ("git", "--version")),
    ("PostgreSQL", ("psql", "--version")), ("MySQL", ("mysql", "--version")), ("Redis", ("redis-server", "--version")),
)


def parse_version(text):
    """コマンドの出力から、最初のバージョン番号を取り出す。無ければ空。"""
    m = re.search(r"Distrib\s+(\d+(?:\.\d+)+)", text or "") or VERSION_RE.search(text or "")   # mysql/mariadb は "Ver 15.1 Distrib 10.11.6"
    return (m.group(1) if m.re.groups else m.group(0)).rstrip(".-+~:") if m else ""


def parse_os_release(text):
    """/etc/os-release の PRETTY_NAME。"""
    m = re.search(r'^PRETTY_NAME="?([^"\n]*)"?', text or "", re.M)
    return m.group(1).strip() if m else ""


def parse_win_os(text):
    items = _json_list(text)
    if not items:
        return ""
    o = items[0]
    return " ".join(x for x in (str(o.get("Caption", "")).strip(), str(o.get("Version", "")).strip()) if x)


def parse_dpkg_versions(text):
    """`dpkg-query -W -f='${Package}\\t${Version}\\n'` の出力 → {パッケージ: バージョン}。"""
    out = {}
    for line in text.splitlines():
        name, sep, ver = line.partition("\t")
        if sep and name.strip():
            out[name.strip().split(":")[0]] = ver.strip()
    return out


# ---- 負荷（CPU・メモリ・ディスク・ネットワーク） ---------------------------------
SAMPLES = 5                  # 1回の実行で、1秒おきに測る回数（最初の1回は基準にして捨てる）
HISTORY_KEYS = ("ts", "cpu", "cpu_max", "mem", "mem_max", "disk", "disk_max", "net_mbps_max", "net_err")
HISTORY_HOURS = 26           # 機器の中に残す測定の履歴（直近24時間の平均・最大を出すため）
DISK_NAME = re.compile(r"^(sd[a-z]+|vd[a-z]+|xvd[a-z]+|hd[a-z]+|nvme\d+n\d+|mmcblk\d+)$")
NET_SKIP = ("lo", "veth", "docker", "br-", "virbr", "cni", "flannel", "cali", "tun", "tap")


def parse_proc_stat(text):
    """/proc/stat の先頭行 → (使用中, 合計)。idle と iowait を待ち時間として使用中から除く。"""
    for line in text.splitlines():
        if line.startswith("cpu "):
            v = [int(x) for x in line.split()[1:]]
            total = sum(v[:8])   # user nice system idle iowait irq softirq steal
            return total - v[3] - v[4], total
    return 0, 0


def parse_meminfo(text):
    """/proc/meminfo → メモリの使用率（%）。"""
    kv = {m.group(1): int(m.group(2)) for m in re.finditer(r"^(\w+):\s+(\d+)", text, re.M)}
    total = kv.get("MemTotal", 0)
    return round(100.0 * (1 - kv.get("MemAvailable", kv.get("MemFree", 0)) / total), 1) if total else 0.0


def parse_diskstats(text):
    """/proc/diskstats → {ディスク: 入出力に費やした時間(ms)}。パーティションや仮想デバイスは除く。"""
    out = {}
    for line in text.splitlines():
        f = line.split()
        if len(f) >= 13 and DISK_NAME.match(f[2]):
            out[f[2]] = int(f[12])
    return out


def parse_net_dev(text):
    """/proc/net/dev → (送受信バイト, 送受信エラーの数)。ループバックと仮想のインターフェースは除く。
    「破棄」は数えない（LAN の制御フレームなど、対応しない通信でも増えるため、障害の目安にならない）。"""
    nbytes = errs = 0
    for line in text.splitlines():
        name, sep, rest = line.partition(":")
        name = name.strip()
        f = rest.split()
        if not sep or len(f) < 12 or name.startswith(NET_SKIP):
            continue
        nbytes += int(f[0]) + int(f[8])
        errs += int(f[2]) + int(f[10])
    return nbytes, errs


def _read_proc(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return ""


def linux_counters():
    return {"t": time.monotonic(), "cpu": parse_proc_stat(_read_proc("/proc/stat")),
            "mem": parse_meminfo(_read_proc("/proc/meminfo")), "disk": parse_diskstats(_read_proc("/proc/diskstats")),
            "net": parse_net_dev(_read_proc("/proc/net/dev"))}


def linux_sample(a, b):
    """2回の読み取りの間の、CPU・メモリ・ディスク・ネットワークの値。"""
    dt = max(b["t"] - a["t"], 0.001)
    busy, total = b["cpu"][0] - a["cpu"][0], b["cpu"][1] - a["cpu"][1]
    disks = [min(100.0, 100.0 * (b["disk"][d] - a["disk"].get(d, b["disk"][d])) / (dt * 1000)) for d in b["disk"]]
    return {"cpu": round(100.0 * busy / total, 1) if total > 0 else 0.0, "mem": b["mem"],
            "disk": round(max(disks), 1) if disks else 0.0,
            "net_bps": max(0, b["net"][0] - a["net"][0]) / dt, "net_err": max(0, b["net"][1] - a["net"][1]),
            "err_total": b["net"][1]}


def summarize_samples(samples):
    """測定の列 → 平均と最大。測れなければ None。"""
    if not samples:
        return None
    n = len(samples)
    avg = lambda k: sum(s[k] for s in samples) / n   # noqa: E731
    top = lambda k: max(s[k] for s in samples)       # noqa: E731
    return {"cpu": round(avg("cpu"), 1), "cpu_max": round(top("cpu"), 1), "mem": round(avg("mem"), 1),
            "mem_max": round(top("mem"), 1), "disk": round(avg("disk"), 1), "disk_max": round(top("disk"), 1),
            "net_mbps": round(avg("net_bps") * 8 / 1e6, 2), "net_mbps_max": round(top("net_bps") * 8 / 1e6, 2),
            "net_err": int(sum(s["net_err"] for s in samples)), "err_total": samples[-1].get("err_total")}


def day_summary(history, now):
    """履歴（1回の実行ごとの平均・最大）→ 直近24時間の平均・最大。キーは day_ を付ける。"""
    recent = [h for h in history if now - h["ts"] <= 86400]
    if not recent:
        return {}
    n = sum(_weight(h) for h in recent)   # まとめた点は、元の点の数だけ重みを持つ
    avg = lambda k: sum(h[k] * _weight(h) for h in recent) / n   # noqa: E731
    out = {"day_cpu": avg("cpu"), "day_cpu_max": max(h["cpu_max"] for h in recent),
           "day_mem": avg("mem"), "day_mem_max": max(h["mem_max"] for h in recent),
           "day_disk": avg("disk"), "day_disk_max": max(h["disk_max"] for h in recent),
           "day_net_mbps_max": max(h["net_mbps_max"] for h in recent),
           "day_net_err": sum(h["net_err"] for h in recent), "day_samples": n}
    return {k: round(v, 1) if isinstance(v, float) else v for k, v in out.items()}


FINE_HOURS = 3        # 直近これだけは、測った点をそのまま持つ。それより古い分は、5分ごとの平均にまとめる
BUCKET = 300


def _weight(h):
    w = h.get("n", 1)
    return w if isinstance(w, int) and not isinstance(w, bool) and w > 0 else 1


def compact_history(history, now):
    """古い点を5分ごとにまとめる（平均は重み付き、最大は最大、エラーは合計、累計は最後の値）。履歴が増え続けないように。"""
    cutoff = now - FINE_HOURS * 3600
    fine = [h for h in history if h["ts"] >= cutoff]
    buckets = {}
    for h in history:
        if h["ts"] < cutoff:
            buckets.setdefault(int(h["ts"] // BUCKET), []).append(h)
    merged = []
    for key in sorted(buckets):
        part = buckets[key]
        if len(part) == 1:
            merged.append(part[0])
            continue
        n = sum(_weight(h) for h in part)
        avg = lambda k: round(sum(h[k] * _weight(h) for h in part) / n, 1)   # noqa: E731
        row = {"ts": part[-1]["ts"], "n": n, "cpu": avg("cpu"), "mem": avg("mem"), "disk": avg("disk"),
               "cpu_max": max(h["cpu_max"] for h in part), "mem_max": max(h["mem_max"] for h in part),
               "disk_max": max(h["disk_max"] for h in part), "net_mbps_max": max(h["net_mbps_max"] for h in part),
               "net_err": int(sum(h["net_err"] for h in part))}
        if isinstance(part[-1].get("err_total"), (int, float)):
            row["err_total"] = part[-1]["err_total"]
        merged.append(row)
    return merged + fine


def load_history(path, now):
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError):
        return []
    keep = []
    for h in data if isinstance(data, list) else []:
        try:   # 数値の欄が全部そろい、新しすぎず古すぎないものだけ（壊れた行で集計が落ちないように）
            if isinstance(h, dict) and all(isinstance(h[k], (int, float)) and not isinstance(h[k], bool) for k in HISTORY_KEYS)                     and -3600 <= now - float(h["ts"]) <= HISTORY_HOURS * 3600:
                keep.append(h)
        except (KeyError, TypeError, ValueError):
            continue
    return keep


def save_history(path, history):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(history, f)
    os.replace(tmp, path)


def history_path():
    base = os.path.dirname(os.path.abspath(sys.executable if getattr(sys, "frozen", False) else __file__))
    return os.path.join(base, "net_agent_metrics.json")


RESIDENT_READINGS = 3   # 常駐で毎分測る回数（最初の1回は捨てる）。多いと、測定自体が負荷になる


def windows_samples(readings=SAMPLES + 1):
    rc, out = _ps(
        "$r=@(); 1..%d | ForEach-Object { "
        "$c=Get-CimInstance Win32_PerfFormattedData_PerfOS_Processor -Filter \"Name='_Total'\"; "
        "$d=Get-CimInstance Win32_PerfFormattedData_PerfDisk_PhysicalDisk -Filter \"Name='_Total'\"; "
        "$o=Get-CimInstance Win32_OperatingSystem; $n=Get-CimInstance Win32_PerfFormattedData_Tcpip_NetworkInterface; "
        "$r += [pscustomobject]@{cpu=[double]$c.PercentProcessorTime; "
        "mem=[math]::Round(100*(1-$o.FreePhysicalMemory/$o.TotalVisibleMemorySize),1); "
        "disk=[double]$d.PercentDiskTime; net=[double]($n|Measure-Object BytesTotalPersec -Sum).Sum; "
        "err=[double]($n|Measure-Object PacketsReceivedErrors -Sum).Sum}; Start-Sleep 1 }; "
        "ConvertTo-Json -InputObject @($r) -Compress" % readings, )
    if rc != 0:
        return None
    rows = _json_list(out)[1:]   # 最初の1回は、WMI の基準が整っていないので捨てる
    errs = [r.get("err", 0) for r in rows]
    delta = max(errs) - min(errs) if errs else 0
    return [{"cpu": min(100.0, float(r.get("cpu", 0))), "mem": float(r.get("mem", 0)),
             "disk": min(100.0, float(r.get("disk", 0))), "net_bps": float(r.get("net", 0)),
             "net_err": delta if i == 0 else 0, "err_total": float(r.get("err", 0))} for i, r in enumerate(rows)]


def collect_metrics(report, path=None, now=None, samples=None):
    """この機器の負荷を測って、履歴に足し、直近24時間の平均・最大と一緒に報告へ入れる。
    samples: 常駐時に、別スレッドが前回からの間に測りためた値（無ければ、ここで測る）。"""
    now = time.time() if now is None else now
    if samples is not None:
        pass
    elif IS_WINDOWS:
        samples = windows_samples()
    elif IS_MAC:
        samples = [s for s in (mac_sample() for _ in range(SAMPLES)) if s]
    else:
        counters = [linux_counters()]
        for _ in range(SAMPLES):
            time.sleep(1)
            counters.append(linux_counters())
        samples = [linux_sample(a, b) for a, b in zip(counters, counters[1:])]
    current = summarize_samples(samples)
    if current is None:
        report["notes"].append("負荷を測定できませんでした")
        return
    path = path or history_path()
    history = load_history(path, now)
    total = current.get("err_total")
    before = next((h["err_total"] for h in reversed(history) if isinstance(h.get("err_total"), (int, float))), None)
    if total is not None and before is not None and total >= before:
        current["net_err"] = int(total - before)   # 前回の実行からのエラーの増加分（測っていない間の分も数える）
    history.append(dict(current, ts=now))
    history = compact_history(history, now)
    try:
        save_history(path, history)
    except OSError:
        report["notes"].append("負荷の履歴を保存できません（直近24時間の平均・最大は出せません）")
    report["metrics"] = dict({k: v for k, v in current.items() if k != "err_total"}, **day_summary(history, now))


# ---- 週1回の点検（証明書の期限・ログのエラー） --------------------------------------
WEEK = 7 * 86400
TLS_SKIP_PORTS = frozenset((22, 53, 111, 631, 3306, 5432, 6379, 27017))   # TLS ではないことが明らかなもの
MAX_TLS_PORTS = 40


def _listen_host(addr):
    """待ち受けのアドレス → 接続先。全部のアドレスで待ち受けていれば 127.0.0.1、特定の IPv4 ならそのアドレス。IPv6 の特定アドレスは None。"""
    if addr in ("0.0.0.0", "::", "[::]", "00000000", "00000000000000000000000000000000"):
        return "127.0.0.1"
    if re.fullmatch(r"[0-9A-Fa-f]{8}", addr):   # /proc/net/tcp はリトルエンディアンの16進
        return ".".join(str(int(addr[i:i + 2], 16)) for i in (6, 4, 2, 0))
    return addr if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", addr) else None


def parse_listen_ports(text):
    """/proc/net/tcp(6) → 待ち受けている (接続先, ポート) の集合（状態 0A）。"""
    out = set()
    for line in text.splitlines()[1:]:
        f = line.split()
        if len(f) > 3 and f[3] == "0A" and ":" in f[1]:
            addr, port = f[1].rsplit(":", 1)
            host = _listen_host(addr)
            if host:
                out.add((host, int(port, 16)))
    return out


def _tlv(buf, pos):
    """DER の1要素 → (タグ, 中身の始まり, 終わり)。"""
    tag = buf[pos]
    n = buf[pos + 1]
    start = pos + 2
    if n & 0x80:
        k = n & 0x7F
        n = int.from_bytes(buf[start:start + k], "big")
        start += k
    return tag, start, start + n


def _asn1_time(tag, value):
    import calendar
    text = value.decode("ascii")
    fmt = "%y%m%d%H%M%S" if tag == 0x17 else "%Y%m%d%H%M%S"
    return calendar.timegm(time.strptime(text.rstrip("Z"), fmt))


def parse_cert_der(der):
    """証明書（DER）から (期限のエポック秒, 主体の CN)。読めなければ None。標準ライブラリだけで読む。"""
    try:
        _, s, _ = _tlv(der, 0)       # Certificate
        _, s, _ = _tlv(der, s)       # TBSCertificate
        pos = s
        tag, a, b = _tlv(der, pos)
        if tag == 0xA0:              # バージョン（省略されることもある）
            pos = b
        elems = []
        for _ in range(6):           # シリアル, 署名方式, 発行者, 有効期間, 主体
            tag, a, b = _tlv(der, pos)
            elems.append((tag, a, b))
            pos = b
        _, va, vb = elems[3]
        t1, a1, b1 = _tlv(der, va)
        t2, a2, b2 = _tlv(der, b1)
        not_after = _asn1_time(t2, der[a2:b2])
        _, sa, sb = elems[4]
        subject = der[sa:sb]
        cn = ""
        i = subject.find(b"\x06\x03\x55\x04\x03")   # OID 2.5.4.3（commonName）
        if i >= 0:
            _, ca, cb = _tlv(subject, i + 5)
            cn = subject[ca:cb].decode("utf-8", "replace")
        return not_after, cn
    except (IndexError, ValueError, UnicodeDecodeError, OverflowError):
        return None


def probe_tls(port, timeout=2.0, host="127.0.0.1"):
    """この機器自身のアドレスの TLS ポートが提示する証明書（DER）。TLS でなければ None。"""
    import ssl
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:   # 古い機器（短い鍵・古い TLS）の証明書も読めるよう、検証と同じ厳しさにはしない
        ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
        ctx.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
    except (ssl.SSLError, ValueError, AttributeError):
        pass
    try:
        with socket.create_connection((host, port), timeout) as s:
            with ctx.wrap_socket(s, server_hostname="localhost") as t:
                return t.getpeercert(binary_form=True)
    except (OSError, ValueError, LookupError):   # ssl.SSLError は OSError の仲間。LookupError は、組み込み版で idna の符号化が無いとき
        return None


def listening_ports():
    """この機器で待ち受けている (接続先, ポート)。接続先は、この機器自身のアドレス。"""
    if IS_WINDOWS:
        rc, out = _ps("Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | "
                      "Select-Object LocalAddress,LocalPort | ConvertTo-Json -Compress")
        found = set()
        for c in _json_list(out) if rc == 0 else []:
            host = _listen_host(str(c.get("LocalAddress", "")))
            if host and str(c.get("LocalPort", "")).isdigit():
                found.add((host, int(c["LocalPort"])))
        return found
    if IS_MAC:
        rc, out = run(["netstat", "-anp", "tcp"], timeout=20)
        return parse_listen_netstat(out) if rc == 0 else set()
    return parse_listen_ports(_read_proc("/proc/net/tcp")) | parse_listen_ports(_read_proc("/proc/net/tcp6"))


def collect_certs():
    """この機器が提示している証明書の期限 [{name, source, expires}]。同じ証明書は1つにまとめる。"""
    from concurrent.futures import ThreadPoolExecutor
    found = {}
    endpoints = sorted(e for e in listening_ports() if e[1] not in TLS_SKIP_PORTS)[:MAX_TLS_PORTS]
    with ThreadPoolExecutor(max_workers=8) as ex:   # 応答しないポートで待たされても、全体は長引かないように並べて調べる
        ders = list(ex.map(lambda e: probe_tls(e[1], host=e[0]), endpoints))
    for (host, port), der in zip(endpoints, ders):
        info = parse_cert_der(der) if der else None
        if info:
            found.setdefault(info, set()).add(port)
    out = [{"name": cn or "（名前なし）", "source": "ポート %s" % ",".join(map(str, sorted(ports))), "expires": exp}
           for (exp, cn), ports in found.items()]
    if IS_WINDOWS:
        rc, text = _ps("Get-ChildItem Cert:\\LocalMachine\\My | Select-Object Subject,"
                       "@{n='End';e={[int64]([DateTimeOffset]$_.NotAfter).ToUnixTimeSeconds()}} | ConvertTo-Json -Compress")
        for c in _json_list(text) if rc == 0 else []:
            out.append({"name": str(c.get("Subject", "")), "source": "証明書ストア", "expires": c.get("End", 0)})
    return sorted(out, key=lambda c: c["expires"])[:MAX_ITEMS]


def parse_journal_errors(text):
    """`journalctl -p err -o short-unix` の出力 → {発生源: 件数}。"""
    counts = {}
    for line in text.splitlines():
        f = line.split(None, 3)
        if len(f) >= 3 and re.match(r"^\d+\.\d+$", f[0]):
            ident = re.sub(r"\[\d+\]:?$|:$", "", f[2])
            counts[ident] = counts.get(ident, 0) + 1
    return counts


LOG_SAMPLE_LEN = 200   # 発生源ごとに残す「直近のエラーの文面」の長さ


def log_sample(text):
    """エラーの文面から、先頭の空でない1行を、決まった長さで切ったもの。"""
    for line in str(text or "").replace("\r", "\n").split("\n"):
        if line.strip():
            return line.strip()[:LOG_SAMPLE_LEN]
    return ""


def parse_journal_samples(text):
    """`journalctl -p err -o short-unix` の出力 → {発生源: いちばん新しいエラーの文面}。"""
    last = {}
    for line in text.splitlines():
        f = line.split(None, 3)
        if len(f) >= 4 and re.match(r"^\d+\.\d+$", f[0]):
            last[re.sub(r"\[\d+\]:?$|:$", "", f[2])] = log_sample(f[3])
    return last


def collect_log_errors():
    """直近7日のエラー（多い順に上位）{発生源: 件数、または (件数, 直近の文面)}。"""
    if IS_WINDOWS:
        rc, out = _ps("Get-WinEvent -FilterHashtable @{LogName='Application','System';Level=1,2;"
                      "StartTime=(Get-Date).AddDays(-7)} -MaxEvents 20000 -ErrorAction SilentlyContinue | "
                      "Group-Object ProviderName | Sort-Object Count -Descending | Select-Object -First 15 Name,Count,"
                      "@{n='Msg';e={($_.Group | Sort-Object TimeCreated -Descending | Select-Object -First 1).Message}} | "
                      "ConvertTo-Json -Compress")
        return {str(g.get("Name", "")): (int(g.get("Count", 0)), log_sample(g.get("Msg")))
                for g in _json_list(out)} if rc == 0 else None
    if IS_MAC:
        return None   # macOS のログ集計は未対応（注記として報告に載る）
    rc, out = run(["journalctl", "-p", "err", "-S", "-7days", "--no-pager", "-q", "-o", "short-unix"], timeout=60)
    if rc != 0:
        return None
    counts, samples = parse_journal_errors(out), parse_journal_samples(out)
    return {k: (v, samples.get(k, "")) for k, v in sorted(counts.items(), key=lambda kv: -kv[1])[:MAX_LOG_SOURCES]}


MAX_LOG_SOURCES = 15   # 保存するログの発生源の数（多い順）


def collect_weekly(report, path=None, now=None):
    """週1回の点検。結果は機器内のファイルに残し、次の点検までは毎回の報告に同じ内容を載せる。"""
    now = time.time() if now is None else now
    path = path or os.path.join(os.path.dirname(history_path()), "net_agent_weekly.json")
    try:
        with open(path, encoding="utf-8") as f:
            state = json.load(f)
        if not isinstance(state, dict):
            state = {}
    except (OSError, ValueError):
        state = {}
    try:
        last = float(state.get("ts", 0) or 0)
    except (TypeError, ValueError):
        last = 0.0
    if last > now:   # 時計が進んでいたときの値が残っていても、点検が止まり続けないように
        last = 0.0
    old_logs = [l for l in state.get("logs", []) if isinstance(l, dict) and "name" in l]
    upgrade = last > 0 and any("sample" not in l for l in old_logs)   # 文面を持たない古い形式の結果は、すぐ取り直す
    if now - last >= WEEK or upgrade:
        had_previous = last > 0 and not upgrade
        previous = ({l["name"]: l["prev"] for l in old_logs if l.get("prev") is not None} if upgrade
                    else {l["name"]: l["count"] for l in old_logs})   # 取り直しのときは、前の週の件数を引き継ぐ
        logs = collect_log_errors()
        notes = []
        if logs is None:   # 取得に失敗したときは「0件」と区別できるよう、注記を残す
            logs, notes = {}, ["ログのエラーを取得できませんでした（権限不足、取得に時間がかかりすぎた、またはこの OS では未対応）"]
        truncated = len(previous) >= MAX_LOG_SOURCES   # 前の週に上位だけを保存していたら、載っていない発生源は「0件」ではなく不明
        state = {"ts": now, "certs": collect_certs(), "notes": notes,
                 "logs": [{"name": k, "count": v[0] if isinstance(v, tuple) else v,
                           "sample": v[1] if isinstance(v, tuple) else "",
                           "prev": previous.get(k, None if truncated or not had_previous else 0)}
                          for k, v in logs.items()]}
        try:
            tmp = path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(state, f)
            os.replace(tmp, path)
        except OSError:
            report["notes"].append("週1回の点検の結果を保存できません（毎回、点検し直します）")
    report["notes"] += [n for n in state.get("notes", []) if isinstance(n, str)]
    report["weekly"] = state


def _json_list(text):
    try:
        data = json.loads(text)
    except ValueError:
        return []
    if isinstance(data, dict):
        data = [data]
    return [d for d in data if isinstance(d, dict)] if isinstance(data, list) else []


# ---- 収集 ------------------------------------------------------------------
def _ps(script):
    return run(["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command",
                "[Console]::OutputEncoding=[Text.Encoding]::UTF8; " + script])


def collect_windows(report):
    windows_services(report)
    windows_rest(report)


def windows_services(report):
    rc, out = _ps("$s = Get-CimInstance Win32_Service | Select-Object Name,DisplayName,State,StartMode,PathName;"
                  " ConvertTo-Json -InputObject @($s) -Compress")
    if rc == 0:
        report["services"] = parse_win_services(out)
    else:
        report["notes"].append("サービス一覧を取得できませんでした: " + out[:120])


def windows_rest(report):
    rc, out = _ps("function E($d){ if($d -and $d.Year -gt 2000){ [int64]([DateTimeOffset]$d).ToUnixTimeSeconds() } else { 0 } };"
                  " $t = Get-ScheduledTask | Where-Object { $_.TaskPath -notlike '\\Microsoft*' } | "
                  "ForEach-Object { $i = Get-ScheduledTaskInfo -InputObject $_ -ErrorAction SilentlyContinue; "
                  "[pscustomobject]@{ Name=$_.TaskName; State=[string]$_.State; "
                  "Sched=(($_.Triggers | ForEach-Object { ($_.CimClass.CimClassName -replace '^MSFT_Task|Trigger$','') + ':' + [string]($_.DaysInterval + $_.WeeksInterval) }) -join ','); "
                  "Cmd=(($_.Actions | ForEach-Object { ($_.Execute + ' ' + $_.Arguments).Trim() }) -join ' ; '); "
                  "Last=(E $i.LastRunTime); Next=(E $i.NextRunTime); Result=$i.LastTaskResult } };"
                  " ConvertTo-Json -InputObject @($t) -Compress")
    if rc == 0:
        report["tasks"] = parse_win_tasks(out)
    else:
        report["notes"].append("定期処理を取得できませんでした: " + out[:120])
    try:
        report["software"] = installed_software()
    except Exception as e:   # レジストリの読み取りに失敗しても、他の項目は報告する
        report["notes"].append("導入ソフトを取得できませんでした: %s" % e)


def installed_software():
    import winreg
    sub = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"
    seen, out = set(), []
    for hive, flag in ((winreg.HKEY_LOCAL_MACHINE, winreg.KEY_WOW64_64KEY),
                       (winreg.HKEY_LOCAL_MACHINE, winreg.KEY_WOW64_32KEY),
                       (winreg.HKEY_CURRENT_USER, 0)):
        try:
            root = winreg.OpenKey(hive, sub, 0, winreg.KEY_READ | flag)
        except OSError:
            continue
        for i in range(winreg.QueryInfoKey(root)[0]):
            try:
                key = winreg.OpenKey(root, winreg.EnumKey(root, i))
            except OSError:
                continue
            vals = {}
            for field in ("DisplayName", "DisplayVersion", "Publisher", "SystemComponent", "ParentKeyName"):
                try:
                    vals[field] = winreg.QueryValueEx(key, field)[0]
                except OSError:
                    pass
            name = str(vals.get("DisplayName", "")).strip()
            if not name or vals.get("SystemComponent") == 1 or vals.get("ParentKeyName"):
                continue
            if re.search(r"\bKB\d+|^(Security )?Update for|Redistributable|Runtime|Visual C\+\+", name, re.I):
                continue
            ident = (name, str(vals.get("DisplayVersion", "")))
            if ident in seen:
                continue
            seen.add(ident)
            out.append({"name": name, "version": ident[1], "vendor": str(vals.get("Publisher", "")).strip()})
    return sorted(out, key=lambda x: x["name"].lower())[:MAX_ITEMS]


def collect_linux(report):
    linux_services(report)
    linux_rest(report)


def linux_services(report):
    rc, out = run(["systemctl", "list-units", "--type=service", "--no-legend", "--plain", "--no-pager",
                   "--all"])
    if rc == 0:
        report["services"] = parse_systemctl_services(out)
    else:
        report["notes"].append("サービス一覧を取得できませんでした: " + out[:120])


def linux_rest(report):
    tasks = []
    rc, out = run(["systemctl", "list-timers", "--all", "--no-legend", "--plain", "--no-pager"])
    if rc == 0:
        tasks += parse_systemctl_timers(out)
    tasks += collect_cron(report["notes"])
    report["tasks"] = tasks[:MAX_ITEMS]
    add_task_status(report["tasks"])
    rc, out = run(["apt-mark", "showmanual"])
    if rc == 0:
        initial = None
        try:
            import gzip
            with gzip.open("/var/log/installer/initial-status.gz", "rt", errors="replace") as f:
                initial = f.read()
        except (OSError, ImportError):
            pass   # OS の導入記録が無いときは、手動導入の全部を出す
        report["software"] = parse_apt_manual(out, initial)
        fill_apt_versions(report["software"])
    elif rc is not None:
        report["notes"].append("導入パッケージの一覧を取得できませんでした: " + out[:120])


CRON_LOG_SELECT = ["-t", "CRON", "-t", "CROND", "-t", "cron", "-t", "crond"]


def add_task_status(tasks, now=None):
    """Linux の定期処理に、最終実行・結果・予定どおりに動いたかを書き足す。"""
    now = time.time() if now is None else now
    runs, oldest = {}, None
    if any(t["source"] == "cron" for t in tasks):
        # -u cron は、短い処理の記録を取りこぼすことがある（実際に動いているのに「実行されていない」と誤る）。
        # 発信元の名前（CRON / CROND）で読めば、抜けない。
        rc, out = run(["journalctl"] + CRON_LOG_SELECT + ["-o", "short-unix", "--no-pager", "-q",
                                                         "--since", "-8 days"], timeout=30)
        if rc == 0:
            runs, oldest = parse_cron_log(out)
    for t in tasks:
        if t["source"] == "systemd タイマー":
            rc1, timer = run(["systemctl", "show", t["name"] + ".timer", "-p",
                              "ActiveState,LastTriggerUSec,NextElapseUSecRealtime,NextElapseUSecMonotonic"], timeout=10)
            rc2, svc = run(["systemctl", "show", t["command"], "-p", "Result,ExecMainStatus,ActiveState"], timeout=10)
            apply_timer_status(t, parse_show(timer) if rc1 == 0 else {}, parse_show(svc) if rc2 == 0 else {}, now)
        elif t["source"] == "cron":
            apply_cron_status(t, runs, oldest, now)
        else:   # cron.daily などは、まとめて実行される（個別の記録が無い）
            t.update({"last_run": "", "next_run": "", "result": "unknown", "detail": "", "overdue": ""})


def _read_text(path, notes, label):
    """読めなければ None。権限不足のときだけ注記する（無いもの・ディレクトリは黙って飛ばす）。"""
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read()
    except PermissionError:
        notes.append("%s は、権限不足で読めません（root で実行すると読めます）" % label)
    except OSError:
        pass
    return None


def collect_cron(notes):
    """cron の定期処理。ユーザーの crontab、/etc/crontab、/etc/cron.d、/etc/cron.{hourly,daily,weekly,monthly}。"""
    out = []
    rc, text = run(["crontab", "-l"])
    if rc == 0:
        out += parse_cron(text, "crontab")
    text = _read_text("/etc/crontab", notes, "/etc/crontab")
    if text:
        out += parse_cron(text, "/etc/crontab", with_user=True)
    try:
        files = sorted(os.listdir("/etc/cron.d"))
    except OSError:
        files = []
    for name in files:
        if name not in LINUX_CRON_FILES and re.fullmatch(r"[A-Za-z0-9_-]+", name):   # cron は名前に . などを含むファイルを実行しない
            text = _read_text(os.path.join("/etc/cron.d", name), notes, "/etc/cron.d/" + name)
            out += parse_cron(text, name, with_user=True) if text else []
    for period in ("hourly", "daily", "weekly", "monthly"):
        try:
            scripts = sorted(os.listdir("/etc/cron." + period))
        except OSError:
            continue
        out += [{"name": s, "source": "cron." + period, "state": "", "schedule": period, "command":
                 "/etc/cron.%s/%s" % (period, s)} for s in scripts if s not in LINUX_CRON_SCRIPTS]
    try:
        users = sorted(os.listdir("/var/spool/cron/crontabs"))
    except PermissionError:
        users = []
        notes.append("他のユーザーの cron は、権限不足で読めません（root で実行すると読めます）")
    except OSError:
        users = []
    for user in users:
        text = _read_text(os.path.join("/var/spool/cron/crontabs", user), notes, "%s の cron" % user)
        out += parse_cron(text, "crontab (%s)" % user) if text else []
    seen, unique = set(), []
    for t in out:   # root で実行すると、root の crontab が2か所から読まれて重なる
        key = (t["schedule"], t["command"])
        if key not in seen:
            seen.add(key)
            unique.append(t)
    return unique


# ---- macOS ------------------------------------------------------------------
MAC_NET_IF = re.compile(r"^en\d+$")   # 物理のインターフェースだけ（lo0・utun・awdl・bridge などは除く）
MAC_PATH = "/usr/bin:/bin:/usr/sbin:/sbin:/usr/local/bin:/opt/homebrew/bin"


def parse_sw_vers(text):
    """`sw_vers` の出力 → 「macOS 14.5」。"""
    kv = {m.group(1): m.group(2).strip() for m in re.finditer(r"^(\w+):\s*(.*)$", text or "", re.M)}
    name, ver = kv.get("ProductName", ""), kv.get("ProductVersion", "")
    if not ver:
        return ""
    return "%s %s" % ("macOS" if name in ("", "Mac OS X", "macOS") else name, ver)


def parse_launchctl(text):
    """`launchctl list` の出力（PID / Status / Label）。OS 付属（com.apple.*）と一時的なものは除く。"""
    out = []
    for line in text.splitlines():
        parts = line.split("\t") if "\t" in line else line.split(None, 2)
        if len(parts) < 3 or parts[0].strip() == "PID":
            continue
        pid, status, label = parts[0].strip(), parts[1].strip(), parts[2].strip()
        low = label.lower()
        if not label or low.startswith(("com.apple.", "application.", "0x", "com.openssh.")):
            continue
        if pid.isdigit():
            state = "running"
        elif status.isdigit() and status != "0":
            state = "failed"   # 動いておらず、直近の終了コードが正の値（負はシグナルで止めた場合なので、失敗とは数えない）
        else:
            continue
        out.append({"name": label, "display": "", "state": state, "path": ""})
    return sorted(out, key=lambda x: x["name"].lower())[:MAX_ITEMS]


def parse_mac_top(text):
    """`top -l 2` の出力 → CPU の使用率（%）。2回目の測定（1回目は起動からの累計に近いので使わない）。"""
    hits = re.findall(r"CPU usage:.*?([\d.]+)%\s*idle", text or "")
    return round(max(0.0, 100.0 - float(hits[-1])), 1) if hits else None


def parse_vm_stat(text, memsize):
    """`vm_stat` と物理メモリの量(byte) → メモリの使用率（%）。空き・非アクティブ・投機・パージ可能を「使える分」とする。"""
    m = re.search(r"page size of (\d+) bytes", text or "")
    page = int(m.group(1)) if m else 4096
    pages = {k: int(v) for k, v in re.findall(r"^Pages ([a-z ]+?):\s+(\d+)\.", text or "", re.M)}
    avail = sum(pages.get(k, 0) for k in ("free", "inactive", "speculative", "purgeable")) * page
    return round(max(0.0, 100.0 * (1 - avail / memsize)), 1) if memsize else 0.0


def parse_netstat_ib(text):
    """`netstat -ib` → (送受信バイト, 送受信エラーの数)。リンク層の行（<Link#n>）だけを、en* について数える。"""
    nbytes = errs = 0
    seen = set()
    for line in text.splitlines():
        f = line.split()
        if len(f) < 8 or not f[2].startswith("<Link#") or not MAC_NET_IF.match(f[0]) or f[0] in seen:
            continue
        seen.add(f[0])
        v = f[-7:]   # Ipkts Ierrs Ibytes Opkts Oerrs Obytes Coll（アドレス欄があっても無くても、末尾の7つは同じ）
        try:
            nbytes += int(v[2]) + int(v[5])
            errs += int(v[1]) + int(v[4])
        except ValueError:
            continue
    return nbytes, errs


def parse_listen_netstat(text):
    """`netstat -anp tcp`（macOS）→ 待ち受けている (接続先, ポート)。ローカルのアドレスは「アドレス.ポート」。"""
    out = set()
    for line in text.splitlines():
        f = line.split()
        if len(f) < 6 or not f[0].startswith("tcp") or f[-1] != "LISTEN":
            continue
        addr, _, port = f[3].rpartition(".")
        if not port.isdigit():
            continue
        host = _listen_host("0.0.0.0" if addr == "*" else addr)
        if host:
            out.add((host, int(port)))
    return out


def parse_brew_versions(text):
    """`brew list --versions` → [{name, version}]。複数の版が入っていれば最後（新しい）を使う。"""
    out = []
    for line in text.splitlines():
        f = line.split()
        if len(f) >= 2:
            out.append({"name": f[0], "version": f[-1], "vendor": "Homebrew"})
    return out


def mac_app_info(plist_bytes):
    """アプリの Info.plist → {name, version, vendor}。OS 付属（com.apple.*）は None。"""
    import plistlib
    try:
        p = plistlib.loads(plist_bytes)
    except Exception:
        return None
    if not isinstance(p, dict):
        return None
    ident = str(p.get("CFBundleIdentifier", ""))
    name = str(p.get("CFBundleDisplayName") or p.get("CFBundleName") or "")
    if not name or ident.startswith("com.apple."):
        return None
    return {"name": name, "version": str(p.get("CFBundleShortVersionString") or p.get("CFBundleVersion") or ""),
            "vendor": ident}


def mac_launchd_tasks(plists):
    """LaunchDaemons / LaunchAgents の plist（bytes のリスト）→ 時刻や間隔で動くもの。OS 付属は除く。"""
    import plistlib
    out = []
    for raw in plists:
        try:
            p = plistlib.loads(raw)
        except Exception:
            continue
        if not isinstance(p, dict):
            continue
        label = str(p.get("Label", ""))
        if not label or label.startswith("com.apple."):
            continue
        if "StartInterval" in p:
            sched = "%s 秒ごと" % p["StartInterval"]
        elif "StartCalendarInterval" in p:
            sched = "時刻指定"
        else:
            continue
        cmd = " ".join(str(x) for x in (p.get("ProgramArguments") or [p.get("Program", "")]))
        out.append({"name": label, "source": "launchd", "state": "Disabled" if p.get("Disabled") else "",
                    "schedule": sched, "command": cmd})
    return sorted(out, key=lambda t: t["name"].lower())[:MAX_ITEMS]


def _mac_dir_plists(path, pattern):
    import glob
    out = []
    for f in sorted(glob.glob(os.path.join(path, pattern))):
        try:
            with open(f, "rb") as fh:
                out.append(fh.read())
        except OSError:
            continue
    return out


def mac_sample():
    """macOS の負荷を1回測る（約1〜2秒）。ディスクの使用時間は取れないので 0 とする。測れなければ None。"""
    t0 = time.monotonic()
    n1 = parse_netstat_ib(run(["netstat", "-ib"], timeout=10)[1])
    rc, top = run(["top", "-l", "2", "-s", "1", "-n", "0"], timeout=30)
    cpu = parse_mac_top(top) if rc == 0 else None
    rc, size = run(["sysctl", "-n", "hw.memsize"], timeout=10)
    rc2, vm = run(["vm_stat"], timeout=10)
    n2 = parse_netstat_ib(run(["netstat", "-ib"], timeout=10)[1])
    dt = max(time.monotonic() - t0, 0.001)
    if cpu is None or rc != 0 or rc2 != 0 or not size.strip().isdigit():
        return None
    return {"cpu": cpu, "mem": parse_vm_stat(vm, int(size)), "disk": 0.0,
            "net_bps": max(0, n2[0] - n1[0]) / dt, "net_err": max(0, n2[1] - n1[1]), "err_total": n2[1]}


def collect_mac(report):
    mac_services(report)
    mac_rest(report)


def mac_services(report):
    rc, out = run(["launchctl", "list"])
    if rc == 0:
        report["services"] = parse_launchctl(out)
    else:
        report["notes"].append("サービス一覧を取得できませんでした: " + out[:120])


def mac_rest(report):
    tasks = mac_launchd_tasks(_mac_dir_plists("/Library/LaunchDaemons", "*.plist")
                              + _mac_dir_plists("/Library/LaunchAgents", "*.plist"))
    rc, text = run(["crontab", "-l"])
    if rc == 0:
        tasks += parse_cron(text, "crontab")
    report["tasks"] = tasks[:MAX_ITEMS]
    software = []
    import glob
    for app in sorted(glob.glob("/Applications/*.app")):
        try:
            with open(os.path.join(app, "Contents", "Info.plist"), "rb") as f:
                info = mac_app_info(f.read())
        except OSError:
            continue
        if info:
            software.append(info)
    brew = next((b for b in ("/opt/homebrew/bin/brew", "/usr/local/bin/brew") if os.path.exists(b)), None)
    if brew:
        cmd = [brew, "list", "--versions"]
        try:   # Homebrew は root での実行を拒むので、常駐（root）では、Homebrew を入れた利用者として実行する
            import pwd
            owner = pwd.getpwuid(os.stat(brew).st_uid).pw_name
            if os.geteuid() == 0 and owner != "root":
                cmd = ["sudo", "-n", "-u", owner, "-H"] + cmd
        except (ImportError, KeyError, OSError):
            pass
        rc, out = run(cmd[:-2] + ["leaves"], timeout=60)   # 利用者が自分で入れたものだけ（依存ライブラリは除く）
        names = out.split() if rc == 0 else []
        if names:
            rc, out = run(cmd + names, timeout=60)
        if rc == 0:
            software += parse_brew_versions(out if names else "")
        else:
            report["notes"].append("Homebrew の一覧を取得できませんでした: " + out[:120])
    report["software"] = software[:MAX_ITEMS]


def collect_docker(report):
    """取得に失敗したときは False を返す（常駐では、前回の一覧を使い回して、変更履歴に偽の削除・追加を出さない）。"""
    if not _which("docker"):
        return True
    rc, out = run(["docker", "ps", "-a", "--format",
                   '{{.Names}}|{{.Image}}|{{.Status}}|{{.Ports}}|{{.Label "com.docker.compose.project"}}'])
    if rc == 0:
        report["containers"] = parse_docker_ps(out)
        return True
    report["notes"].append("Docker のコンテナ一覧を取得できませんでした（Docker が停止中、または権限不足）: " + out[:120])
    return False


def collect_versions(report):
    """OS・ミドル・コンテナのバージョン。変わったら受信側が履歴に残す。"""
    versions = []
    if IS_WINDOWS:
        rc, out = _ps("Get-CimInstance Win32_OperatingSystem | Select-Object Caption,Version | ConvertTo-Json -Compress")
        name = parse_win_os(out) if rc == 0 else ""
    elif IS_MAC:
        rc, out = run(["sw_vers"], timeout=10)
        name = parse_sw_vers(out) if rc == 0 else ""
    else:
        name = parse_os_release(_read_text("/etc/os-release", [], "os-release") or "")
        try:
            import platform
            name = "%s (kernel %s)" % (name or "Linux", platform.release())
        except Exception:
            pass
    if name:
        versions.append({"kind": "os", "name": "OS", "version": name})
    no_tools = _mac_dev_tools_missing()
    for label, cmd in RUNTIME_PROBES:
        path = _which(cmd[0])
        if path and not (no_tools and path.startswith("/usr/bin/")):
            rc, out = run(list(cmd), timeout=10, merge=True)
            ver = parse_version(out) if rc == 0 else ""
            if ver:
                versions.append({"kind": "runtime", "name": label, "version": ver})
    report["versions"] = (versions + container_versions(report["containers"]))[:MAX_ITEMS]


def container_versions(containers):
    return [{"kind": "container", "name": c["name"], "version": c["image"]} for c in containers]


def fill_apt_versions(software):
    """apt で入れたソフトに、導入されているバージョンを付ける。"""
    names = [s["name"] for s in software]
    for i in range(0, len(names), 100):
        rc, out = run(["dpkg-query", "-W", "-f=${Package}\t${Version}\n"] + names[i:i + 100], timeout=20)
        for name, ver in (parse_dpkg_versions(out).items() if rc == 0 else ()):
            for s in software:
                if s["name"] == name:
                    s["version"] = ver


def _which(name):
    from shutil import which
    return which(name)


def _mac_dev_tools_missing():
    """macOS の /usr/bin にある git・python3 などは、開発ツールが無いと導入の確認画面を出すだけの見せかけ。
    無いときは /usr/bin のものを調べない（実行すると、利用者の画面にダイアログが出る）。"""
    return IS_MAC and run(["xcode-select", "-p"], timeout=10)[0] != 0


def parse_pip_json(text):
    """`pip list --format=json` の出力 → [{"eco": "PyPI", "name", "version"}]。"""
    try:
        data = json.loads(text)
    except ValueError:
        return []
    return [{"eco": "PyPI", "name": str(p.get("name", "")), "version": str(p.get("version", ""))}
            for p in data if isinstance(p, dict) and p.get("name") and p.get("version")] if isinstance(data, list) else []


def parse_npm_json(text):
    """`npm ls -g --json --depth=0` の出力 → [{"eco": "npm", "name", "version"}]。"""
    try:
        deps = json.loads(text).get("dependencies", {})
    except (ValueError, AttributeError):
        return []
    return [{"eco": "npm", "name": str(n), "version": str(v.get("version", ""))}
            for n, v in deps.items() if isinstance(v, dict) and v.get("version")] if isinstance(deps, dict) else []


def collect_libraries(report):
    """この機器に入っている Python・npm（全体に入れたもの）のライブラリ。PATH から見つかるものだけ（仮想環境の中は対象外）。"""
    from shutil import which
    found, seen = [], set()
    pythons = [[which(n), "-m", "pip", "list", "--format=json", "--disable-pip-version-check"]
               for n in ("python3", "python") if which(n) and "WindowsApps" not in which(n)]   # Store の見せかけは除く
    if IS_WINDOWS and which("py"):
        pythons.append([which("py"), "-3", "-m", "pip", "list", "--format=json", "--disable-pip-version-check"])
    cmds = [(c, parse_pip_json) for c in pythons]
    if which("npm"):
        cmds.append(([which("npm"), "ls", "-g", "--json", "--depth=0"], parse_npm_json))
    for cmd, parse in cmds:
        rc, out = run(cmd, timeout=60)
        if rc != 0:   # 取れなかったことを黙らない（黙ると、ライブラリが消えて、脆弱性の警告も消える）
            report["notes"].append("ライブラリの一覧を取得できませんでした（%s）" % os.path.basename(cmd[0]))
        for lib in parse(out) if rc == 0 else []:
            key = (lib["eco"], lib["name"].lower(), lib["version"])
            if key not in seen:
                seen.add(key)
                found.append(lib)
    report["libraries"] = sorted(found, key=lambda x: (x["eco"], x["name"].lower()))[:MAX_ITEMS]


def collect():
    report = {"v": 1, "agent": AGENT_VERSION, "host": socket.gethostname(), "os": OS_NAME,
              "collected": time.time(), "notes": [], "services": [], "software": [], "tasks": [],
              "containers": [], "versions": [], "libraries": [], "metrics": {}, "weekly": {}}
    for label, step in (("サービス・定期処理・ソフト",
                         collect_windows if IS_WINDOWS else collect_mac if IS_MAC else collect_linux),
                        ("Docker", collect_docker), ("バージョン", collect_versions), ("ライブラリ", collect_libraries),
                        ("週1回の点検", collect_weekly), ("負荷", collect_metrics)):
        try:   # どれか1つが失敗しても、ほかの項目は報告する
            step(report)
        except Exception as e:
            report["notes"].append("%sを取得できませんでした: %s" % (label, str(e)[:100]))
    for key in ("services", "software", "tasks", "containers", "libraries"):
        if len(report[key]) >= MAX_ITEMS:   # 打ち切ったことを黙っていない
            report["notes"].append("%s が多いため、先頭の %d 件だけを報告しています" % (key, MAX_ITEMS))
    return clean_all(report)


# ---- 報告 ------------------------------------------------------------------
def local_ipv4s():
    """この機器の IPv4 アドレス（ループバックと自動割当を除く）。"""
    found = set()
    if IS_MAC:
        rc, out = run(["ifconfig"], timeout=10)
        if rc == 0:
            found.update(re.findall(r"\binet (\d+\.\d+\.\d+\.\d+) ", out))
    elif not IS_WINDOWS:   # Linux は、ホスト名の引き当てだと 127.0.1.1 しか返らないことがあるので ip コマンドで読む
        rc, out = run(["ip", "-4", "-o", "addr", "show"], timeout=10)
        if rc == 0:
            found.update(re.findall(r"\binet (\d+\.\d+\.\d+\.\d+)/", out))
    try:
        found.update(i[4][0] for i in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET))
    except OSError:
        pass
    return sorted(ip for ip in found if not ip.startswith(("127.", "169.254.")))


def find_monitor(port=PORT, wait=2.0, tries=3, addrs=None):
    """同じセグメントへ問い合わせ、net_view の IP を返す。見つからなければ None。
    ネットワークカードが複数あっても届くよう、機器の IP ごとに、そこを送り元にして問い合わせる。"""
    import select
    socks = []
    for ip in (addrs if addrs is not None else local_ipv4s()) or [""]:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            s.bind((ip, 0))
            socks.append(s)
        except OSError:
            continue
    try:
        for _ in range(tries):
            for s in socks:
                try:
                    s.sendto(DISCOVER, ("255.255.255.255", port))
                except OSError:
                    pass
            deadline = time.time() + wait
            while socks and time.time() < deadline:
                try:
                    ready, _, _ = select.select(socks, [], [], max(0.0, deadline - time.time()))
                    for s in ready:
                        data, addr = s.recvfrom(64)
                        if data.startswith(REPLY):
                            return addr[0]
                except OSError:   # Windows は、届かなかった通知（ICMP）で受信が例外になることがある
                    break
        return None
    finally:
        for s in socks:
            s.close()


def send_report(ip, report, port=PORT):
    """報告を送る。返事（OK / BUSY / UNKNOWN など）を返す。"""
    # 送る直前の時刻を付ける。受信側が自分の時計と比べて、この機器の時刻のずれを知る
    body = json.dumps(dict(report, sent=time.time()), ensure_ascii=False).encode("utf-8")
    with socket.create_connection((ip, port), timeout=5) as c:
        c.settimeout(15)
        c.sendall(body)
        c.shutdown(socket.SHUT_WR)
        return c.recv(32).decode("ascii", "replace").strip()


# ---- 常駐（終了せず、決まった周期で測って報告する） -----------------------------------
FAST_EVERY = 60      # 負荷・サービス・コンテナを測って報告する周期（秒）
SLOW_EVERY = 1800    # ソフト・バージョン・定期処理・週次点検を採り直す周期（秒）
SAMPLE_EVERY = 5     # Linux で、負荷を読み取る周期（秒）。報告のたびに、その間の平均・最大を出す
MAX_PENDING = 200    # 報告できないまま溜める読み取りの上限
LOCK_PORT = 24655    # 二重起動の防止用（OS が外向き接続に割り当てる範囲の外）


def single_instance(port=LOCK_PORT):
    """同じ機器で2つ目を動かさない。取れたソケットは、終了まで持ち続ける。取れなければ None。"""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        s.bind(("127.0.0.1", port))
    except OSError:
        s.close()
        return None
    return s


class Sampler(threading.Thread):
    """Linux の負荷を一定間隔で読み、報告のたびに溜まった分を渡す。"""

    def __init__(self, stop, every=SAMPLE_EVERY):
        super().__init__(daemon=True)
        self.stop_event, self.every, self.lock, self.samples = stop, every, threading.Lock(), []

    def run(self):
        prev = None
        while not self.stop_event.is_set():
            try:
                if IS_MAC:   # macOS は、測定そのものが1〜2秒かかる（2回の読み取りの差ではなく、1回で値が出る）
                    s = mac_sample()
                    if s is not None:
                        with self.lock:
                            self.samples = (self.samples + [s])[-MAX_PENDING:]
                    self.stop_event.wait(self.every)
                    continue
                cur = linux_counters()
                if prev is not None:
                    with self.lock:
                        self.samples = (self.samples + [linux_sample(prev, cur)])[-MAX_PENDING:]
                prev = cur
            except Exception:
                prev = None
            self.stop_event.wait(self.every)

    def drain(self):
        with self.lock:
            out, self.samples = self.samples, []
        return out


class SlowCache:
    """重い項目（ソフト・バージョン・定期処理・週次点検）。採り直すまでは、前回の値を毎回の報告に載せる。"""

    def __init__(self):
        self.lock = threading.Lock()
        self.containers = []   # 直近に取得できたコンテナの一覧
        self.data = {"tasks": [], "software": [], "versions": [], "libraries": [], "weekly": {}, "notes": []}

    def refresh(self):
        report = {"notes": [], "services": [], "software": [], "tasks": [], "containers": [], "versions": [],
                  "libraries": [], "weekly": {}}
        for label, step in (("定期処理・ソフト", windows_rest if IS_WINDOWS else mac_rest if IS_MAC else linux_rest),
                            ("バージョン", collect_versions), ("ライブラリ", collect_libraries),
                            ("週1回の点検", collect_weekly)):
            try:
                step(report)
            except Exception as e:
                report["notes"].append("%sを取得できませんでした: %s" % (label, str(e)[:100]))
        with self.lock:
            self.data = {k: report[k] for k in self.data}

    def get(self):
        with self.lock:
            return dict(self.data)


def build_report(cache, sampler=None):
    """毎分の報告。サービス・コンテナ・負荷は今測り、ほかは cache の値を使う。"""
    report = {"v": 1, "agent": AGENT_VERSION, "host": socket.gethostname(), "os": OS_NAME,
              "collected": time.time(), "notes": [], "services": [], "software": [], "tasks": [],
              "containers": [], "versions": [], "libraries": [], "metrics": {}, "weekly": {}}
    def docker(r):
        if collect_docker(r) is False:   # 一時的な失敗。前回の一覧を使う（無かったことにしない）
            r["containers"] = cache.containers
        else:
            cache.containers = r["containers"]
    steps = [("サービス", windows_services if IS_WINDOWS else mac_services if IS_MAC else linux_services),
             ("Docker", docker)]
    steps.append(("負荷", (lambda r: collect_metrics(r, samples=sampler.drain())) if sampler
                  else (lambda r: collect_metrics(r, samples=windows_samples(RESIDENT_READINGS)))
                  if IS_WINDOWS else collect_metrics))
    for label, step in steps:
        try:
            step(report)
        except Exception as e:
            report["notes"].append("%sを取得できませんでした: %s" % (label, str(e)[:100]))
    slow = cache.get()
    for key in ("tasks", "software", "libraries", "weekly"):
        report[key] = slow[key]
    report["notes"] += slow["notes"]
    report["versions"] = (slow["versions"] + container_versions(report["containers"]))[:MAX_ITEMS]
    for key in ("services", "software", "tasks", "containers"):
        if len(report[key]) >= MAX_ITEMS:
            report["notes"].append("%s が多いため、先頭の %d 件だけを報告しています" % (key, MAX_ITEMS))
    return clean_all(report)


def serve(monitor=None, port=PORT, fast=FAST_EVERY, slow=SLOW_EVERY, stop=None, lock_port=LOCK_PORT):
    """終了せずに、fast 秒ごとに報告する。状態が変わったときだけ表示する（毎分のログを増やさない）。"""
    stop = stop or threading.Event()
    lock = single_instance(lock_port)
    if lock is None:
        if sys.stdout is not None and sys.stdout.isatty():   # 見張り（cron など）が毎回出すと、ログが増え続ける
            _say("すでに起動しています")
        return 0
    cache, sampler = SlowCache(), None
    if not IS_WINDOWS:
        sampler = Sampler(stop)
        sampler.start()
        stop.wait(SAMPLE_EVERY * 2 + 1)   # 最初の報告に、負荷の読み取りが入るように
    cache.refresh()

    def refresher():
        while not stop.wait(slow):
            cache.refresh()
    threading.Thread(target=refresher, daemon=True).start()
    state = {"ip": monitor, "msg": None}

    def say_once(msg):
        if msg != state["msg"]:
            state["msg"] = msg
            _say(msg)
    due = time.monotonic()
    while not stop.is_set():
        try:
            report = build_report(cache, sampler)
            ip = state["ip"] or find_monitor(port)
            if not ip:
                say_once("net_view が見つかりません（同じセグメントで起動していますか？ --monitor IP で指定もできます）")
            else:
                reply = send_report(ip, report, port)
                say_once("報告先 %s: %s" % (ip, reply))
                if reply != "OK" and not monitor:
                    state["ip"] = None   # 監視側が替わったかもしれない。次は探し直す
                elif not monitor:
                    state["ip"] = ip
        except Exception as e:
            if not monitor:
                state["ip"] = None
            say_once("送れませんでした: %s" % e)
        due += fast
        if due < time.monotonic():   # 処理が周期より長引いたときは、遅れを引きずらない
            due = time.monotonic() + 1
        stop.wait(max(0.0, due - time.monotonic()))
    return 0


# ---- 定期実行の登録 ---------------------------------------------------------
def self_command(argv=()):
    """この agent を起動するコマンド行（exe 化されていればその exe）。
    --monitor / --port は、登録した定期実行にも引き継ぐ（問い合わせが届かない環境では、これが無いと毎回失敗する）。"""
    if getattr(sys, "frozen", False):
        cmd = [sys.executable]
    else:
        exe = sys.executable
        if IS_WINDOWS:   # 30分ごとに黒い画面が出ないよう、あれば pythonw で動かす
            w = os.path.join(os.path.dirname(exe), "pythonw.exe")
            exe = w if os.path.exists(w) else exe
        cmd = [exe, os.path.abspath(__file__)]
    cmd.append("--serve")   # 登録したものは、終了せずに動き続ける
    argv = list(argv)
    for flag in ("--monitor", "--port"):
        if flag in argv and argv.index(flag) + 1 < len(argv):
            cmd += [flag, argv[argv.index(flag) + 1]]
    return cmd


WINDOWS_TASK_SETTINGS = (
    "$s = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) -AllowStartIfOnBatteries "
    "-DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew; "
    "Set-ScheduledTask -TaskName '%s' -Settings $s | Out-Null" % TASK_NAME)


def windows_install_command(cmd, system=False):
    tr = " ".join('"%s"' % c for c in cmd)
    # 常駐するので、5分ごとの起動は「落ちていたら立て直す」見張り。動いている間は、二重に起動されない
    args = ["schtasks", "/Create", "/TN", TASK_NAME, "/SC", "MINUTE", "/MO", "5", "/TR", tr, "/F"]
    if system:
        args += ["/RU", "SYSTEM"]   # 管理者のとき。ログオンしていなくても動く
    return args


def linux_units(cmd):
    import shlex
    exec_start = " ".join(shlex.quote(c) for c in cmd)   # 空白を含むパスでも壊れないように
    # 常駐。落ちても自動で立て直し、ログインしていなくても起動時に上がる
    return ("[Unit]\nDescription=net_agent (net_view への報告)\nAfter=network-online.target\nWants=network-online.target\n\n[Service]\n"
            "Type=simple\nExecStart=%s\nRestart=on-failure\nRestartSec=10\n\n[Install]\nWantedBy=multi-user.target\n"
            % exec_start)


MAC_PLIST = "/Library/LaunchDaemons/%s.plist" % TASK_NAME


def mac_plist(cmd):
    """launchd の登録。起動時に上がり、異常終了したら立て直す（二重起動で正常終了したときは再起動しない）。"""
    import plistlib
    return plistlib.dumps({
        "Label": TASK_NAME, "ProgramArguments": list(cmd), "RunAtLoad": True,
        "KeepAlive": {"SuccessfulExit": False}, "ThrottleInterval": 10,
        "EnvironmentVariables": {"PATH": MAC_PATH},   # launchd の PATH は最小限。Homebrew で入れたものも見つけられるように
        "StandardOutPath": "/var/log/net_agent.log", "StandardErrorPath": "/var/log/net_agent.log"})


def install_mac(cmd):
    if os.geteuid() != 0:
        _say("root で実行してください（例: sudo python3 %s --install）" % os.path.abspath(__file__))
        return 2
    run(["launchctl", "bootout", "system/" + TASK_NAME])   # 登録済みなら外す（無くてもよい）
    with open(MAC_PLIST, "wb") as f:
        f.write(mac_plist(cmd))
    os.chmod(MAC_PLIST, 0o644)   # launchd は、root 以外が書ける plist を受け付けない
    try:
        os.chown(MAC_PLIST, 0, 0)
    except OSError:
        pass
    for args in (["launchctl", "bootstrap", "system", MAC_PLIST], ["launchctl", "enable", "system/" + TASK_NAME],
                 ["launchctl", "kickstart", "-k", "system/" + TASK_NAME]):
        rc, out = run(args)
        for _ in range(5):   # bootout は完了を待たずに戻るので、直後の bootstrap は入出力エラーになることがある
            if rc == 0 or args[1] != "bootstrap":
                break
            time.sleep(1)
            rc, out = run(args)
        if rc != 0:
            _say("失敗: %s %s" % (" ".join(args), out.strip()))
            return 1
    _say("登録しました（常駐し、1分ごとに報告します）")
    return 0


def install(argv=()):
    cmd = self_command(argv)
    if IS_MAC:
        return install_mac(cmd)
    if IS_WINDOWS:
        import ctypes
        admin = bool(ctypes.windll.shell32.IsUserAnAdmin())
        rc, out = run(windows_install_command(cmd, system=admin))
        _say(out.strip() if rc is not None else out)
        if rc == 0:   # 既定の「72時間で停止」「バッテリー駆動では止める」を外す（常駐が勝手に止まらないように）
            rc2, out2 = _ps(WINDOWS_TASK_SETTINGS)
            if rc2 != 0:
                _say("注意: 実行時間の上限などの設定を変えられませんでした（72時間ごとに止まる場合があります）: " + out2[:120])
        if rc == 0 and not admin:
            _say("管理者でないため、ログオン中だけ動きます（常時動かすには、管理者として実行してください）")
        return 0 if rc == 0 else 1
    if os.geteuid() != 0:
        _say("root で実行してください（例: sudo python3 %s --install）" % os.path.abspath(__file__))
        return 2
    run(["systemctl", "disable", "--now", TASK_NAME + ".timer"])   # 旧い30分ごとの登録があれば外す
    try:
        os.remove("/etc/systemd/system/%s.timer" % TASK_NAME)
    except OSError:
        pass
    with open("/etc/systemd/system/%s.service" % TASK_NAME, "w", encoding="utf-8") as f:
        f.write(linux_units(cmd))
    for args in (["systemctl", "daemon-reload"], ["systemctl", "enable", TASK_NAME + ".service"],
                 ["systemctl", "restart", TASK_NAME + ".service"]):
        rc, out = run(args)
        if rc != 0:
            _say("失敗: %s %s" % (" ".join(args), out.strip()))
            return 1
    _say("登録しました（常駐し、1分ごとに報告します）")
    return 0


def main(argv):
    for stream in (sys.stdout, sys.stderr):   # 日本語のコンソールやリダイレクトでも、文字で落ちないように
        if stream is not None and hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    if "--install" in argv:
        return install(argv)
    if "--serve" in argv:
        arg = lambda flag, default: argv[argv.index(flag) + 1] if flag in argv else default   # noqa: E731
        return serve(arg("--monitor", None), int(arg("--port", PORT)), fast=int(arg("--every", FAST_EVERY)),
                     slow=int(arg("--slow-every", SLOW_EVERY)))
    report = collect()
    if "--print" in argv:
        _say(json.dumps(report, ensure_ascii=False, indent=2))
        return 0
    port = int(argv[argv.index("--port") + 1]) if "--port" in argv else PORT
    ip = argv[argv.index("--monitor") + 1] if "--monitor" in argv else find_monitor(port)
    if not ip:
        _say("net_view が見つかりません（同じセグメントで起動していますか？ --monitor IP で指定もできます）")
        return 1
    try:
        reply = send_report(ip, report, port)
    except OSError as e:
        _say("送れませんでした: %s" % e)
        return 1
    _say("報告先 %s: %s" % (ip, reply))
    return 0 if reply == "OK" else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
