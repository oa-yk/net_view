"""画面に依存しない表示用の部品（tkinter の画面とブラウザの画面で共通）。"""
import re
import time

from .engine import (inventory_problems, CERT_WARN_DAYS, CLOCK_WARN, LOAD_WARN, NET_ERR_WARN, STALE_AFTER, cert_days,
                     clock_problem, inventory_alerts, item_key, log_surges, required_problems)

# ---- 配色（ダークテーマ） -------------------------------------------------
BG = "#0f1420"          # 画面全体
BG_HEAD = "#151b2b"     # ヘッダ
CARD = "#1c2336"        # 機器カード
CHIP_BASE = "#262f48"   # 機器カードの地の色（状態の色を混ぜる前）
EDGE = "#2b3550"        # カードの枠
LINE = "#2a3350"        # 区切り線・つなぎ線
TEXT = "#e8ecf6"
MUTED = "#8c97b5"
INK = "#0b1020"         # 明るい色の上に載せる文字

COLORS = {
    "up": "#34d399", "arp": "#fbbf24", "warn": "#fb923c", "down": "#f87171",
    "off": "#6b7592", "unknown": "#6b7592", "seen": "#60a5fa",
}
STATUS_LABEL = {
    "up": "正常", "arp": "ping不応答（ARPのみ）", "warn": "応答なし（確認中）",
    "down": "停止", "off": "停止中（普段から電源OFF）", "unknown": "未確認",
}
KIND_LABEL = {
    "router": "ルータ / GW / AP", "ap": "無線LAN アクセスポイント", "printer": "プリンター / 複合機",
    "pc": "PC", "iot": "IoT 機器", "vm": "仮想マシン", "unknown": "種類不明",
}
MAX_CATEGORY_NAME = 30
MAX_LABEL = 40
DRAG_MIN = 6   # これ以上動かしたらドラッグとみなす（それ未満はクリック＝詳細表示）
OVERALL_TEXT = {"ok": "正常", "warn": "注意", "ng": "異常"}
OVERALL_COLOR = {"ok": COLORS["up"], "warn": COLORS["warn"], "ng": COLORS["down"]}
CHIP_W, CHIP_H, GAP = 178, 66, 8
FONT = "Meiryo UI"
_SUFFIX = re.compile(
    r"[,.\s]*\b(co\.?,?\s*ltd\.?|inc\.?|corporation|corp\.?|limited|ltd\.?|llc|gmbh|"
    r"technology|technologies|electronics|company|co\.)\s*$", re.I)


def short_vendor(vendor):
    """メーカー名の末尾（Inc. / Co., Ltd. など）を省いて短くする。"""
    if not vendor:
        return ""
    prev = None
    while prev != vendor:
        prev, vendor = vendor, _SUFFIX.sub("", vendor).strip(" ,.")
    return vendor



def _clip(text, n):
    return text if len(text) <= n else text[: n - 1] + "…"


def same_name_text(found, now):
    """同じ名前の他の記録の説明（無ければ空）。どれを消すかは、人が決める。"""
    if not found:
        return ""
    lines = ["%s（MAC %s、%s、最後に見えたのは%s）" % (f["ip"], f["mac"], "報告あり" if f["reporting"] else "報告なし",
                                              _ago(now - f["last_seen"]) if f["last_seen"] else "不明") for f in found]
    return "\n".join(lines) + "\n古い記録が残っているだけなら、そちらを削除できます（いまも見えている機器は、次の巡回でまた現れます）"


def _device_label(d):
    """ドラッグ中の表示などに使う、機器を指す短い名前。"""
    return d["label"] or d["name"] or d["ip"] or d["mac"]


def _fmt_ts(ts):
    try:   # 桁外れの値（壊れた報告）でも、画面が例外にならないように
        return time.strftime("%m/%d %H:%M:%S", time.localtime(ts)) if ts else "-"
    except (OverflowError, OSError, ValueError):
        return "不明"


def _fmt_date(ts):
    try:
        return time.strftime("%Y/%m/%d", time.localtime(ts))
    except (OverflowError, OSError, ValueError):
        return "不明"


SERVICE_MARK = {"running": "●", "failed": "✕ 失敗", "restarting": "△ 再起動を繰り返し", "stopped": "○ 停止中"}


RESULT_LABEL = {"ok": "成功", "ran": "実行された記録あり（成功かどうかは不明）", "fail": "失敗", "running": "実行中",
                "never": "実行の記録がありません", "unknown": "結果は不明"}


def _epoch_text(value):
    try:
        v = float(value)
    except (TypeError, ValueError):
        return None
    return v if 0 < v < 4e9 else None   # 西暦2096年まで。それ以外は壊れた値として扱う


def task_status(t, now):
    """定期処理の「最終実行・結果」の1行。報告に無い（古い agent の）ものは何も出さない。"""
    if "result" not in t:
        return ""
    last = _epoch_text(t.get("last_run"))
    parts = ["最終実行 %s（%s）" % (_fmt_ts(last), _ago(now - last)) if last else "最終実行 不明"]
    parts.append(RESULT_LABEL.get(t["result"], t["result"]) + ("（%s）" % t["detail"] if t.get("detail") else ""))
    if t.get("overdue") == "1":
        parts.insert(0, "⚠ 予定どおりに実行されていません")
    elif t["result"] == "fail" and str(t.get("state", "")).lower() != "disabled":   # 無効にしたものの古い失敗は、警告にしない
        parts.insert(0, "⚠")
    return "  ".join(parts)


ITEM_LABEL = {"service": "サービス", "container": "コンテナ", "task": "定期処理", "software": "導入ソフト",
              "version": "バージョン", "metric": "負荷", "check": "点検"}
CHANGE_LABEL = {"os": "OS", "runtime": "ミドル", "container": "コンテナ", "software": "ソフト", "port": "公開"}


def device_rows(d):
    """機器の概要の行 [(項目, 値)]。詳細画面とコピーで同じ内容を使う。"""
    avail = "-" if d["avail"] is None else "%.0f%%（直近7日, %d回）" % (d["avail"] * 100, d["samples"])
    return [
        ("IP", d["ip"]), ("MAC", d["mac"]), ("メーカー", d["vendor"] or "不明"),
        ("検出した名前", d["name"] or "-"), ("状態", STATUS_LABEL.get(d["status"], d["status"])),
        ("稼働率", avail), ("常時稼働として監視", "はい" if d["critical"] else "いいえ"),
        ("開いているポート", ", ".join(map(str, d["ports"])) or "なし／未確認"),
        ("推定の種類", "%s（確度 %s）" % (KIND_LABEL.get(d["auto_kind"] or "unknown"), d["conf"])),
    ]


def device_report(d, inv, required, now, net=None, changes=()):
    """1台の機器の、画面に出ている内容をすべて文章にする（コピー用）。"""
    lines = ["■ %s" % _device_label(d)]
    lines += ["%s: %s" % (k, v) for k, v in device_rows(d)]
    if d["evidence"]:
        lines.append("根拠: " + " / ".join(d["evidence"]))
    if d["note"]:
        lines.append("役割・止まったときの影響: " + d["note"])
    lines += ["", "【動作の状況】"] + inventory_summary(inv, now, required)
    for kind, _, on, name, state in inventory_rows(inv, now, required, net):
        lines.append("  %s%s | %s | %s" % ("★" if on else "", ITEM_LABEL[kind], name, state))
    lines += ["", "【変更履歴】", format_changes(list(changes))]
    return "\n".join(lines)


def status_report(snap, details, now, header=""):
    """全体の状況（障害内容を先頭に、全機器を続けて）の文章。details は {mac: (報告, 必須の印)}。"""
    lines = ["net_view 状況  %s" % _fmt_ts(now), "全体: %s%s" % (OVERALL_TEXT[snap["overall"]],
                                                              " %d" % snap["ng"] if snap["ng"] else "")]
    if header:
        lines.append(header)
    problems = []
    for d in snap["devices"]:
        inv, required = details.get(d["mac"], (None, ()))
        warns = [l for l in inventory_summary(inv, now, required) if l.startswith("⚠")] if inv else []
        stopped = d["critical"] and d["status"] in ("down", "warn", "arp") and not (d["status"] == "arp" and d["icmp_blocked"])
        if stopped or warns:
            head = "・%s（%s）" % (_device_label(d), STATUS_LABEL.get(d["status"], d["status"]))
            problems.append("\n".join([head] + ["    " + w for w in warns]))
    lines += ["", "【要対応】 %d 件" % len(problems)] + (problems or ["なし"])
    lines += ["", "【全機器】 %d 台" % len(snap["devices"])]
    for d in snap["devices"]:
        lines.append("%s\t%s\t%s\t%s%s" % (d["ip"] or d["mac"], STATUS_LABEL.get(d["status"], d["status"]),
                                           d["label"] or d["name"] or "（名前なし）", d["vendor"] or "メーカー不明",
                                           "\t⚠%d" % d["alerts"] if d["alerts"] else ""))
    return "\n".join(lines)


def format_changes(changes):
    """変更の履歴（新しい順）を、1行ずつの文章に。"""
    if not changes:
        return "記録された変更はまだありません。\n（OS・ミドル・ソフトのバージョンが変わる、ソフトが増減すると、ここに残ります）"
    lines = []
    for c in changes:
        what = ("追加   %s" % c["new"] if not c["old"] else "削除   %s" % c["old"] if not c["new"]
                else "%s → %s" % (c["old"], c["new"]))
        lines.append("%s  %-6s  %s  %s" % (_fmt_ts(c["ts"]), CHANGE_LABEL.get(c["kind"], c["kind"]), c["name"], what))
    return "\n".join(lines)


def _problem_name(item):
    if "state" in item and "source" not in item:   # サービス
        return "%s（%s）" % (item["name"], SERVICE_MARK.get(item["state"], item["state"]).lstrip("✕△○● "))
    why = item.get("detail") if item.get("result") == "fail" and item.get("detail") else ""
    return "%s（%s）" % (item["name"], why) if why else item["name"]


def is_problem_row(kind, state):
    """一覧の行が注意を要するか（印は、行の文字に含まれる ⚠ ✕ △ から判断する）。"""
    if state.endswith("報告に見当たりません"):
        return True
    if kind == "service":
        return state.startswith(("✕", "△"))
    return "⚠" in state


def inventory_summary(inv, now, required=()):
    """「動いているもの」の見出し部分（最終報告の時刻と、注意が要ること）。inv は (報告時刻, 内容) か None。"""
    if inv is None:
        return ["この機器からの報告はまだありません。",
                "net_agent を入れると、動いているサービス・コンテナ・定期処理・導入ソフトが表示されます。"]
    ts, d = inv
    lines = ["最終報告 %s（%s）" % (_fmt_ts(ts), _ago(now - ts))]
    if now - ts > STALE_AFTER:
        lines.append("※ 報告が止まっています。この内容は古い可能性があります。")
    svc, late, bad = inventory_problems(d)
    for items, text in ((svc, "失敗または再起動を繰り返しているサービス"), (late, "予定どおりに実行されていない定期処理"),
                        (bad, "直近の実行に失敗した定期処理")):
        if items:   # 件数だけでなく、どれなのかを示す（一覧でも、同じ行に印を付ける）
            lines.append("⚠ %sが %d 件あります: %s" % (text, len(items), "、".join(
                _problem_name(i) for i in items[:5]) + (" ほか" if len(items) > 5 else "")))
    lines += load_warnings(d.get("metrics", {}))
    lines += check_warnings(d, now)
    for kind, key, reason in required_problems(d, required):
        lines.append("⚠ 必須の%s「%s」: %s" % (ITEM_LABEL[kind], key.split("|")[0], reason))
    lines += ["※ " + f["text"] for f in d.get("security", []) if f["level"] == "info"]
    lines += ["※ " + n for n in d.get("notes", [])]
    return lines


def metric_rows(m, net=None):
    """負荷の行 [(識別, 名前, 状態)]。m は報告の metrics、net は監視 PC から見た応答（engine.network_stats）。"""
    def line(now_v, mx, day, day_max, unit="%"):
        text = "現在 %s%s" % (now_v, unit)
        if day is not None:
            text += "   24時間 平均 %s%s / 最大 %s%s" % (day, unit, day_max, unit)
        return text
    rows = []
    if "cpu" in m:
        rows.append(("cpu", "CPU", line(m["cpu"], m.get("cpu_max", m["cpu"]), m.get("day_cpu"), m.get("day_cpu_max"))))
    if "mem" in m:
        rows.append(("mem", "メモリ", line(m["mem"], m.get("mem_max", m["mem"]), m.get("day_mem"), m.get("day_mem_max"))))
    if "disk" in m:
        rows.append(("disk", "ディスクの混み具合", line(m["disk"], m.get("disk_max", m["disk"]), m.get("day_disk"),
                                                       m.get("day_disk_max"))))
    if "net_mbps" in m:
        rows.append(("netif", "ネットワーク（この機器）", "転送 %s Mbps   エラー %s 件（24時間 %s 件）" % (
            m["net_mbps"], m.get("net_err", 0), m.get("day_net_err", m.get("net_err", 0)))))
    if net:
        fail = 100.0 * (net["n"] - net["ok"]) / net["n"]
        rtt = "応答時間 平均 %.0f ms / 最大 %.0f ms   " % (net["avg"], net["max"]) if net["avg"] is not None else ""
        rows.append(("netmon", "ネットワーク応答（監視PCから）", "%s失敗 %.0f%%（24時間, %d回）" % (rtt, fail, net["n"])))
    return rows


def check_rows(d, now):
    """週1回の点検と時刻のずれの行 [(識別, 名前, 状態)]。"""
    rows = []
    for name, source, days in cert_days(d, now):
        served = source.startswith("ポート")   # 提示中のものだけ警告する（ストアの古い証明書は参考として載せる）
        when = "期限切れ（%d日前）" % -int(days) if days < 0 else "あと %d 日" % int(days)
        warn = "⚠ " if served and days <= CERT_WARN_DAYS else ""
        rows.append(("cert|%s|%s" % (name, source), "証明書", "%s%s（%s）  期限 %s（%s）" % (
            warn, name, source, _fmt_date(now + days * 86400), when)))
    surges = {n for n, _, _ in log_surges(d)}
    for l in d.get("weekly", {}).get("logs", []):
        prev = "前の週 %d 件" % l["prev"] if l.get("prev") is not None else "前の週は不明"
        sample = "  ▶ 直近: %s" % l["sample"] if l.get("sample") else ""
        rows.append(("log|" + l["name"], "ログのエラー（直近7日）",
                     "%s%s  %d 件（%s）%s" % ("⚠ 急増  " if l["name"] in surges else "", l["name"], l["count"], prev,
                                          sample)))
    rows.append(("agent", "エージェントの版", d.get("agent") or "不明（版を報告しない古いエージェント）"))
    off = d.get("clock_offset")
    if off is not None:
        rows.append(("clock", "時刻のずれ（監視PCとの差）", "%s%+.1f 秒%s" % (
            "⚠ " if abs(off) >= CLOCK_WARN else "", off, "  （この機器の時計が進んでいます）" if off >= CLOCK_WARN else
            "  （この機器の時計が遅れています）" if off <= -CLOCK_WARN else "")))
    ts = d.get("weekly", {}).get("ts")
    if ts:
        rows.append(("weekly", "点検の実施（週1回）", "%s（%s）" % (_fmt_ts(ts), _ago(now - ts))))
    return rows


def check_warnings(d, now):
    out = []
    for name, source, days in cert_days(d, now, served_only=True):
        if days < 0:
            out.append("⚠ 証明書「%s」（%s）は、期限が切れています" % (name, source))
        elif days <= CERT_WARN_DAYS:
            out.append("⚠ 証明書「%s」（%s）は、あと %d 日で期限が切れます" % (name, source, int(days)))
    out += ["⚠ " + f["text"] for f in d.get("security", []) if f["level"] in ("ng", "soon")]
    out += ["⚠ ログのエラーが急に増えています: %s（%d 件、前の週は %d 件）" % s for s in log_surges(d)]
    if clock_problem(d, CLOCK_WARN):
        out.append("⚠ この機器の時計が、監視PCと %d 秒ずれています" % abs(int(d["clock_offset"])))
    return out


def load_warnings(m):
    """直近24時間の負荷が高めのとき、その知らせ。"""
    out = []
    for key, limit, label in LOAD_WARN:
        if m.get(key, 0) >= limit:
            out.append("⚠ 直近24時間の%sが %s%% と高めです（遅くなる原因になります）" % (label, m[key]))
    if m.get("day_net_err", 0) >= NET_ERR_WARN:
        out.append("⚠ 直近24時間に、ネットワークのエラーが %d 件ありました（配線・機器の不調の疑い）" % m["day_net_err"])
    return out


COMPONENT_NAME = re.compile(
    r"Targeting Pack|\.NET Framework [\d.]+ SDK|SQL Server .*(Management Objects|管理オブジェクト|T-SQL|ScriptDom|CLR Types|"
    r"Native Client|Command Line Utilities|Compact|LocalDB|Data Tools)|Visual Studio (Installer|Setup)|"
    r"Application Insights|Entity Framework|Help Viewer|ヘルプ ビューアー|Compatibility (Fix )?Database|Update Health|"
    r"SSDT|Web Deploy|Language Pack|言語パック|Version Manager|正常性チェック", re.I)


def is_component(s):
    """OS や開発環境に付いてくる部品（利用者が自分で選んで入れたのではないもの）。メーカーが Microsoft のものだけ。"""
    vendor, name = (s.get("vendor") or "").lower(), s.get("name") or ""
    if not vendor:   # メーカー不明のものは、互換性データベースだけ（利用者のソフトを隠さない）
        return bool(re.search(r"Compatibility (Fix )?Database", name, re.I))
    return vendor.startswith("microsoft") and bool(COMPONENT_NAME.search(name))


def inventory_rows(inv, now, required=(), net=None):
    """一覧の行 [(種別, 識別, 必須か, 名前, 状態)]。必須の印が付いているのに報告に無いものも、外せるよう載せる。"""
    if inv is None:
        return []
    d = inv[1]
    rows = []
    for s in d.get("services", []):
        extra = "（%s）" % s["display"] if s["display"] and s["display"] != s["name"] else ""
        rows.append(("service", item_key("service", s), s["name"], SERVICE_MARK.get(s["state"], "○ 停止中") + extra))
    for c in d.get("containers", []):
        rows.append(("container", item_key("container", c), c["name"], "  ".join(
            x for x in (c["image"], c["status"], c["ports"], "[%s]" % c["project"] if c["project"] else "") if x)))
    for t in d.get("tasks", []):
        off = "【無効】" if t["state"].lower() == "disabled" else ""
        state = "%s  %s" % (off + t["schedule"], t["command"])
        status = task_status(t, now)
        rows.append(("task", item_key("task", t), "%s（%s）" % (t["name"], t["source"]),
                     state.strip() + ("   ▶ " + status if status else "")))
    for v in d.get("versions", []):
        if v["kind"] != "container":   # コンテナのイメージは、コンテナの行に出ている
            rows.append(("version", v["kind"] + "|" + v["name"], v["name"], v["version"]))
    rows += [("metric", key, name, state) for key, name, state in metric_rows(d.get("metrics", {}), net)]
    rows += [("check", key, name, state) for key, name, state in check_rows(d, now)]
    parts = []   # OS・開発環境に付いてくる部品は、1行にまとめる（照合は報告の全件で行っている）
    for s in d.get("software", []):
        if is_component(s):
            parts.append(s["name"])
            continue
        rows.append(("software", s["name"], s["name"], "  ".join(
            x for x in (s["version"], "/ %s" % s["vendor"] if s["vendor"] else "") if x)))
    if parts:
        rows.append(("software", "components", "付属・部品（%d件）" % len(parts), "、".join(parts)))
    for lib in d.get("libraries", []):
        rows.append(("software", "lib|%s|%s" % (lib["eco"], lib["name"]), "[%s] %s" % (lib["eco"], lib["name"]), lib["version"]))
    present = {(k, key) for k, key, _, _ in rows}
    for kind, key in sorted(required):
        if (kind, key) not in present:
            rows.append((kind, key, key.split("|")[0], "報告に見当たりません"))
    return [(k, key, (k, key) in required, name, state) for k, key, name, state in rows]


def _ago(sec):
    sec = max(0, int(sec))
    if sec < 3600:
        return "%d分前" % (sec // 60)
    if sec < 86400:
        return "%d時間前" % (sec // 3600)
    return "%d日前" % (sec // 86400)
