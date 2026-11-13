"""agent_view: この Linux 機器だけの状態を、ブラウザで見る読み取り専用の画面。

net_agent（監視される機器から net_view へ報告する）とは別のアプリ。報告はせず、この機器の中だけで完結する。
- 127.0.0.1 でしか待ち受けない。外へは Cloudflare Tunnel で出し、Cloudflare Access の JWT を自分で検証する。
- 収集の部品は net_agent.py を使う（同じフォルダ、または1つ上のフォルダに置く）。標準ライブラリのみ。Python 3.8 以降。

使い方:
    python3 agent_view.py --team <チーム名> --aud <AUD タグ> [--port 47656]   画面を出す（終了しない）
    python3 agent_view.py --no-access-check                                    動作確認だけ（Access の検証なし。登録には使えない）
    sudo python3 agent_view.py --install --team <チーム名> --aud <AUD タグ>   systemd に常駐登録する
"""
import json
import os
import re
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
for _p in (os.path.dirname(HERE), HERE):   # 配った先（同じフォルダ）と、リポジトリの配置（1つ上）の両方
    if os.path.exists(os.path.join(_p, "net_agent.py")) and _p not in sys.path:
        sys.path.insert(0, _p)
import net_agent as agent   # noqa: E402  収集の部品（サービス・負荷・定期処理など）
try:   # サポート終了・悪用された脆弱性との照合。リポジトリでは netview/vuln.py、配った先では同じフォルダの vuln.py
    from netview import vuln
except ImportError:
    try:
        import vuln
    except ImportError:
        vuln = None

# ---- この機器だけの画面（Cloudflare Tunnel の背後に置く前提） -------------------------------
WEB_PORT = 47656   # 画面のポート（127.0.0.1 のみ）
ACCESS_HEADER = "Cf-Access-Jwt-Assertion"   # Cloudflare Access が、ログインを通った要求に付ける


def _h(v):
    import html
    return html.escape(str(v), quote=True)


def _ago(ts, now):
    try:
        sec = max(0, int(now - float(ts)))
    except (TypeError, ValueError):
        return "不明"
    if sec < 90:
        return "%d秒前" % sec
    if sec < 5400:
        return "%d分前" % (sec // 60)
    if sec < 172800:
        return "%d時間前" % (sec // 3600)
    return "%d日前" % (sec // 86400)


def _when(ts):
    try:
        return time.strftime("%Y-%m-%d %H:%M", time.localtime(float(ts))) if float(ts) > 0 else "-"
    except (TypeError, ValueError, OverflowError, OSError):
        return "-"


def _num(v):
    try:
        return float(v or 0)
    except (TypeError, ValueError):
        return 0.0


def _table(head, rows, empty="なし"):
    """rows の各セルは文字列か、(文字列, 色の class)。全て escape する。"""
    if not rows:
        return "<p class=dim>%s</p>" % _h(empty)

    def cell(c):
        if isinstance(c, tuple):
            return "<td class=\"%s\">%s</td>" % (_h(c[1]), _h(c[0]))
        return "<td>%s</td>" % _h(c)
    return "<table><tr>%s</tr>%s</table>" % (
        "".join("<th>%s</th>" % _h(c) for c in head),
        "".join("<tr>%s</tr>" % "".join(cell(c) for c in r) for r in rows))


def security_section(report, now):
    """サポート終了・悪用された脆弱性との照合結果。照合のデータが無いときは、照合できていないことを示す。"""
    found = [f for f in report.get("security") or [] if isinstance(f, dict)]
    updated = report.get("security_updated")
    head = "<h2>セキュリティ（サポート終了・悪用された脆弱性）</h2>"
    if not updated:
        return head + "<p class=warn>照合のデータをまだ取得できていません（サーバから endoflife.date と cisa.gov への HTTPS が通るか確認してください）。</p>"
    rows = [(("サポート終了" if f.get("level") == "ng" else "まもなく終了" if f.get("level") == "soon" else "要確認",
              "bad" if f.get("level") == "ng" else "warn" if f.get("level") == "soon" else ""), f.get("text", "")) for f in found]
    order = {"サポート終了": 0, "まもなく終了": 1, "要確認": 2}
    rows.sort(key=lambda r: order[r[0][0]])
    body = _table(("区分", "内容"), rows, "該当なし") if rows else "<p>問題は見つかっていません。</p>"
    return head + body + "<p class=dim>照合データの取得: %s（%s）。「要確認」は製品名が一致しただけで、該当すると断定するものではありません。</p>" % (
        _h(_when(updated)), _h(_ago(updated, now)))


def render_page(report, now=None):
    """報告（build_report の結果）をこの機器だけの HTML にする。値は全て escape する。"""
    now = time.time() if now is None else now
    if not isinstance(report, dict):
        return "<!doctype html><meta charset=utf-8><meta http-equiv=refresh content=10><title>agent_view</title><p>準備中です。しばらくしてから開き直してください。"
    m = report.get("metrics") or {}
    ago = _ago(report.get("collected"), now)
    parts = ["<h1>%s</h1><p class=dim>%s / エージェント %s / 測定 %s（%s）</p>" % (
        _h(report.get("host", "")), _h(report.get("os", "")), _h(report.get("agent", "")),
        _h(_when(report.get("collected"))), _h(ago))]
    if now - _num(report.get("collected")) > 300:
        parts.append("<p class=bad>測定が %s から更新されていません。エージェントが止まっている可能性があります。</p>" % _h(ago))
    for n in report.get("notes") or []:
        parts.append("<p class=warn>%s</p>" % _h(n))
    if "security" in report:
        parts.append(security_section(report, now))

    def pct(k):
        return "%s%%" % m[k] if k in m else "-"
    parts.append("<h2>負荷</h2>" + _table(
        ("", "CPU", "メモリ", "ディスク", "通信 (Mbps)"),
        [("いま", pct("cpu"), pct("mem"), pct("disk"), m.get("net_mbps", "-")),
         ("24時間の平均", pct("day_cpu"), pct("day_mem"), pct("day_disk"), "-"),
         ("24時間の最大", pct("day_cpu_max"), pct("day_mem_max"), pct("day_disk_max"), m.get("day_net_mbps_max", "-"))]))
    flag = lambda ok: "" if ok else "bad"   # noqa: E731
    services = report.get("services") or []
    parts.append("<h2>サービス（%d）</h2>" % len(services) + _table(
        ("状態", "名前", "説明"), [((s.get("state", ""), flag(s.get("state") == "running")), s.get("name", ""),
                                s.get("display", "")) for s in services]))
    containers = report.get("containers") or []
    parts.append("<h2>コンテナ（%d）</h2>" % len(containers) + _table(
        ("名前", "イメージ", "状態", "ポート"),
        [(c.get("name", ""), c.get("image", ""), (c.get("status", ""), flag(str(c.get("status", "")).startswith("Up"))),
          c.get("ports", "")) for c in containers]))
    tasks = report.get("tasks") or []
    task_rows = []
    for t in tasks:
        result = (t.get("result") or t.get("state") or "") + (" " + t["detail"] if t.get("detail") else "")
        # 異常は、失敗したもの（無効にしたものの古い失敗は除く）と、予定どおりでないもの。net_view の判定と合わせる
        ok = not (t.get("result") == "fail" and str(t.get("state", "")).lower() != "disabled") and not t.get("overdue")
        task_rows.append((t.get("name", ""), t.get("source", ""), (result + (" 予定超過" if t.get("overdue") else ""), flag(ok)),
                          _when(t.get("last_run")), _when(t.get("next_run"))))
    parts.append("<h2>定期処理（%d）</h2>" % len(tasks) + _table(("名前", "種類", "結果", "最終実行", "次回"), task_rows))
    weekly = report.get("weekly") or {}
    parts.append("<h2>証明書の期限</h2>" + _table(
        ("名前", "場所", "期限", "残り"),
        [(c.get("name", ""), c.get("source", ""), _when(c.get("expires")),
          ("%d日" % ((_num(c.get("expires")) - now) // 86400), flag(_num(c.get("expires")) - now > 14 * 86400))
          if _num(c.get("expires")) > 0 else "-")
         for c in weekly.get("certs") or []]))
    parts.append("<h2>ログのエラー（週1回の点検: %s）</h2>" % _h(_when(weekly.get("ts"))) + _table(
        ("発生源", "件数", "前回", "例"),
        [(l.get("name", ""), l.get("count", ""), "-" if l.get("prev") is None else l.get("prev"), l.get("sample", ""))
         for l in weekly.get("logs") or []]))
    parts.append("<h2>バージョン</h2>" + _table(
        ("名前", "バージョン"), [(v.get("name", ""), v.get("version", "")) for v in report.get("versions") or []]))
    software = report.get("software") or []
    parts.append("<details><summary>入れたソフト（%d）</summary>%s</details>" % (len(software), _table(
        ("名前", "バージョン"), [(x.get("name", ""), x.get("version", "")) for x in software])))
    style = ("body{font:14px/1.5 sans-serif;margin:16px;max-width:1000px}h1{margin:0}h2{margin:20px 0 4px;font-size:16px}"
             "table{border-collapse:collapse;width:100%}th,td{border-bottom:1px solid #8884;padding:3px 8px;text-align:left;"
             "vertical-align:top;word-break:break-all}.dim{color:#888}.bad{color:#c00;font-weight:bold}.warn{color:#b60}")
    return ("<!doctype html><meta charset=utf-8><meta name=viewport content=\"width=device-width\">"
            "<meta http-equiv=refresh content=60><title>%s</title><style>%s</style>%s"
            % (_h(report.get("host", "agent_view")), style, "".join(parts)))


def _b64(s):
    import base64
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


SHA256_PREFIX = bytes.fromhex("3031300d060960864801650304020105000420")   # PKCS#1 v1.5 の DigestInfo（SHA-256）


class AccessVerifier:
    """Cloudflare Access が付ける JWT（Cf-Access-Jwt-Assertion）を、署名・期限・発行元・aud まで検証する。
    ヘッダの有無だけでは、Access を外したときに誰でも偽のヘッダを付けて入れてしまうため。標準ライブラリだけの RS256 検証。"""
    KEYS_TTL = 3600       # 公開鍵を取り直す間隔（秒）
    KEYS_MIN_GAP = 60     # 知らない鍵 ID が来たときの、取り直しの最短間隔（秒）

    def __init__(self, team, aud, fetch=None, clock=time.time):
        team = re.sub(r"^https?://", "", team.strip()).strip("/")
        if "." not in team:
            team += ".cloudflareaccess.com"
        if not re.fullmatch(r"[A-Za-z0-9.-]+", team):
            raise ValueError("チーム名が正しくありません: %r" % team)
        self.team, self.aud, self.clock = team, aud, clock
        self.fetch = fetch or self._fetch
        self.lock, self.keys, self.fetched = threading.Lock(), {}, -1e18

    def _fetch(self):
        import urllib.request
        with urllib.request.urlopen("https://%s/cdn-cgi/access/certs" % self.team, timeout=5) as r:
            return json.loads(r.read(1 << 20).decode("utf-8"))   # 公開鍵の一覧は小さい。上限を付ける

    def _key(self, kid):
        with self.lock:
            now = self.clock()
            need = now - self.fetched > self.KEYS_TTL or (kid not in self.keys and now - self.fetched > self.KEYS_MIN_GAP)
            if need:
                self.fetched = now   # 失敗しても、すぐには繰り返さない。取得中は、ほかの要求が重ねて取りに行かない
        if need:
            try:   # 通信はロックの外で行う（遅くても、既知の鍵で検証する要求を止めない）
                keys = {k["kid"]: (int.from_bytes(_b64(k["n"]), "big"), int.from_bytes(_b64(k["e"]), "big"))
                        for k in self.fetch().get("keys", []) if k.get("kty") == "RSA"}
            except Exception:
                keys = {}
            if keys:
                with self.lock:
                    self.keys = keys
        with self.lock:
            return self.keys.get(kid)

    def verify(self, token):
        import hashlib
        import hmac
        try:
            head, body, sig = (token or "").strip().split(".")
            header, claims = json.loads(_b64(head)), json.loads(_b64(body))
            if header.get("alg") != "RS256":
                return False
            key = self._key(header.get("kid"))
            if key is None:
                return False
            n, e = key
            size = (n.bit_length() + 7) // 8
            s = int.from_bytes(_b64(sig), "big")
            if s >= n:
                return False
            digest = hashlib.sha256((head + "." + body).encode("ascii")).digest()
            tail = SHA256_PREFIX + digest
            expected = b"\x00\x01" + b"\xff" * (size - len(tail) - 3) + b"\x00" + tail
            if not hmac.compare_digest(pow(s, e, n).to_bytes(size, "big"), expected):
                return False
            now = self.clock()
            aud = claims.get("aud")
            if not isinstance(aud, (str, list)):
                return False
            return (float(claims["exp"]) > now and float(claims.get("nbf", 0)) <= now
                    and claims.get("iss") == "https://" + self.team
                    and self.aud in ([aud] if isinstance(aud, str) else aud))
        except Exception:   # 形が違うもの・変換できないものは、全て拒否
            return False


def web_allowed(headers, verifier=None):
    """Access を通った要求か。verifier が None のときは確認しない（動作確認用）。"""
    return verifier is None or verifier.verify(headers.get(ACCESS_HEADER) or "")


def _flag(argv, name):
    """name の次の値。無い・次が別のフラグのときは None。"""
    i = argv.index(name) + 1 if name in argv else len(argv)
    return argv[i] if i < len(argv) and not argv[i].startswith("--") else None


def port_arg(argv):
    """--port の指定。省くと既定（WEB_PORT）。数字でなければ 0（check_args が拒否する）。"""
    v = _flag(argv, "--port")
    if v is None:
        return WEB_PORT
    return int(v) if v.isascii() and v.isdecimal() else 0


def check_args(argv, installing=False):
    """引数の組み合わせ。誤りなら理由を返す。登録（--install）の前にも使い、動かない常駐を登録しない。"""
    if not 1 <= port_arg(argv) <= 65535:
        return "--port は 1〜65535 の数字で指定してください"
    if "--no-access-check" in argv:
        return "--no-access-check は登録には使えません（動作確認の実行だけに使います）" if installing else None
    if not (_flag(argv, "--team") and _flag(argv, "--aud")):
        return "--team（Zero Trust のチーム名）と --aud（Access アプリの AUD タグ）が要ります"
    if not re.fullmatch(r"[0-9A-Za-z_-]+", _flag(argv, "--aud")):
        return "--aud は英数字だけです（Access アプリの AUD タグをそのまま指定してください）"
    try:
        make_verifier(argv)   # チーム名の文字種など。登録してから毎回落ちる常駐にしない
    except ValueError as e:
        return str(e)
    return None


def make_verifier(argv):
    if "--no-access-check" in argv:
        return None
    return AccessVerifier(_flag(argv, "--team"), _flag(argv, "--aud"))


class LatestReport:
    """常駐の最新の報告を、画面を出すスレッドへ渡す。"""

    def __init__(self):
        self.lock, self.report = threading.Lock(), None

    def set(self, report):
        with self.lock:
            self.report = report

    def get(self):
        with self.lock:
            return self.report


def make_web(latest, port=WEB_PORT, verifier=None, clock=time.time):
    """この機器の中（127.0.0.1）だけで待ち受ける、読むだけの画面。外向きのアドレスには結べない（設定も無い）。"""
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    class Handler(BaseHTTPRequestHandler):
        server_version = "agent_view"
        timeout = 10   # 黙って接続を開いたままの要求が、スレッドを抱え続けないように

        def log_message(self, fmt, *args):
            pass

        def _send(self, code, body, ctype="text/html; charset=utf-8"):
            data = body.encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'")
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(data)

        def _handle(self):
            if not web_allowed(self.headers, verifier):
                return self._send(403, "403", "text/plain; charset=utf-8")
            if self.path.split("?", 1)[0] != "/":
                return self._send(404, "404", "text/plain; charset=utf-8")
            report = latest.get()
            try:
                page = render_page(report, clock())
            except Exception:   # 想定外の値が報告に入っていても、接続を切らずに 500 を返す
                return self._send(500, "500", "text/plain; charset=utf-8")
            return self._send(200 if report else 503, page)

        do_GET = do_HEAD = _handle

        def _refuse(self):
            self._send(405, "405", "text/plain; charset=utf-8")

        do_POST = do_PUT = do_DELETE = do_PATCH = do_OPTIONS = _refuse

    return ThreadingHTTPServer(("127.0.0.1", port), Handler)


# ---- 常駐 ---------------------------------------------------------------------
LOCK_PORT = 24656   # 二重起動の防止用（net_agent の 24655 とは別。同じ機器で両方動かせる）
UNIT = "agent_view"


def run(port=WEB_PORT, access=None, every=agent.FAST_EVERY, slow=agent.SLOW_EVERY, stop=None, lock_port=LOCK_PORT,
        ready=None, vuln_db=None):
    """画面を出し、every 秒ごとに測り直す。stop が立つまで戻らない。ready: 待ち受けを始めた画面の server を受け取る（テスト用）。
    vuln_db: 脆弱性の照合データ（省くと、このフォルダに保存して1日1回取得する。vuln.py が無いときは照合しない）。
    False を渡すと照合しない（外部へ通信しない。テスト用）。"""
    stop = stop or threading.Event()
    lock = agent.single_instance(lock_port)
    if lock is None:
        if sys.stdout is not None and sys.stdout.isatty():   # 見張りが毎回出すと、ログが増え続ける
            agent._say("すでに起動しています")
        return 0
    latest = LatestReport()
    try:
        web = make_web(latest, port, access)
    except (OSError, OverflowError) as e:
        agent._say("画面を開始できません（ポート %s）: %s" % (port, e))
        return 1
    threading.Thread(target=web.serve_forever, daemon=True).start()

    def close_web():
        stop.wait()
        web.shutdown()
        web.server_close()
    threading.Thread(target=close_web, daemon=True).start()
    agent._say("画面: http://127.0.0.1:%d/%s" % (web.server_address[1], "" if access else "（Access の確認なし）"))
    if ready:
        ready(web)
    if vuln_db is None and vuln is not None:
        vuln_db = vuln.VulnDb(HERE)
        vuln_db.start()   # 1日1回、取得して保存する（失敗しても前の内容を残し、次の周期で再試行）
    elif vuln_db is False:
        vuln_db = None
    cache, sampler = agent.SlowCache(), None
    if not agent.IS_WINDOWS:
        sampler = agent.Sampler(stop)
        sampler.start()
        stop.wait(agent.SAMPLE_EVERY * 2 + 1)   # 最初の画面に、負荷の読み取りが入るように
    cache.refresh()

    def refresher():
        while not stop.wait(slow):
            cache.refresh()
    threading.Thread(target=refresher, daemon=True).start()
    last = {"msg": None}
    due = time.monotonic()
    while not stop.is_set():
        try:
            report = agent.build_report(cache, sampler)
            if vuln_db is not None:
                try:   # 照合の不具合で、画面の更新を止めない
                    report["security"] = vuln_db.assess(report)
                    report["security_updated"] = vuln_db.updated
                except Exception:
                    pass
            latest.set(report)
            last["msg"] = None
        except Exception as e:
            msg = "測定できませんでした: %s" % e
            if msg != last["msg"]:   # 同じ失敗を毎分ログに出さない
                last["msg"] = msg
                agent._say(msg)
        due += every
        if due < time.monotonic():   # 処理が周期より長引いたときは、遅れを引きずらない
            due = time.monotonic() + 1
        stop.wait(max(0.0, due - time.monotonic()))
    if vuln_db is not None and hasattr(vuln_db, "stop"):
        vuln_db.stop()
    return 0


# ---- systemd への登録（Linux） ---------------------------------------------------
def self_command(argv=()):
    """登録する起動コマンド。--no-access-check は引き継がない（確認なしの常駐を作らない）。"""
    cmd = [sys.executable, os.path.abspath(__file__), "--port", str(port_arg(argv))]
    for flag in ("--team", "--aud"):
        if _flag(argv, flag):
            cmd += [flag, _flag(argv, flag)]
    return cmd


def unit_text(cmd):
    import shlex
    return ("[Unit]\nDescription=agent_view (この機器だけの状態画面)\nAfter=network-online.target\nWants=network-online.target\n\n"
            "[Service]\nType=simple\nExecStart=%s\nRestart=on-failure\nRestartSec=10\n\n[Install]\nWantedBy=multi-user.target\n"
            % " ".join(shlex.quote(c).replace("%", "%%").replace("$", "$$") for c in cmd))   # systemd は引用符の中でも % と $ を展開する


def install(argv):
    if not sys.platform.startswith("linux"):
        agent._say("登録は Linux（systemd）だけに対応しています")
        return 2
    if os.geteuid() != 0:
        agent._say("root で実行してください（例: sudo python3 %s --install ...）" % os.path.abspath(__file__))
        return 2
    path = "/etc/systemd/system/%s.service" % UNIT
    with open(path, "w", encoding="utf-8") as f:
        f.write(unit_text(self_command(argv)))
    for args in (["systemctl", "daemon-reload"], ["systemctl", "enable", UNIT + ".service"],
                 ["systemctl", "restart", UNIT + ".service"]):
        rc, out = agent.run(args)
        if rc != 0:
            agent._say("失敗: %s %s" % (" ".join(args), out.strip()))
            return 1
    agent._say("登録しました（%s）" % path)
    return 0


def main(argv):
    for stream in (sys.stdout, sys.stderr):   # コンソールやリダイレクトでも、文字で落ちないように
        if stream is not None and hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    problem = check_args(argv, installing="--install" in argv)
    if problem:
        agent._say(problem)
        return 2
    if "--install" in argv:
        return install(argv)
    return run(port_arg(argv), make_verifier(argv))


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
