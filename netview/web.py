"""ブラウザ画面の配信。画面（tkinter）と同じ engine / store を使い、JSON の API と1枚の HTML を返す。

認証は Basic 認証。書き込みの API は、別サイトのフォームからは付けられない
ヘッダ（X-NV）と JSON を必須にして、ログイン済みのブラウザを悪用した操作を防ぐ。
"""
import hashlib
import hmac
import json
import threading
import time
from base64 import b64decode
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from .present import (CHANGE_LABEL, COLORS, ITEM_LABEL, KIND_LABEL, MAX_CATEGORY_NAME, MAX_LABEL, OVERALL_COLOR,
                      OVERALL_TEXT, STATUS_LABEL, _ago, _device_label, _fmt_ts, device_report, device_rows,
                      format_changes, inventory_rows, inventory_summary, is_problem_row, short_vendor,
                      status_report, same_name_text)
from .engine import required_problems
from .webpage import PAGE

MAX_BODY = 64 * 1024
FAIL_LIMIT, FAIL_WINDOW = 10, 300       # 同じ接続元の認証失敗が、この回数を超えたら一時的に受け付けない
READ_ONLY_KINDS = ("software", "version", "metric", "check")   # 「必須」の印を付けられない種別
SCAN_KINDS = ("manual", "survey")
CSP = ("default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
       "connect-src 'self'; img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")


class Api:
    """HTTP から切り離した処理（テストしやすいよう、入力と出力は辞書）。"""

    def __init__(self, engine, settings, scheduler, receiver=None, clock=time.time):
        self.engine = engine
        self.s = settings
        self.scheduler = scheduler
        self.receiver = receiver
        self.clock = clock

    # ---- 読み取り ---------------------------------------------------
    def state(self):
        snap = self.engine.snapshot()
        now = self.clock()
        devs = snap["devices"]
        n_down = sum(1 for d in devs if d["critical"] and d["status"] == "down")
        n_warn = sum(1 for d in devs if d["critical"] and not d["icmp_blocked"] and d["status"] in ("warn", "arp"))
        n_off = sum(1 for d in devs if d["status"] == "off")
        nxt = self.scheduler.next_scan if self.scheduler else None
        cards = [dict(d, title=_device_label(d), vendor_short=short_vendor(d["vendor"])) for d in devs]
        return {
            "now": now, "overall": snap["overall"], "overall_text": OVERALL_TEXT[snap["overall"]], "ng": snap["ng"],
            "scanning": snap["scanning"] or bool(self.scheduler and self.scheduler._want),
            "last_scan": _fmt_ts(snap["last_scan"]) if snap["last_scan"] else "-",
            "next_scan": _fmt_ts(nxt) if nxt else "-",
            "blind": snap["blind"], "scan_error": snap["error"],
            "rx_error": self.receiver.error if self.receiver else None,
            "this_pc": snap["this_pc"], "gateways": snap["gateways"], "trace_target": self.s.trace_target,
            "hops": snap["hops"], "categories": snap["categories"], "devices": cards,
            "tiles": {"all": len(devs), "ok": len(devs) - n_down - n_warn - n_off, "warn": n_warn,
                      "down": n_down, "off": n_off},
        }

    def meta(self):
        return {"colors": COLORS, "status": STATUS_LABEL, "kind": KIND_LABEL, "overall_color": OVERALL_COLOR,
                "max_category": MAX_CATEGORY_NAME, "max_label": MAX_LABEL}

    def _device(self, mac):
        return next((d for d in self.engine.snapshot()["devices"] if d["mac"] == mac), None)

    def detail(self, mac):
        d = self._device(mac)
        if d is None:
            return None
        now = self.clock()
        inv = self.engine.inventory(mac)
        required = set(self.engine.required(mac))
        summary = inventory_summary(inv, now, required)
        rows = inventory_rows(inv, now, required, self.engine.network_stats(mac))
        needed = {(k, key) for k, key, _ in required_problems(inv[1], required)} if inv else set()
        items = []
        for kind, key, on, name, state in rows:
            bad = is_problem_row(kind, state) or (kind, key) in needed
            items.append({"kind": kind, "kind_label": ITEM_LABEL[kind], "key": key, "required": on, "name": name,
                          "state": state, "bad": bad, "fixed": kind in READ_ONLY_KINDS})
        items.sort(key=lambda r: not r["bad"])   # 注意が要る行を先頭へ（並びは元の順を保つ）
        return {
            "device": dict(d, title=_device_label(d)),
            "rows": device_rows(d), "evidence": d["evidence"],
            "summary": summary, "warns": [l for l in summary if l.startswith("⚠")],
            "items": items, "reporting": inv is not None,
            "changes": format_changes(self.engine.changes(mac)),
            "history": [{"ts": _fmt_ts(h["ts"]), "ok": bool(h["ok"]), "method": h["method"]}
                        for h in self.engine.history(mac, 30)],
            "categories": self.engine.snapshot()["categories"],
            "same_name": same_name_text(self.engine.same_name_devices(mac), now),
        }

    def text_status(self):
        snap = self.engine.snapshot()
        now = self.clock()
        details = {d["mac"]: (self.engine.inventory(d["mac"]), self.engine.required(d["mac"])) for d in snap["devices"]}
        st = self.state()
        return status_report(snap, details, now, info_line(st))

    def text_device(self, mac):
        d = self._device(mac)
        if d is None:
            return None
        return device_report(d, self.engine.inventory(mac), self.engine.required(mac), self.clock(),
                             self.engine.network_stats(mac), self.engine.changes(mac))

    # ---- 書き込み ---------------------------------------------------
    def save_device(self, body):
        mac = _text(body.get("mac"))
        cat = body.get("category")
        if cat is not None and (not isinstance(cat, int) or isinstance(cat, bool)):
            raise ValueError("category")
        if not self.engine.move_device(mac, cat):
            return {"ok": False, "error": "選んだカテゴリ、または機器がすでにありません。開き直してください。"}
        self.engine.store.set_label(mac, _text(body.get("label"))[:MAX_LABEL])
        self.engine.store.set_note(mac, _text(body.get("note")))
        return {"ok": True}

    def delete_device(self, body):
        if not self.engine.remove_device(_text(body.get("mac"))):
            return {"ok": False, "error": "この機器は削除できません（すでに無い、またはこの PC 自身です）。"}
        return {"ok": True}

    def set_required(self, body):
        kind, key = _text(body.get("kind")), _text(body.get("key"))
        if kind not in ITEM_LABEL or kind in READ_ONLY_KINDS or not key or self._device(_text(body.get("mac"))) is None:
            return {"ok": False, "error": "この項目は「必須」にできません。"}
        self.engine.set_required(_text(body["mac"]), kind, key, bool(body.get("on")))
        return {"ok": True}

    def scan(self, body):
        kind = _text(body.get("kind")) or "manual"
        if kind not in SCAN_KINDS:
            raise ValueError("kind")
        return {"ok": self.scheduler.request(kind) if self.scheduler else False}

    def move(self, body):
        cat = body.get("category")
        if not isinstance(cat, int) or isinstance(cat, bool):
            raise ValueError("category")
        return {"ok": self.engine.move_device(_text(body.get("mac")), cat)}

    def category(self, body):
        op, store = _text(body.get("op")), self.engine.store
        name = _text(body.get("name")).strip()[:MAX_CATEGORY_NAME]
        cat_id = body.get("id")
        if op == "add" and name:
            store.add_category(name)
        elif op == "rename" and name and isinstance(cat_id, int):
            store.rename_category(cat_id, name)
        elif op == "delete" and isinstance(cat_id, int):
            return {"ok": store.delete_category(cat_id)}
        else:
            raise ValueError("op")
        return {"ok": True}


def info_line(st):
    """画面の上部に出る状況の1行（状況のコピーの先頭にも使う）。"""
    msg = "最終巡回 %s　／　次回 %s" % (st["last_scan"], st["next_scan"])
    if st["scanning"]:
        msg = "巡回中…　／　" + msg
    if st["blind"]:
        msg += "　／　この機器のネットワークに接続できていないため観測不能（機器の停止ではありません）"
    if st["scan_error"]:
        msg += "　／　巡回エラー: " + st["scan_error"]
    if st["rx_error"]:
        msg += "　／　" + st["rx_error"]
    return msg


def _text(v):
    if v is None:
        return ""
    if not isinstance(v, str):
        raise ValueError("text")
    return v


class Throttle:
    """認証の失敗が続く接続元を、しばらく受け付けない。"""

    def __init__(self, limit=FAIL_LIMIT, window=FAIL_WINDOW, clock=time.time):
        self.limit, self.window, self.clock = limit, window, clock
        self._fails = {}
        self._lock = threading.Lock()

    def blocked(self, ip):
        with self._lock:
            now = self.clock()
            hits = [t for t in self._fails.get(ip, []) if now - t < self.window]
            self._fails[ip] = hits
            return len(hits) >= self.limit

    def fail(self, ip):
        with self._lock:
            self._fails.setdefault(ip, []).append(self.clock())

    def ok(self, ip):
        with self._lock:
            self._fails.pop(ip, None)


def check_auth(header, user, password):
    """Authorization ヘッダが正しいか（時間差で推測されないよう、固定時間で比べる）。"""
    if not header or not header.startswith("Basic "):
        return False
    try:
        got = b64decode(header[6:].strip(), validate=True).decode("utf-8")
    except Exception:
        return False
    want = "%s:%s" % (user, password)
    return hmac.compare_digest(hashlib.sha256(got.encode()).digest(), hashlib.sha256(want.encode()).digest())


def make_server(api, bind, port, user, password, throttle=None):
    throttle = throttle or Throttle()
    page = PAGE.encode("utf-8")

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        timeout = 10   # 何も送らない接続にスレッドを取られ続けない
        server_version = "net_view"
        sys_version = ""

        def log_message(self, fmt, *args):   # アクセスログは標準エラーへ出さない（静かに動く）
            pass

        def _send(self, code, data, ctype="application/json; charset=utf-8", extra=()):
            if not isinstance(data, bytes):
                data = json.dumps(data).encode("utf-8")   # ASCII のみ（報告に紛れた不正な文字でも壊れない）
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Content-Security-Policy", CSP)
            self.send_header("Referrer-Policy", "no-referrer")
            for k, v in extra:
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(data)

        def _authorized(self):
            ip = self.client_address[0]
            if throttle.blocked(ip):
                self._send(429, {"error": "認証に失敗した回数が多すぎます。しばらく待ってください。"})
                return False
            if check_auth(self.headers.get("Authorization"), user, password):
                throttle.ok(ip)
                return True
            throttle.fail(ip)
            self._send(401, {"error": "ログインが必要です"}, extra=(("WWW-Authenticate", 'Basic realm="net_view", charset="UTF-8"'),))
            return False

        def do_GET(self):
            if not self._authorized():
                return
            url = urlparse(self.path)
            q = parse_qs(url.query)
            mac = (q.get("mac") or [""])[0]
            try:
                if url.path == "/":
                    self._send(200, page, "text/html; charset=utf-8")
                elif url.path == "/api/state":
                    self._send(200, api.state())
                elif url.path == "/api/meta":
                    self._send(200, api.meta())
                elif url.path == "/api/device":
                    d = api.detail(mac)
                    self._send(200 if d else 404, d or {"error": "機器が見つかりません"})
                elif url.path == "/api/text/status":
                    self._send(200, {"text": api.text_status()})
                elif url.path == "/api/text/device":
                    t = api.text_device(mac)
                    self._send(200 if t is not None else 404, {"text": t} if t is not None else {"error": "機器が見つかりません"})
                else:
                    self._send(404, {"error": "not found"})
            except Exception as e:   # 画面側で理由が分かるよう、内部の失敗は JSON で返す
                self._send(500, {"error": "%s: %s" % (type(e).__name__, e)})

        def do_POST(self):
            if not self._authorized():
                return
            try:
                n = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                n = -1
            if not 0 <= n <= MAX_BODY:   # 大きすぎる本文は読まずに、この接続を閉じる
                self.close_connection = True
                return self._send(413, {"error": "too large"}, extra=(("Connection", "close"),))
            raw = self.rfile.read(n)   # 断るときも本文は読み捨てる（次の要求と混ざらないように）
            if self.headers.get("X-NV") != "1" or not (self.headers.get("Content-Type") or "").startswith("application/json"):
                return self._send(403, {"error": "forbidden"})
            routes = {"/api/device/save": api.save_device, "/api/device/delete": api.delete_device, "/api/required": api.set_required, "/api/scan": api.scan,
                      "/api/move": api.move, "/api/category": api.category}
            fn = routes.get(urlparse(self.path).path)
            if fn is None:
                return self._send(404, {"error": "not found"})
            try:
                body = json.loads(raw.decode("utf-8") or "{}")
                if not isinstance(body, dict):
                    raise ValueError("body")
                self._send(200, fn(body))
            except (ValueError, UnicodeDecodeError):
                self._send(400, {"error": "bad request"})
            except Exception as e:
                self._send(500, {"error": "%s: %s" % (type(e).__name__, e)})

    class Server(ThreadingHTTPServer):
        daemon_threads = True
        allow_reuse_address = True

    return Server((bind, port), Handler)
