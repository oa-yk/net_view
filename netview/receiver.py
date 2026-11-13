"""導入した機器の報告プログラム（net_agent）からの報告を受け取る。

- UDP: 「net_view はどこ？」という問い合わせに答える（同じセグメントのものだけ）。
- TCP: 報告（JSON）を受け取り、送り元 IP から機器（MAC）を引いて DB に保存する。
  名乗りは信用しない。まだ見えていない機器、監視しているセグメント外からの報告は受け付けない。
画面とは切り離してあり、どの画面（tkinter・ブラウザ）からでも同じ保存先を使う。
"""
import json
import re
import socket
import threading
import time
from typing import Callable, Optional

DISCOVER = b"NETVIEW?1"
REPLY = b"NETVIEW!1"
MAX_REPORT = 256 * 1024
MIN_INTERVAL = 30.0       # 同じ送り元からの報告は、これ未満の間隔では受け付けない（秒）
READ_DEADLINE = 10.0      # 1回の報告を読み終えるまでの総時間（少しずつ送って居座られないように）
MAX_CONNECTIONS = 8
CONTROL = re.compile("[\x00-\x1f\x7f-\x9f  ‪-‮⁦-⁩﻿]")
MAX_ITEMS = 300
# 業務と関係のない保守用の定期処理（PCが止まっていただけで「予定どおりでない」と出て、本当の警告を埋もれさせる）。
# agent 側の除外と同じ内容。古い agent の報告からも外せるよう、受け取る側でも外す
NOISE_TASKS = ("googleupdate", "microsoftedgeupdate", "onedrive", "adobe acrobat update", "platformexperiencehelper")
MAX_TEXT = 300

# 保存する項目と、各項目で受け付ける欄（これ以外は捨てる）
FIELDS = {
    "services": ("name", "display", "state", "path"),
    "software": ("name", "version", "vendor"),
    "tasks": ("name", "source", "state", "schedule", "command", "last_run", "next_run", "result", "detail",
              "overdue"),
    "containers": ("name", "image", "status", "ports", "project"),
    "versions": ("kind", "name", "version"),
    "libraries": ("eco", "name", "version"),
}


METRIC_KEYS = ("cpu", "cpu_max", "mem", "mem_max", "disk", "disk_max", "net_mbps", "net_mbps_max", "net_err",
               "day_cpu", "day_cpu_max", "day_mem", "day_mem_max", "day_disk", "day_disk_max",
               "day_net_mbps_max", "day_net_err", "day_samples")


def _metrics(v) -> dict:
    """負荷の数値だけを受け付ける（真偽値・文字列・桁外れの値は捨てる）。"""
    out = {}
    for k in METRIC_KEYS:
        x = v.get(k) if isinstance(v, dict) else None
        if isinstance(x, (int, float)) and not isinstance(x, bool) and 0 <= x < 1e9:
            out[k] = x
    return out


def _num(v):
    return v if isinstance(v, (int, float)) and not isinstance(v, bool) and -1e11 < v < 1e11 else None


def _epoch_ok(text) -> bool:
    try:
        return 0 < float(text) < 4e9
    except (TypeError, ValueError):
        return False


def _weekly(v) -> dict:
    """週1回の点検の結果。証明書の期限とログのエラー数だけを受け付ける。"""
    v = v if isinstance(v, dict) else {}
    certs = [{"name": _text(c.get("name")), "source": _text(c.get("source")), "expires": c.get("expires")}
             for c in _list(v.get("certs"))[:MAX_ITEMS] if isinstance(c, dict) and _epoch_ok(c.get("expires"))
             and isinstance(c.get("expires"), (int, float)) and not isinstance(c.get("expires"), bool)]
    logs = [{"name": _text(l.get("name")), "count": _num(l.get("count")), "prev": _num(l.get("prev")),
             "sample": _text(l.get("sample"))}
            for l in _list(v.get("logs"))[:MAX_ITEMS] if isinstance(l, dict) and _num(l.get("count")) is not None]
    ts = v.get("ts")
    return {"ts": ts if isinstance(ts, (int, float)) and not isinstance(ts, bool) and _epoch_ok(ts) else None,
            "certs": certs, "logs": logs}


def sanitize(payload) -> Optional[dict]:
    """報告を検査して、決まった形だけの辞書にする。形が違えば None。"""
    if not isinstance(payload, dict) or payload.get("v") != 1:
        return None
    collected = payload.get("collected")
    if isinstance(collected, bool) or not isinstance(collected, (int, float)) or not 0 < collected < 1e11:
        collected = None   # 巨大な数値などは受け付けない
    out = {"v": 1, "host": _text(payload.get("host")), "os": _text(payload.get("os"), 20),
           "agent": _text(payload.get("agent"), 40),   # 報告したエージェントの版（古い版は無い）
           "collected": collected, "notes": [_text(n) for n in _list(payload.get("notes"))[:20]]}
    out["metrics"] = _metrics(payload.get("metrics"))
    out["weekly"] = _weekly(payload.get("weekly"))
    out["sent"] = _num(payload.get("sent"))   # 送った時刻（機器の時計）。受信側の時計との差を、時刻のずれとして残す
    for key, fields in FIELDS.items():
        out[key] = [{f: _text(item.get(f)) for f in fields}
                    for item in _list(payload.get(key))[:MAX_ITEMS] if isinstance(item, dict)]
    out["tasks"] = [t for t in out["tasks"] if not any(n in t["name"].lower() for n in NOISE_TASKS)]
    for t in out["tasks"]:   # 時刻は、現実の範囲の数値だけを受け付ける
        for k in ("last_run", "next_run"):
            if not _epoch_ok(t[k]):
                t[k] = ""
        if t["result"] == "fail" and t["detail"].upper() == "0X800710E0":
            t["result"], t["detail"] = "running", ""   # 動いている最中の再起動が断られただけ（常駐の見張りの正常な動き）
    return out


def _list(v):
    return v if isinstance(v, list) else []


def _text(v, limit=MAX_TEXT):
    """文字列だけ受け付ける。改行・制御文字・向きを変える文字は、画面で見出しを偽装できるので取り除く。"""
    return CONTROL.sub("", v)[:limit] if isinstance(v, str) else ""


class Receiver:
    def __init__(self, store, allowed: Callable[[str], bool], port: int, clock=time.time):
        """allowed(ip): 監視しているセグメントの中の送り元か。"""
        self.store = store
        self.allowed = allowed
        self.port = port
        self.clock = clock
        self.error: Optional[str] = None
        self.received = 0
        self._last = {}
        self._stop = threading.Event()
        self._slots = threading.Semaphore(MAX_CONNECTIONS)
        self._udp = None
        self._tcp = None

    # ---- 起動・停止 -------------------------------------------------
    def start(self) -> bool:
        try:
            self._tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self._tcp.bind(("0.0.0.0", self.port))
            self._tcp.listen(16)
            self._tcp.settimeout(1.0)
            self._udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self._udp.bind(("0.0.0.0", self.port))
            self._udp.settimeout(1.0)
        except (OSError, OverflowError, TypeError, ValueError) as e:   # 設定の誤りでもアプリは落とさない
            self.error = "報告の受信を開始できません（ポート %s）: %s" % (self.port, e)
            self.stop()
            return False
        threading.Thread(target=self._serve_udp, daemon=True).start()
        threading.Thread(target=self._serve_tcp, daemon=True).start()
        return True

    def stop(self):
        self._stop.set()
        for s in (self._tcp, self._udp):
            if s is not None:
                try:
                    s.close()
                except OSError:
                    pass

    # ---- UDP: 探索への返事 ------------------------------------------
    def _serve_udp(self):
        while not self._stop.is_set():
            try:
                data, addr = self._udp.recvfrom(64)
            except socket.timeout:
                continue
            except OSError:
                return
            if data == DISCOVER and self.allowed(addr[0]):
                try:
                    self._udp.sendto(REPLY, addr)
                except OSError:
                    pass

    # ---- TCP: 報告の受信 --------------------------------------------
    def _serve_tcp(self):
        while not self._stop.is_set():
            try:
                conn, addr = self._tcp.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            if not self.allowed(addr[0]) or not self._slots.acquire(blocking=False):
                conn.close()   # 範囲外の送り元には、枠も時間も使わせない
                continue
            threading.Thread(target=self._handle, args=(conn, addr[0]), daemon=True).start()

    def _handle(self, conn, ip):
        try:
            reply = self.accept_report(ip, self._read(conn))
            conn.sendall(reply.encode("ascii"))
        except Exception:   # 不正な入力で処理が落ちても、枠は必ず返す
            pass
        finally:
            conn.close()
            self._slots.release()

    @staticmethod
    def _read(conn) -> Optional[bytes]:
        """上限までだけ、総時間 READ_DEADLINE 以内に読む。上限を超えたら None、時間切れは読めた分だけ返す。"""
        deadline = time.monotonic() + READ_DEADLINE
        buf = b""
        while True:
            left = deadline - time.monotonic()
            if left <= 0:
                return buf
            conn.settimeout(left)
            try:
                chunk = conn.recv(65536)
            except socket.timeout:
                return buf
            if not chunk:
                return buf
            buf += chunk
            if len(buf) > MAX_REPORT:
                return None

    def accept_report(self, ip: str, raw: Optional[bytes]) -> str:
        """送り元と中身を検査して保存し、返事（OK / DENIED / BUSY / TOOBIG / BAD / UNKNOWN）を返す。"""
        if not self.allowed(ip):
            return "DENIED"
        now = self.clock()
        if now - self._last.get(ip, -MIN_INTERVAL) < MIN_INTERVAL:
            return "BUSY"
        if raw is None:
            return "TOOBIG"
        try:
            report = sanitize(json.loads(raw.decode("utf-8")))
        except (ValueError, UnicodeDecodeError, RecursionError):   # 深く入れ子にした JSON は RecursionError になる
            report = None
        if report is None:
            return "BAD"
        mac = self.store.mac_by_ip(ip)
        if mac is None:
            return "UNKNOWN"   # まだ巡回で見えていない機器。次の定期実行で受け付ける
        report["clock_offset"] = round(report["sent"] - now, 1) if report.get("sent") else None
        self.store.save_inventory(mac, now, json.dumps(report))   # ASCII に直して保存（特殊な文字で書き込みが失敗しない）
        self._last[ip] = now   # 受け付けたときだけ間隔を測る（不正な送信で、本物の報告を妨げられないように）
        self.received += 1
        return "OK"
