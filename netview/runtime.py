"""画面に依存しない実行部分（対象セグメントの決定、定期巡回、ブラウザ画面のログイン情報）。"""
import ipaddress
import os
import secrets
import threading
import time

from .sysinfo import local_networks


def make_provider(s):
    """設定で除外されたネットワークを除いた、この機器の所属セグメントを返す関数。"""
    excluded = [ipaddress.ip_network(n) for n in s.exclude_networks]

    def provider():
        return [n for n in local_networks(s.include_virtual) if n.network not in excluded]
    return provider


def load_password(s, base_dir):
    """ブラウザ画面のパスワード。設定に無ければ作って、本人だけが読めるファイルへ保存する。"""
    if s.web_password:
        return s.web_password
    path = os.path.join(base_dir, "web_password.txt")
    if os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            text = f.read().strip()
        if text:
            return text
    text = secrets.token_urlsafe(12)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(text + "\n")
    return text


class Scheduler:
    """巡回を一定間隔で、また依頼されたときに、1本のスレッドで実行する。"""

    def __init__(self, engine, interval_minutes, clock=time.time):
        self.engine = engine
        self.interval = interval_minutes * 60
        self.clock = clock
        self.next_scan = 0.0   # 起動直後に1回巡回する
        self._wake = threading.Event()
        self._want = None
        self._stop = False
        self._busy = False   # 依頼を受けてから、巡回が終わるまで
        self._lock = threading.Lock()
        self._thread = threading.Thread(target=self._loop, daemon=True)

    def start(self):
        self._thread.start()

    def stop(self):
        self._stop = True
        self._wake.set()

    def request(self, kind):
        """巡回を依頼する。実行中、または依頼済みなら False。"""
        with self._lock:
            if self.engine.scanning or self._want or self._busy:
                return False
            self._want = kind
        self._wake.set()
        return True

    def _loop(self):
        while not self._stop:
            now = self.clock()
            with self._lock:
                kind, self._want = self._want, None
                if kind is None and now >= self.next_scan:
                    kind = "auto"
                self._busy = kind is not None
            if kind is not None:
                self.next_scan = self.clock() + self.interval
                try:
                    self.engine.run(kind)   # 失敗は engine.last_error に残り、画面に表示される
                finally:
                    self._busy = False
                continue
            self._wake.wait(timeout=max(1.0, min(5.0, self.next_scan - now)))
            self._wake.clear()
