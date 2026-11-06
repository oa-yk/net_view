"""net_view のブラウザ版。画面を持たない機器（Linux サーバーなど）で常駐させ、ブラウザから見る。

Windows の画面版（上の階層の main.py）とは別の入口で、同じ netview パッケージを使う。
設定・DB・password は、この web フォルダ（または環境変数 NETVIEW_HOME）に置く。
"""
import os
import signal
import socket
import sys
import threading

HERE = os.path.dirname(os.path.abspath(sys.executable if getattr(sys, "frozen", False) else __file__))
for _p in (HERE, os.path.dirname(HERE)):   # 同じ場所、または一つ上の階層にある netview パッケージを使う
    if os.path.isdir(os.path.join(_p, "netview")) and _p not in sys.path:
        sys.path.insert(0, _p)

from netview import settings as settings_mod
from netview.engine import Engine
from netview.notify import Notifier, send_test
from netview.oui import OuiDb
from netview.probe import Guard, Prober
from netview.receiver import Receiver
from netview.runtime import Scheduler, load_password, make_provider
from netview.store import Store
from netview.vuln import VulnDb
from netview.web import Api, make_server

BASE = os.environ.get("NETVIEW_HOME") or HERE   # 設定・DB の置き場所
LOCK_PORT = int(os.environ.get("NETVIEW_LOCK_PORT") or 47653)   # tkinter 版と同じ。同じ DB を2つが同時に使わないようにする


def main():
    if "--notify-test" in sys.argv:   # 通知設定の確認（AI とメールを1回ずつ使う）
        s = settings_mod.load(BASE)
        print("送信しました。使った AI: %s" % send_test(s, BASE))
        return 0
    lock = socket.socket()
    try:
        lock.bind(("127.0.0.1", LOCK_PORT))
    except OSError:
        print("すでに起動しています（net_view または net_view_web）", file=sys.stderr)
        return 1

    s = settings_mod.load(BASE)
    provider = make_provider(s)
    nets = provider()   # 空でも起動する（ネットワークが戻れば、次の巡回から観測を始める）
    try:
        guard = Guard([str(n.network) for n in nets], trace_targets=[s.trace_target])
    except ValueError:
        print("trace_target は IP アドレスで指定してください: %s" % s.trace_target, file=sys.stderr)
        return 1
    engine = Engine(s, Store(s.db_path), Prober(guard), OuiDb.load(s.oui_path), nets, network_provider=provider)
    vuln = VulnDb(BASE)
    engine.vuln = vuln
    vuln.start()
    receiver = Receiver(engine.store, engine.is_local, s.agent_port)
    if s.agent_listen:
        receiver.start()   # 失敗しても監視は続ける（理由は画面に出る）
    scheduler = Scheduler(engine, s.interval_minutes)
    scheduler.start()

    notifier = Notifier(engine, s, BASE) if s.notify_enabled else None
    if notifier:
        notifier.start()

    password = load_password(s, BASE)
    server = make_server(Api(engine, s, scheduler, receiver), s.web_bind, s.web_port, s.web_user, password)
    stop = threading.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda *_: stop.set())
    threading.Thread(target=server.serve_forever, daemon=True).start()
    print("net_view_web: http://%s:%d/  ユーザー名 %s（パスワードは設定の web_password、または %s）" % (
        s.web_bind, s.web_port, s.web_user, os.path.join(BASE, "web_password.txt")), flush=True)
    stop.wait()
    server.shutdown()
    scheduler.stop()
    if notifier:
        notifier.stop()
    receiver.stop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
