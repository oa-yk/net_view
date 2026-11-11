"""net_view 起動。普段は最小化して常駐し、10分ごとに巡回する。"""
import os
import socket
import sys
import tkinter as tk
from tkinter import messagebox

from netview import settings as settings_mod
from netview.engine import Engine
from netview.oui import OuiDb
from netview.probe import Guard, Prober
from netview.receiver import Receiver
from netview.store import Store
from netview.runtime import make_provider
from netview.ui import App

# exe 化したときは exe の隣を基準にする（一時展開先ではなく、DB や設定を残せる場所）
BASE = os.path.dirname(os.path.abspath(sys.executable if getattr(sys, "frozen", False) else __file__))
if sys.platform == "darwin" and getattr(sys, "frozen", False):
    # .app の中には書かない。設定と DB は利用者のフォルダに置く
    BASE = os.path.expanduser("~/Library/Application Support/net_view")
    os.makedirs(BASE, exist_ok=True)
LOCK_PORT = 47653


def main():
    lock = socket.socket()
    try:
        lock.bind(("127.0.0.1", LOCK_PORT))   # 二重起動の防止
    except OSError:
        print("すでに起動しています")
        return 1

    s = settings_mod.load(BASE)
    if sys.platform == "darwin":
        s.agent_listen = False   # Mac 版は報告エージェントを使わない。自分から見える範囲だけを巡回する
        if getattr(sys, "frozen", False) and not os.path.exists(s.oui_path):
            s.oui_path = os.path.join(getattr(sys, "_MEIPASS", BASE), "data", "oui.csv")
    provider = make_provider(s)
    nets = provider()   # 空でも起動する（ネットワークが戻れば、次の巡回から観測を始める）

    try:
        guard = Guard([str(n.network) for n in nets], trace_targets=[s.trace_target])
    except ValueError:
        root = tk.Tk()
        root.withdraw()
        messagebox.showerror("net_view", "trace_target は IP アドレスで指定してください: %s" % s.trace_target)
        return 1
    engine = Engine(s, Store(s.db_path), Prober(guard), OuiDb.load(s.oui_path), nets,
                    network_provider=provider)

    receiver = Receiver(engine.store, engine.is_local, s.agent_port)
    if s.agent_listen:
        receiver.start()   # 失敗しても監視は続ける（理由は画面に出る）

    root = tk.Tk()
    App(root, engine, s, receiver)
    if "--show" not in sys.argv:
        root.iconify()   # 普段は最小化
    root.mainloop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
