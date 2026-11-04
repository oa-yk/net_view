import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def new_root(tries=4):
    """Tk を作る。この開発機では Tcl の初期化が、まれに一時的に失敗する（ウィンドウを何十回も作り直すとき）。
    失敗したら少し待って作り直す。"""
    import tkinter
    for i in range(tries):
        try:
            return tkinter.Tk()
        except tkinter.TclError:
            if i == tries - 1:
                raise
            time.sleep(0.5)
