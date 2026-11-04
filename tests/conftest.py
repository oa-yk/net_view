import gc
import os
import sys
import time

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


@pytest.fixture(autouse=True)
def collect_tk_objects_on_main_thread():
    """壊した Tk の部品(StringVar など)は、回収されるときに Tcl を呼ぶ。別スレッド(巡回の作業スレッド)で
    回収されると Windows ではプロセスごと落ちるので、各テストの後に、メインスレッドで回収を済ませる。"""
    yield
    gc.collect()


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
