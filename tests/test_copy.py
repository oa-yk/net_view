"""画面の内容をコピーできること（障害内容・機器ごとの情報・一覧）。"""
import pytest

from netview.settings import Settings
from netview.ui import App, device_report, status_report

from conftest import new_root
from test_agent import _report
from test_engine import MACS, PC, cycle, env  # noqa: F401
from test_required import receiver_env  # noqa: F401

NOW = 1_800_000_000.0


def _device(snap, ip):
    return next(d for d in snap["devices"] if d["ip"] == ip)


def test_device_report_has_everything_shown_on_the_detail_screen(receiver_env):
    r, eng, clock = receiver_env
    r.accept_report(PC, _report(services=[{"name": "svc-a", "display": "Svc A", "state": "failed", "path": ""}]))
    eng.set_required(MACS[PC], "service", "svc-a", True)
    d = _device(eng.snapshot(), PC)
    text = device_report(d, eng.inventory(MACS[PC]), eng.required(MACS[PC]), clock(), None, [])
    for expected in (PC, MACS[PC], "状態:", "【動作の状況】", "⚠ 失敗または再起動を繰り返しているサービスが 1 件",
                     "★サービス | svc-a", "【変更履歴】"):
        assert expected in text


def test_device_report_without_any_report_says_so(env):
    eng, _, clock = env
    cycle(eng, clock)
    d = _device(eng.snapshot(), PC)
    text = device_report(d, None, (), clock(), None, [])
    assert "この機器からの報告はまだありません" in text and PC in text


def test_status_report_lists_problems_first_then_every_device(receiver_env):
    r, eng, clock = receiver_env
    r.accept_report(PC, _report(services=[{"name": "svc-a", "display": "", "state": "failed", "path": ""}]))
    snap = eng.snapshot()
    details = {d["mac"]: (eng.inventory(d["mac"]), eng.required(d["mac"])) for d in snap["devices"]}
    text = status_report(snap, details, clock(), "最終巡回 ...")
    head, _, rest = text.partition("【全機器】")
    assert "【要対応】 1 件" in head and PC in head and "⚠ 失敗または再起動を繰り返しているサービスが 1 件" in head
    assert "最終巡回 ..." in text and rest.count("\n") >= len(snap["devices"])
    assert "\t⚠1" in rest   # 全機器の一覧にも、警告の件数が付く


def test_status_report_with_nothing_wrong(env):
    eng, _, clock = env
    cycle(eng, clock)
    snap = eng.snapshot()
    text = status_report(snap, {}, clock())
    assert "【要対応】 0 件\nなし" in text and text.count("\t") >= len(snap["devices"]) * 3


def _app(eng):
    root = new_root()
    root.withdraw()
    return root, App(root, eng, Settings())


def test_buttons_put_the_text_on_the_clipboard(receiver_env):
    pytest.importorskip("tkinter")
    r, eng, _ = receiver_env
    r.accept_report(PC, _report())
    root, app = _app(eng)
    try:
        app.refresh()
        app.copy_status()
        assert "【全機器】" in root.clipboard_get() and PC in root.clipboard_get()
        app.copy_device(MACS[PC])
        assert "【動作の状況】" in root.clipboard_get() and "AcmeSvc" in root.clipboard_get()
    finally:
        root.destroy()


def _walk(w):
    yield w
    for c in w.winfo_children():
        yield from _walk(c)


def test_detail_window_texts_are_selectable_and_the_list_copies(receiver_env):
    pytest.importorskip("tkinter")
    r, eng, _ = receiver_env
    r.accept_report(PC, _report())
    root, app = _app(eng)
    try:
        app.refresh()
        app.detail(MACS[PC])
        win = app._details[MACS[PC]]
        root.update()
        widgets = list(_walk(win))
        boxes = [w for w in widgets if w.winfo_class() == "Text"]
        assert any(PC in w.get("1.0", "end") for w in boxes)           # 概要の値は、選択できる文字
        assert any("最終報告" in w.get("1.0", "end") for w in boxes)   # 動作しているものの見出しも
        assert all(str(w.cget("state")) == "disabled" for w in boxes)   # 書き換えはできない
        tree = next(w for w in widgets if w.winfo_class() == "Treeview")
        assert str(tree.cget("selectmode")) == "extended"
        tree.selection_set(tree.get_children()[:2])
        tree.copy_selection()
        assert root.clipboard_get().count("\n") == 1                    # 選んだ2行
        assert any(w.winfo_class() == "TButton" and w.cget("text") == "全部コピー" for w in widgets)
    finally:
        root.destroy()
