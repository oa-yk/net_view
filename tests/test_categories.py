"""カテゴリの名称変更・追加・削除と、機器の移動。"""
import time

import pytest

from netview.engine import DEFAULT_CATEGORIES, Engine
from netview.oui import OuiDb
from netview.settings import Settings
from netview.store import Store
from netview.ui import App

from conftest import new_root
from test_engine import AP, GW, MACS, PC, PRN, FakeProber, cycle, env  # noqa: F401


def _view(eng, ip):
    return next(d for d in eng.snapshot()["devices"] if d["ip"] == ip)


def _cat_id(eng, name):
    return next(c["id"] for c in eng.snapshot()["categories"] if c["name"] == name)


def test_default_categories_exist_and_are_not_duplicated_on_reopen(env, tmp_path):
    eng, _, _ = env
    names = [c["name"] for c in eng.snapshot()["categories"]]
    assert names == [n for _, n in DEFAULT_CATEGORIES]
    Engine(Settings(), eng.store, FakeProber(), OuiDb({}), [])   # 同じ DB を開き直す
    assert len(eng.snapshot()["categories"]) == len(DEFAULT_CATEGORIES)


def test_renamed_default_category_keeps_its_name_after_reopen(env):
    eng, _, _ = env
    cid = _cat_id(eng, "PC")
    eng.store.rename_category(cid, "受付端末")
    Engine(Settings(), eng.store, FakeProber(), OuiDb({}), [])
    assert "受付端末" in [c["name"] for c in eng.snapshot()["categories"]]
    assert "PC" not in [c["name"] for c in eng.snapshot()["categories"]]


def test_device_lands_in_category_of_its_kind_by_default(env):
    eng, _, clock = env
    cycle(eng, clock)
    assert _view(eng, GW)["category"] == _cat_id(eng, "ルータ / GW / AP")


def test_new_category_is_placed_before_unknown(env):
    eng, _, _ = env
    eng.store.add_category("甲")
    eng.store.add_category("乙")
    names = [c["name"] for c in eng.snapshot()["categories"]]
    assert names[-3:] == ["甲", "乙", "種類不明"]


def test_move_to_custom_category_and_back_to_auto(env):
    eng, _, clock = env
    cycle(eng, clock)
    auto = _view(eng, PC)["category"]
    cid = eng.store.add_category("受付システム")
    assert eng.move_device(MACS[PC], cid)
    v = _view(eng, PC)
    assert v["category"] == cid and v["overridden"]
    assert eng.move_device(MACS[PC], None)
    v = _view(eng, PC)
    assert v["category"] == auto and not v["overridden"]


def test_move_to_builtin_category_changes_kind_too(env):
    eng, _, clock = env
    cycle(eng, clock)
    assert eng.move_device(MACS[PRN], _cat_id(eng, "IoT 機器"))
    v = _view(eng, PRN)
    assert v["kind"] == "iot" and v["category"] == _cat_id(eng, "IoT 機器")


def test_move_survives_later_scans(env):
    eng, _, clock = env
    cycle(eng, clock)
    cid = eng.store.add_category("経理")
    eng.move_device(MACS[PC], cid)
    cycle(eng, clock, 3)
    assert _view(eng, PC)["category"] == cid


def test_delete_custom_category_returns_devices_to_auto(env):
    eng, _, clock = env
    cycle(eng, clock)
    auto = _view(eng, PC)["category"]
    cid = eng.store.add_category("一時")
    eng.move_device(MACS[PC], cid)
    assert eng.store.delete_category(cid)
    v = _view(eng, PC)
    assert v["category"] == auto and not v["overridden"]


def test_builtin_category_cannot_be_deleted(env):
    eng, _, _ = env
    cid = _cat_id(eng, "PC")
    assert not eng.store.delete_category(cid)
    assert cid in [c["id"] for c in eng.snapshot()["categories"]]


def test_move_to_unknown_category_or_device_is_rejected(env):
    eng, _, clock = env
    cycle(eng, clock)
    assert not eng.move_device(MACS[PC], 9999)
    assert not eng.move_device("a4:ff:ff:ff:ff:ff", _cat_id(eng, "PC"))
    assert not _view(eng, PC)["overridden"]


def test_old_db_without_category_column_is_migrated(tmp_path):
    import sqlite3
    path = str(tmp_path / "old.sqlite")
    conn = sqlite3.connect(path)
    conn.execute("CREATE TABLE devices(mac TEXT PRIMARY KEY, ip TEXT, first_seen REAL, last_seen REAL, "
                 "vendor TEXT, name TEXT, ports TEXT, enriched_ts REAL, kind_auto TEXT, conf TEXT, "
                 "evidence TEXT, kind_override TEXT, note TEXT)")
    conn.execute("INSERT INTO devices(mac, ip, first_seen, last_seen) VALUES('a4:00:00:00:00:99','192.0.2.9',1,1)")
    conn.commit()
    conn.close()
    store = Store(path)
    assert store.device("a4:00:00:00:00:99")["category_id"] is None


# ---- 画面 ---------------------------------------------------------------
def _app(eng):
    pytest.importorskip("tkinter")
    root = new_root()
    root.geometry("1000x700")
    app = App(root, eng, Settings())
    app.next_scan = time.time() + 86400   # 自動巡回は起こさない
    root.update()
    app.refresh()
    root.update()
    return root, app


class _Ev:
    def __init__(self, x, y):
        self.x, self.y = x, y


def test_ui_drag_moves_device_to_other_category(env):
    eng, _, clock = env
    cycle(eng, clock)
    cid = eng.store.add_category("経理")
    root, app = _app(eng)
    try:
        pc_cat = _view(eng, PC)["category"]
        src = next(s for s in app._sections if s[2] == pc_cat)
        dst = next(s for s in app._sections if s[2] == cid)
        app._drag_start(_Ev(10, 10), MACS[PC], "x")
        app._drag_move(_Ev(100, int(dst[0]) + 20))
        app._drag_end(_Ev(100, int(dst[0]) + 20))
        assert _view(eng, PC)["category"] == cid
        assert src != dst
    finally:
        root.destroy()


def test_ui_click_without_moving_does_not_change_category(env):
    eng, _, clock = env
    cycle(eng, clock)
    root, app = _app(eng)
    opened = []
    app.detail = lambda mac: opened.append(mac)
    try:
        before = _view(eng, PC)["category"]
        app._drag_start(_Ev(10, 10), MACS[PC], "x")
        app._drag_end(_Ev(11, 11))
        assert opened == [MACS[PC]]
        assert _view(eng, PC)["category"] == before
    finally:
        root.destroy()


def test_ui_drop_on_own_category_keeps_it_automatic(env):
    eng, _, clock = env
    cycle(eng, clock)
    root, app = _app(eng)
    try:
        own = next(s for s in app._sections if s[2] == _view(eng, PC)["category"])
        app._drag_start(_Ev(10, 10), MACS[PC], "x")
        app._drag_move(_Ev(100, int(own[0]) + 20))
        app._drag_end(_Ev(100, int(own[0]) + 20))
        assert not _view(eng, PC)["overridden"]
    finally:
        root.destroy()


def test_ui_chip_tags_are_unique_for_ip_keyed_devices(env):
    eng, p, clock = env
    for ip, mac in (("192.0.2.11", "ip-192.0.2.11"), ("192.0.2.111", "ip-192.0.2.111")):
        p.pingable.add(ip)
    cycle(eng, clock)
    root, app = _app(eng)
    try:
        tags = [t for i in app.canvas.find_all() for t in app.canvas.gettags(i) if t.startswith("dev_")]
        assert len(set(tags)) == len(eng.snapshot()["devices"])
    finally:
        root.destroy()


def test_label_is_editable_survives_scans_and_blank_clears_it(env):
    eng, _, clock = env
    cycle(eng, clock)
    eng.store.set_label(MACS[PC], "  受付1番  ")
    cycle(eng, clock, 2)
    assert _view(eng, PC)["label"] == "受付1番"
    eng.store.set_label(MACS[PC], "   ")
    assert _view(eng, PC)["label"] == ""


def test_ui_chip_shows_ip_then_name_then_vendor(env):
    eng, _, clock = env
    cycle(eng, clock)
    eng.store.set_label(MACS[PC], "受付1番")
    eng.store.set_enrichment(MACS[PC], "Example Vendor Inc.", "detected-name", [], clock(), "pc", "高", [])
    root, app = _app(eng)
    try:
        texts = [app.canvas.itemcget(i, "text") for i in app.canvas.find_all()
                 if app.canvas.type(i) == "text"]
        k = texts.index(PC)
        assert texts[k + 1] == "受付1番"          # 表示名が検出した名前より優先される
        assert texts[k + 2] == "Example Vendor"   # 3行目はメーカー名
    finally:
        root.destroy()


def test_ui_long_japanese_label_stays_inside_card(env):
    eng, _, clock = env
    cycle(eng, clock)
    eng.store.set_label(MACS[PC], "あ" * 40)
    root, app = _app(eng)
    try:
        for i in app.canvas.find_all():
            if app.canvas.type(i) != "text":
                continue
            text = app.canvas.itemcget(i, "text")
            if text.startswith("あ"):
                x0, _, x1, _ = app.canvas.bbox(i)
                assert x1 - x0 <= 140, x1 - x0
                assert text.endswith("…")
                break
        else:
            raise AssertionError("表示名が描かれていない")
        app.detail(MACS[PC])   # 長い表示名でも詳細画面を開ける
    finally:
        root.destroy()


def test_rename_to_blank_is_ignored_even_without_ui(env):
    eng, _, _ = env
    cid = _cat_id(eng, "PC")
    eng.store.rename_category(cid, "   ")
    assert "PC" in [c["name"] for c in eng.snapshot()["categories"]]


def test_detail_window_is_not_opened_twice(env):
    eng, _, clock = env
    cycle(eng, clock)
    root, app = _app(eng)
    try:
        app.detail(MACS[PC])
        app.detail(MACS[PC])
        wins = [w for w in root.winfo_children() if w.winfo_class() == "Toplevel"]
        assert len(wins) == 1
    finally:
        root.destroy()


def test_ui_empty_custom_category_is_drawn_as_drop_target(env):
    eng, _, clock = env
    cycle(eng, clock)
    cid = eng.store.add_category("空のカテゴリ")
    root, app = _app(eng)
    try:
        assert cid in [s[2] for s in app._sections]
    finally:
        root.destroy()


def test_ui_rename_and_delete_via_dialogs(env, monkeypatch):
    eng, _, clock = env
    cycle(eng, clock)
    root, app = _app(eng)
    try:
        monkeypatch.setattr("netview.ui.simpledialog.askstring", lambda *a, **k: "  現場A  ")
        app.add_category()
        cid = _cat_id(eng, "現場A")
        monkeypatch.setattr("netview.ui.simpledialog.askstring", lambda *a, **k: "")
        app.rename_category(cid)                      # 空の名称は無視する
        assert "現場A" in [c["name"] for c in eng.snapshot()["categories"]]
        monkeypatch.setattr("netview.ui.simpledialog.askstring", lambda *a, **k: "現場B")
        app.rename_category(cid)
        assert "現場B" in [c["name"] for c in eng.snapshot()["categories"]]
        monkeypatch.setattr("netview.ui.messagebox.askyesno", lambda *a, **k: True)
        app.delete_category(cid)
        assert "現場B" not in [c["name"] for c in eng.snapshot()["categories"]]
    finally:
        root.destroy()
