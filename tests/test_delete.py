"""機器の削除と、同じ名前の記録の目印。詳細のアラートはタブに出す。"""
import json

from netview.settings import Settings
from netview.web import Api
from netview.webpage import PAGE

from test_agent import _report
from test_engine import MACS, PC, PRN, env  # noqa: F401
from test_required import receiver_env  # noqa: F401


class FakeScheduler:
    next_scan = 0.0
    _want = None

    def request(self, kind):
        return True


def _api(receiver_env):
    r, eng, clock = receiver_env
    return r, eng, Api(eng, Settings(), FakeScheduler(), r, clock=clock)


def test_removing_a_device_removes_its_report_marks_and_history(receiver_env):
    r, eng, _ = receiver_env
    r.accept_report(PC, _report())
    mac = MACS[PC]
    eng.set_required(mac, "service", "AcmeSvc", True)
    eng.store.add_change(mac, 1.0, "software", "x", "1", "2")
    assert eng.remove_device(mac) is True
    assert eng.store.device(mac) is None and eng.inventory(mac) is None
    assert not eng.required(mac) and eng.changes(mac) == []
    assert all(d["mac"] != mac for d in eng.snapshot()["devices"])
    assert MACS[PRN] in {d["mac"] for d in eng.snapshot()["devices"]}   # 他の機器は残る


def test_unknown_devices_and_this_pc_cannot_be_removed(receiver_env):
    _, eng, _ = receiver_env
    own = next(d["mac"] for d in eng.store.devices() if d["mac"].startswith("self-"))
    assert eng.remove_device(own) is False and eng.store.device(own) is not None
    assert eng.remove_device("no-such") is False


def test_devices_with_the_same_reported_name_are_pointed_out(receiver_env):
    r, eng, clock = receiver_env
    r.accept_report(PC, _report(host="Pc-One.local"))
    r.accept_report("192.0.2.30", _report(host="pc-one"))   # 同じ名前（大小文字・ドメインの違いは同じとみなす）
    other = MACS[PRN]
    found = eng.same_name_devices(MACS[PC])
    assert [f["mac"] for f in found] == [other] and found[0]["reporting"] is True
    assert [f["mac"] for f in eng.same_name_devices(other)] == [MACS[PC]]
    eng.store.save_inventory(other, clock(), _report(host="another").decode("utf-8"))   # 受信の間隔の制限を通さず、名前を変える
    assert eng.same_name_devices(MACS[PC]) == []


def test_this_pc_and_unnamed_devices_never_count_as_duplicates(receiver_env):
    _, eng, _ = receiver_env
    own = [d["mac"] for d in eng.store.devices() if d["mac"].startswith("self-")]
    assert own and all(eng.same_name_devices(m) == [] for m in own)
    assert eng.same_name_devices(MACS[PC]) == []   # 名前の分からない機器どうしは、同じ名前とはしない


def test_detail_shows_duplicates_and_delete_goes_through_the_api(receiver_env):
    r, eng, api = _api(receiver_env)
    r.accept_report(PC, _report(host="dup"))
    r.accept_report("192.0.2.30", _report(host="dup"))
    text = api.detail(MACS[PC])["same_name"]
    assert "192.0.2.30" in text and MACS[PRN] in text and "報告あり" in text and "削除できます" in text
    assert api.delete_device({"mac": MACS[PRN]}) == {"ok": True}
    assert api.detail(MACS[PRN]) is None and api.detail(MACS[PC])["same_name"] == ""
    refused = api.delete_device({"mac": MACS[PRN]})
    assert refused["ok"] is False and refused["error"]


def test_alerts_have_their_own_tab_and_no_banner_above_the_tabs():
    assert 'alertLabel' in PAGE and 'panes.alert' in PAGE and 'class: "banner"' not in PAGE
    assert PAGE.index('["alert", alertLabel') < PAGE.index('["main", "概要"]')   # 先頭のタブ
    assert "/api/device/delete" in PAGE and "この機器を削除" in PAGE


def test_detail_window_opens_on_overview_when_there_is_no_alert_and_can_remove_a_device(receiver_env, monkeypatch):
    import pytest
    pytest.importorskip("tkinter")
    from netview.ui import App
    from test_attention import new_root
    r, eng, _ = receiver_env
    r.accept_report(PC, _report())   # 止まっているサービスは無い
    root = new_root()
    root.withdraw()
    app = App(root, eng, Settings())
    try:
        app.refresh()
        app.detail(MACS[PC])
        win = app._details[MACS[PC]]
        root.update()
        widgets = []

        def walk(w):
            widgets.append(w)
            for c in w.winfo_children():
                walk(c)
        walk(win)
        nb = next(w for w in widgets if w.winfo_class() == "TNotebook")
        assert nb.tab(nb.select(), "text") == "概要" and nb.tab(0, "text") == "アラート"
        assert any(w.winfo_class() == "TButton" and w.cget("text") == "この機器を削除" for w in widgets)
        monkeypatch.setattr("tkinter.messagebox.askyesno", lambda *a, **k: True)
        app.remove_device(MACS[PC])
        assert eng.store.device(MACS[PC]) is None
    finally:
        root.destroy()
