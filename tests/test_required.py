"""「必須」の印（止まったら困るもの）と、カードの警告。サービス名などは架空。"""
import pytest

from netview import receiver as rx
from netview.engine import STALE_AFTER, inventory_alert_count, item_key, required_problems
from netview.settings import Settings
from netview.ui import App, inventory_rows, inventory_summary

from conftest import new_root
from test_agent import _report
from test_engine import MACS, PC, cycle, env  # noqa: F401

SVC = {"name": "acme-web", "display": "Acme Web", "state": "running", "path": ""}
TASK = {"name": "backup", "source": "cron", "state": "", "schedule": "0 2 * * *", "command": "/opt/bk.sh",
        "result": "ok", "overdue": "", "last_run": "", "detail": ""}
CON = {"name": "db", "image": "pg:16", "status": "Up 2 hours", "ports": "", "project": ""}


def _data(**kw):
    d = {"services": [SVC], "tasks": [TASK], "containers": [CON], "software": [], "notes": []}
    d.update(kw)
    return d


def test_item_key_separates_tasks_that_share_a_name():
    a = item_key("task", {"name": "/etc/crontab", "command": "x"})
    b = item_key("task", {"name": "/etc/crontab", "command": "y"})
    assert a != b and item_key("service", SVC) == "acme-web"


def test_store_remembers_marks_and_forgets_them_with_the_device(env):
    eng, _, clock = env
    cycle(eng, clock)
    mac = MACS[PC]
    eng.set_required(mac, "service", "acme-web", True)
    eng.set_required(mac, "service", "acme-web", True)   # 2回付けても1件
    assert eng.required(mac) == {("service", "acme-web")}
    eng.set_required(mac, "service", "acme-web", False)
    assert eng.required(mac) == set()
    eng.set_required(mac, "task", "x|y", True)
    eng.store.conn.execute("DELETE FROM devices WHERE mac=?", (mac,))
    eng.store.prune(0)
    assert eng.required(mac) == set()


def test_required_problems_for_each_kind():
    req = {("service", "acme-web"), ("container", "db"), ("task", item_key("task", TASK))}
    assert required_problems(_data(), req) == []   # 全部動いている
    got = dict(((k, key), why) for k, key, why in required_problems(
        _data(services=[dict(SVC, state="stopped")], containers=[dict(CON, status="Exited (1) 2 days ago")],
              tasks=[dict(TASK, state="Disabled")]), req))
    assert set(got) == req and "停止" in got[("service", "acme-web")] and "動いていません" in got[("container", "db")]
    gone = required_problems(_data(services=[], containers=[], tasks=[]), req)
    assert len(gone) == 3 and all("見当たりません" in why for _, _, why in gone)


def test_failed_service_is_not_counted_twice():
    d = _data(services=[dict(SVC, state="failed")])
    assert required_problems(d, {("service", "acme-web")}) == []   # 失敗は inventory_alerts が数える
    assert inventory_alert_count(d, {("service", "acme-web")}) == 1


def test_card_alert_counts_required_problems_and_stale_reports(receiver_env):
    r, eng, clock = receiver_env
    assert r.accept_report(PC, _report()) == "OK"
    mac = MACS[PC]
    view = lambda: next(d for d in eng.snapshot()["devices"] if d["mac"] == mac)   # noqa: E731
    assert (view()["reporting"], view()["alerts"], view()["required"]) == (True, 0, 0)
    eng.set_required(mac, "service", "AcmeSvc", True)
    assert view()["alerts"] == 0 and view()["required"] == 1   # 動いている必須は、警告にならない
    eng.set_required(mac, "service", "no-such-service", True)
    assert view()["alerts"] == 1                              # 見当たらない必須
    clock.advance(STALE_AFTER + 60)                           # 報告が止まった
    assert view()["alerts"] == 2


def test_stale_report_without_required_items_is_not_an_alert(receiver_env):
    r, eng, clock = receiver_env
    r.accept_report(PC, _report())
    clock.advance(STALE_AFTER + 60)
    assert next(d for d in eng.snapshot()["devices"] if d["mac"] == MACS[PC])["alerts"] == 0


def test_rows_mark_required_and_keep_missing_ones_so_they_can_be_removed():
    req = {("service", "acme-web"), ("service", "ghost")}
    rows = inventory_rows((1000.0, _data()), 1100.0, req)
    by = {(k, key): on for k, key, on, _, _ in rows}
    assert by[("service", "acme-web")] is True and by[("container", "db")] is False
    assert by[("service", "ghost")] is True   # 報告に無いが、外せるよう残る
    text = "\n".join(inventory_summary((1000.0, _data()), 1100.0, req))
    assert "必須のサービス「ghost」" in text and "見当たりません" in text


def test_detail_window_lists_items_with_marks(receiver_env):
    pytest.importorskip("tkinter")
    r, eng, _ = receiver_env
    r.accept_report(PC, _report())
    mac = MACS[PC]
    eng.set_required(mac, "service", "AcmeSvc", True)
    root = new_root()
    root.withdraw()
    try:
        app = App(root, eng, Settings())
        app.detail(mac)

        def find_tree(w):
            if w.winfo_class() == "Treeview":
                return w
            for c in w.winfo_children():
                found = find_tree(c)
                if found:
                    return found
        tree = find_tree(app._details[mac])
        rows = [tree.item(i, "values") for i in tree.get_children()]
        assert any(v[0] == "★" and v[2] == "AcmeSvc" for v in rows)
    finally:
        root.destroy()


@pytest.fixture
def receiver_env(env):
    eng, p, clock = env
    cycle(eng, clock)
    return rx.Receiver(eng.store, eng.is_local, 0, clock=clock), eng, clock
