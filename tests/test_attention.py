"""注意がある機器の詳細画面で、どこが問題かが分かること。"""
import pytest

from netview.settings import Settings
from netview.ui import App, inventory_rows, inventory_summary, is_problem_row

from conftest import new_root
from test_agent import _report
from test_engine import MACS, PC, env  # noqa: F401
from test_required import receiver_env  # noqa: F401

NOW = 1_800_000_000.0


def _inv(**kw):
    d = {"services": [], "containers": [], "tasks": [], "software": [], "versions": [], "metrics": {}, "notes": []}
    d.update(kw)
    return (NOW - 30, d)


def _task(name, **kw):
    t = {"name": name, "source": "cron", "state": "", "schedule": "0 2 * * *", "command": "/b.sh", "result": "ok",
         "last_run": "", "overdue": "", "detail": ""}
    t.update(kw)
    return t


def test_summary_names_the_failed_items_not_only_how_many():
    inv = _inv(services=[{"name": "svc-a", "display": "", "state": "failed", "path": ""},
                         {"name": "svc-b", "display": "", "state": "running", "path": ""}],
               tasks=[_task("backup", result="fail", detail="終了コード 1"), _task("sync", overdue="1")])
    text = "\n".join(inventory_summary(inv, NOW))
    assert "サービスが 1 件あります: svc-a" in text and "svc-b" not in text
    assert "予定どおりに実行されていない定期処理が 1 件あります: sync" in text
    assert "失敗した定期処理が 1 件あります: backup（終了コード 1）" in text


def test_summary_truncates_a_long_list_of_names():
    inv = _inv(tasks=[_task("job%d" % i, overdue="1") for i in range(8)])
    line = next(l for l in inventory_summary(inv, NOW) if "予定どおり" in l)
    assert "8 件" in line and "job4" in line and "job5" not in line and line.endswith("ほか")


def test_problem_rows_are_recognised():
    rows = inventory_rows(_inv(services=[{"name": "bad", "display": "", "state": "failed", "path": ""},
                                         {"name": "ok", "display": "", "state": "running", "path": ""},
                                         {"name": "idle", "display": "", "state": "stopped", "path": ""}],
                                tasks=[_task("late", overdue="1"), _task("fine")]), NOW)
    flags = {name.split("（")[0]: is_problem_row(kind, state) for kind, _, _, name, state in rows}
    assert flags["bad"] and flags["late"] and not flags["ok"] and not flags["idle"] and not flags["fine"]


def test_old_failure_of_a_disabled_task_is_not_marked():
    from netview.ui import task_status
    assert "⚠" not in task_status(_task("old", state="Disabled", result="fail"), NOW)
    assert "⚠" in task_status(_task("now", state="Ready", result="fail"), NOW)


def test_a_missing_required_item_is_a_problem_row():
    rows = inventory_rows(_inv(), NOW, {("service", "gone")})
    gone = next(r for r in rows if r[1] == "gone")
    assert is_problem_row(gone[0], gone[4])


def test_detail_window_opens_on_the_alert_tab_and_lists_problem_rows_first(receiver_env):
    pytest.importorskip("tkinter")
    r, eng, _ = receiver_env
    r.accept_report(PC, _report(services=[{"name": "ok-svc", "display": "", "state": "running", "path": ""},
                                          {"name": "bad-svc", "display": "", "state": "failed", "path": ""}]))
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
        assert nb.tab(nb.select(), "text").startswith("アラート ⚠")      # 注意があるときは、アラートのタブから開く
        assert any(w.winfo_class() == "Text" and "bad-svc" in w.get("1.0", "end") for w in widgets)   # タブの中の知らせ
        assert not any(w.winfo_class() == "Label" and "bad-svc" in str(w.cget("text")) for w in widgets)   # 窓の上には出さない
        tree = next(w for w in widgets if w.winfo_class() == "Treeview")
        first = tree.item(tree.get_children()[0])
        assert "bad-svc" in first["values"] and "bad" in first["tags"]   # 問題の行が先頭、色付き
        tree.selection_set(tree.get_children()[:1])
        tree.copy_selection()
        assert root.clipboard_get().split("\t")[1] == "サービス"            # コピーの列に画面の目印(⚠)は入れない
    finally:
        root.destroy()
