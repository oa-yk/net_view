"""2回目の独立レビュー（監視項目の追加）で見つかった不具合の回帰テスト。"""
import json
import os

import net_agent as agent
from netview import receiver as rx
from netview.engine import inventory_alerts, log_surges
from netview.ui import check_rows, task_status

from test_agent import _report
from test_engine import MACS, PC, cycle, env  # noqa: F401
from test_required import receiver_env  # noqa: F401
from test_versions import _data, _put

NOW = 1_800_000_000.0


# ---- 見逃し -----------------------------------------------------------------
def test_stopped_systemd_timer_is_disabled_both_in_the_listing_and_by_active_state():
    line = "-   -   -   -   backup.timer   backup.service\n"   # 新しい systemd は、停止中を n/a でなく - で出す
    got = agent.parse_systemctl_timers(line)
    assert got[0]["state"] == "Disabled"
    t = agent.apply_timer_status(dict(got[0], state=""), {"ActiveState": "inactive"}, {}, NOW)
    assert t["state"] == "Disabled" and t["overdue"] == ""


def test_quiet_last_week_does_not_hide_a_surge(monkeypatch, tmp_path):
    path = str(tmp_path / "w.json")
    monkeypatch.setattr(agent, "collect_certs", lambda: [])
    monkeypatch.setattr(agent, "collect_log_errors", lambda: {})
    agent.collect_weekly({"notes": []}, path, NOW)                       # 1週目: エラーなし
    monkeypatch.setattr(agent, "collect_log_errors", lambda: {"app": 500})
    r = {"notes": []}
    agent.collect_weekly(r, path, NOW + 8 * 86400)
    assert r["weekly"]["logs"] == [{"name": "app", "count": 500, "prev": 0, "sample": ""}]   # 前の週は 0 件（不明ではない）
    assert [n for n, *_ in log_surges({"weekly": r["weekly"]})] == ["app"]


def test_first_ever_check_has_no_previous_week(monkeypatch, tmp_path):
    monkeypatch.setattr(agent, "collect_certs", lambda: [])
    monkeypatch.setattr(agent, "collect_log_errors", lambda: {"app": 500})
    r = {"notes": []}
    agent.collect_weekly(r, str(tmp_path / "w.json"), NOW)
    assert r["weekly"]["logs"][0]["prev"] is None


def test_sources_missing_from_a_truncated_previous_list_are_unknown_not_zero(monkeypatch, tmp_path):
    path = str(tmp_path / "w.json")
    monkeypatch.setattr(agent, "collect_certs", lambda: [])
    top = {"s%d" % i: 10 for i in range(agent.MAX_LOG_SOURCES)}
    monkeypatch.setattr(agent, "collect_log_errors", lambda: dict(top))
    agent.collect_weekly({"notes": []}, path, NOW)
    monkeypatch.setattr(agent, "collect_log_errors", lambda: {"newcomer": 90})
    r = {"notes": []}
    agent.collect_weekly(r, path, NOW + 8 * 86400)
    assert r["weekly"]["logs"][0]["prev"] is None   # 前の週は上位だけを保存していた。圏外だったのかもしれない


def test_a_failed_log_check_is_noted_instead_of_looking_like_zero_errors(monkeypatch, tmp_path):
    monkeypatch.setattr(agent, "collect_certs", lambda: [])
    monkeypatch.setattr(agent, "collect_log_errors", lambda: None)
    path = str(tmp_path / "w.json")
    r = {"notes": []}
    agent.collect_weekly(r, path, NOW)
    assert any("ログのエラーを取得できませんでした" in n for n in r["notes"])
    r2 = {"notes": []}
    agent.collect_weekly(r2, path, NOW + 3600)   # 次の点検までの間も、注記は載り続ける
    assert any("ログのエラーを取得できませんでした" in n for n in r2["notes"])


def test_mariadb_version_is_the_server_distribution_not_the_client_number():
    assert agent.parse_version("mysql  Ver 15.1 Distrib 10.11.6-MariaDB, for debian-linux-gnu (x86_64)") == "10.11.6"
    assert agent.parse_version("mysql  Ver 8.0.36 for Linux on x86_64") == "8.0.36"


def test_never_run_label_does_not_claim_it_was_never_run():
    from netview.ui import RESULT_LABEL
    assert "実行の記録がありません" == RESULT_LABEL["never"]   # 再起動で記録が消えただけの場合もある


# ---- 誤報 -------------------------------------------------------------------
def test_a_disabled_task_old_failure_is_not_a_card_alert():
    d = {"tasks": [{"name": "a", "state": "Disabled", "result": "fail", "overdue": ""},
                   {"name": "b", "state": "Ready", "result": "fail", "overdue": ""}], "services": []}
    assert inventory_alerts(d) == (0, 0, 1)


def test_windows_informational_codes_are_not_failures():
    for code in (0x41300, 0x41302, 0x41304, 0x41307, 0x41308):
        assert agent.win_result(code)[0] == "unknown"
    assert agent.win_result(1)[0] == "fail" and agent.win_result(0x80070002)[0] == "fail"


def test_cron_d_files_that_cron_ignores_are_not_read(monkeypatch):
    read = []
    monkeypatch.setattr(agent.os, "listdir", lambda p: ["backup", "backup.disabled", "old.bak", "x-y_1"] if p == "/etc/cron.d" else [])
    monkeypatch.setattr(agent, "_read_text", lambda path, notes, label: read.append(path) or None)
    monkeypatch.setattr(agent, "run", lambda *a, **k: (1, ""))
    agent.collect_cron([])
    assert sorted(os.path.basename(p) for p in read if "cron.d" in p) == ["backup", "x-y_1"]


def test_upgrade_with_an_old_report_stored_through_sanitize_does_not_flood(receiver_env):
    r, eng, clock = receiver_env
    mac = MACS[PC]
    assert r.accept_report(PC, _report(software=[{"name": "nginx", "version": "", "vendor": ""}])) == "OK"   # 旧版: versions は空で保存される
    assert eng.inventory(mac)[1]["versions"] == []
    clock.advance(60)
    new = json.loads(_report(software=[{"name": "nginx", "version": "1.24", "vendor": ""}]).decode())
    new["versions"] = [{"kind": "os", "name": "OS", "version": "A 1"}]
    assert r.accept_report(PC, json.dumps(new).encode()) == "OK"
    assert eng.changes(mac) == []


def test_windows_tasks_without_triggers_have_a_clean_schedule():
    text = json.dumps([{"Name": "x", "State": "Ready", "Sched": ":,:", "Cmd": "a"}])
    assert agent.parse_win_tasks(text, NOW)[0]["schedule"] == ""


def test_cron_is_never_labelled_success():
    from netview.ui import RESULT_LABEL
    t = agent.apply_cron_status({"name": "x", "source": "cron", "state": "", "schedule": "0 2 * * *", "command": "/b.sh"},
                                {"/b.sh": NOW - 60}, NOW - 86400, NOW)
    assert t["result"] == "ran" and "成功" not in RESULT_LABEL["ran"].replace("成功かどうか", "")


# ---- 落ちる -----------------------------------------------------------------
def test_out_of_range_numbers_do_not_break_the_detail_screen():
    for bad in ("99999999999999", "1e300", "inf", "-5", "nan"):
        task_status({"result": "ok", "last_run": bad, "overdue": ""}, NOW)
    d = {"weekly": {"ts": 9e10, "certs": [{"name": "a", "source": "ポート 1", "expires": 4e10},
                                         {"name": "b", "source": "ポート 2", "expires": -1}], "logs": []}}
    check_rows(d, NOW)   # 例外にならないこと


def test_receiver_drops_unrealistic_times():
    out = rx.sanitize({"v": 1, "tasks": [{"name": "a", "last_run": "99999999999999", "next_run": "1800000000"}],
                       "weekly": {"ts": 9e10, "certs": [{"name": "a", "expires": 4e10}, {"name": "b", "expires": 1800000000}],
                                  "logs": []}})
    assert out["tasks"][0]["last_run"] == "" and out["tasks"][0]["next_run"] == "1800000000"
    assert out["weekly"]["ts"] is None and [c["name"] for c in out["weekly"]["certs"]] == ["b"]


def test_corrupt_agent_state_files_do_not_stop_the_report(monkeypatch, tmp_path):
    monkeypatch.setattr(agent, "collect_certs", lambda: [])
    monkeypatch.setattr(agent, "collect_log_errors", lambda: {})
    p = tmp_path / "w.json"
    p.write_text(json.dumps({"ts": "yesterday", "logs": "x"}), encoding="utf-8")
    r = {"notes": []}
    agent.collect_weekly(r, str(p), NOW)
    assert r["weekly"]["ts"] == NOW
    p.write_text(json.dumps({"ts": 1e12}), encoding="utf-8")   # 時計が進んでいたときの値が残っている
    r = {"notes": []}
    agent.collect_weekly(r, str(p), NOW)
    assert r["weekly"]["ts"] == NOW                              # 点検が止まり続けない
    h = tmp_path / "m.json"
    h.write_text(json.dumps([{"ts": NOW - 5, "mem": 1}, {"ts": NOW - 9, "cpu": "x"}]), encoding="utf-8")
    assert agent.load_history(str(h), NOW) == []                 # 欄が欠けた行は捨てる（集計で KeyError にならない）


# ---- 24時間のエラー数 -------------------------------------------------------
def test_network_errors_count_the_increase_since_the_previous_run(monkeypatch, tmp_path):
    monkeypatch.setattr(agent, "IS_WINDOWS", False)
    monkeypatch.setattr(agent.time, "sleep", lambda s: None)
    total = {"v": 100}
    monkeypatch.setattr(agent, "linux_counters", lambda: {"t": 0.0, "cpu": (0, 100), "mem": 10.0, "disk": {}, "net": (0, total["v"])})
    path = str(tmp_path / "m.json")
    r = {"notes": []}
    agent.collect_metrics(r, path, now=NOW)
    first = r["metrics"]["net_err"]
    total["v"] = 130                                              # 実行の間に 30 件増えた（測定中の5秒ではなく）
    agent.collect_metrics(r, path, now=NOW + 1800)
    assert first == 0 and r["metrics"]["net_err"] == 30 and r["metrics"]["day_net_err"] == 30
    assert "err_total" not in r["metrics"]
    total["v"] = 5                                                # 再起動などでカウンタが戻っても、負にならない
    agent.collect_metrics(r, path, now=NOW + 3600)
    assert r["metrics"]["net_err"] == 0


# ---- 履歴の上限 -------------------------------------------------------------
def test_changes_per_device_are_capped(env):
    eng, _, clock = env
    cycle(eng, clock)
    mac = MACS[PC]
    from netview import store as st
    for i in range(30):
        _put(eng.store, mac, 100.0 + i, _data([("pkg%d" % j, str(i)) for j in range(100)], [("os", "OS", "A")]))
    n = eng.store.conn.execute("SELECT COUNT(*) FROM changes WHERE mac=?", (mac,)).fetchone()[0]
    assert n <= st.MAX_CHANGES_PER_DEVICE
    assert len(eng.changes(mac, 500)) <= 500


# ---- コンソールも標準入力も無い実行（定期実行） ---------------------------------
def test_run_never_inherits_stdin(monkeypatch):
    seen = {}

    class P:
        returncode, stdout, stderr = 0, b"ok", b""
    monkeypatch.setattr(agent.subprocess, "run", lambda cmd, **kw: seen.update(kw) or P())
    assert agent.run(["x"]) == (0, "ok")
    assert seen["stdin"] is agent.subprocess.DEVNULL


def test_one_failing_collection_step_does_not_stop_the_report(monkeypatch):
    monkeypatch.setattr(agent, "collect_linux", lambda r: (_ for _ in ()).throw(RuntimeError("boom")))
    monkeypatch.setattr(agent, "collect_windows", lambda r: (_ for _ in ()).throw(RuntimeError("boom")))
    for name in ("collect_docker", "collect_versions", "collect_weekly", "collect_metrics"):
        monkeypatch.setattr(agent, name, lambda r: None)
    report = agent.collect()
    assert report["v"] == 1 and any("boom" in n for n in report["notes"])
