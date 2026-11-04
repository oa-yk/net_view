"""定期処理の「最終実行・結果・予定どおりか」の判定。コマンド出力と時刻は架空の例で固定する。"""
import json
import time

import net_agent as agent
from netview import receiver as rx
from netview.engine import inventory_alerts
from netview.ui import inventory_summary, task_status


def at(y, mo, d, h=0, mi=0):
    return time.mktime((y, mo, d, h, mi, 0, 0, 0, -1))


NOW = at(2026, 10, 29, 12, 0)   # 木曜の正午


# ---- Windows タスクスケジューラ ------------------------------------------------
def test_windows_result_codes_are_named():
    assert agent.win_result(0) == ("ok", "")
    assert agent.win_result(0x41303)[0] == "never"
    assert agent.win_result(0x41301)[0] == "running"
    assert agent.win_result(1) == ("fail", "0x1")
    assert agent.win_result(2147942402) == ("fail", "0x80070002")   # 符号なしでも、負の値でも同じ
    assert agent.win_result(-2147024894) == ("fail", "0x80070002")
    assert agent.win_result(None)[0] == "unknown"


def test_windows_period_comes_from_the_trigger_and_ignores_logon():
    assert agent.win_period("Daily:1") == 86400
    assert agent.win_period("Daily:2") == 2 * 86400
    assert agent.win_period("Weekly:1,Logon:") == 7 * 86400
    assert agent.win_period("Logon:,Boot:") is None


def _task(**kw):
    base = {"Name": "backup", "State": "Ready", "Sched": "Daily:1", "Cmd": "backup.bat",
            "Last": int(NOW - 3600), "Next": int(NOW + 3600), "Result": 0}
    base.update(kw)
    return json.dumps([base])


def test_daily_task_that_ran_recently_is_fine():
    t = agent.parse_win_tasks(_task(), NOW)[0]
    assert (t["result"], t["overdue"]) == ("ok", "")
    assert t["last_run"] == str(int(NOW - 3600))


def test_daily_task_not_run_for_two_days_is_overdue():
    t = agent.parse_win_tasks(_task(Last=int(NOW - 2 * 86400)), NOW)[0]
    assert t["overdue"] == "1"


def test_disabled_or_logon_tasks_are_never_called_overdue():
    assert agent.parse_win_tasks(_task(Last=int(NOW - 9 * 86400), State="Disabled"), NOW)[0]["overdue"] == ""
    assert agent.parse_win_tasks(_task(Last=int(NOW - 9 * 86400), Sched="Logon:"), NOW)[0]["overdue"] == ""


def test_never_run_task_is_reported_as_never_not_overdue():
    t = agent.parse_win_tasks(_task(Last=0, Result=0x41303), NOW)[0]
    assert (t["result"], t["last_run"], t["overdue"]) == ("never", "", "")


def test_failed_task_carries_the_code():
    t = agent.parse_win_tasks(_task(Result=1), NOW)[0]
    assert (t["result"], t["detail"]) == ("fail", "0x1")


def test_old_agent_output_without_status_still_parses():
    text = json.dumps([{"Name": "x", "State": "Ready", "Sched": "Daily", "Cmd": "a.exe"}])
    t = agent.parse_win_tasks(text, NOW)[0]
    assert t["result"] == "unknown" and t["overdue"] == ""


# ---- systemd タイマー ---------------------------------------------------------
def test_systemd_time_reads_local_time_and_ignores_missing():
    assert agent._systemd_time("Thu 2026-10-29 11:00:00 JST") == at(2026, 10, 29, 11, 0)
    assert agent._systemd_time("n/a") == 0 and agent._systemd_time("") == 0 and agent._systemd_time(None) == 0


def _timer(**kw):
    return {"name": "job", "source": "systemd タイマー", "state": "", "schedule": "", "command": "job.service", **kw}


def test_timer_success_and_failure():
    timer = {"LastTriggerUSec": "Thu 2026-10-29 11:00:00 JST", "NextElapseUSecRealtime": "Thu 2026-10-29 13:00:00 JST"}
    ok = agent.apply_timer_status(_timer(), timer, {"Result": "success", "ExecMainStatus": "0"}, NOW)
    assert (ok["result"], ok["overdue"]) == ("ok", "")
    bad = agent.apply_timer_status(_timer(), timer, {"Result": "exit-code", "ExecMainStatus": "3"}, NOW)
    assert bad["result"] == "fail" and "3" in bad["detail"]


def test_timer_never_run_and_overdue():
    t = agent.apply_timer_status(
        _timer(), {"LastTriggerUSec": "n/a", "NextElapseUSecRealtime": "Thu 2026-10-29 13:00:00 JST"}, {}, NOW)
    assert t["result"] == "never"
    late = agent.apply_timer_status(
        _timer(), {"LastTriggerUSec": "Wed 2026-10-28 11:00:00 JST", "NextElapseUSecRealtime": "Thu 2026-10-29 10:00:00 JST"},
        {"Result": "success"}, NOW)
    assert late["overdue"] == "1"


def test_disabled_timer_is_not_overdue():
    t = agent.apply_timer_status(
        _timer(state="Disabled"), {"LastTriggerUSec": "Wed 2026-10-28 11:00:00 JST",
                                   "NextElapseUSecRealtime": "Thu 2026-10-29 10:00:00 JST"}, {"Result": "success"}, NOW)
    assert t["overdue"] == ""


# ---- cron ------------------------------------------------------------------
def test_cron_last_expected():
    assert agent.cron_last_expected("0 2 * * *", NOW) == at(2026, 10, 29, 2, 0)
    assert agent.cron_last_expected("*/5 * * * *", at(2026, 10, 29, 12, 3)) == at(2026, 10, 29, 11, 50)   # 猶予10分を引く
    assert agent.cron_last_expected("0 3 * * 1", NOW) == at(2026, 10, 26, 3, 0)    # 月曜
    assert agent.cron_last_expected("0 3 * * 7", NOW) == at(2026, 10, 25, 3, 0)    # 7 も日曜
    assert agent.cron_last_expected("@daily", NOW) == at(2026, 10, 29, 0, 0)
    assert agent.cron_last_expected("0 0 1 * *", NOW) is None   # 間隔が長く、7日の範囲に無い
    assert agent.cron_last_expected("0 3 * * mon", NOW) is None  # 名前は判定しない
    assert agent.cron_last_expected("daily", NOW) is None and agent.cron_last_expected("1 2 3", NOW) is None
    assert agent.cron_last_expected("61 * * * *", NOW) is None


def test_cron_day_and_weekday_both_given_means_either():
    # 29日(木)の予定: 「29日」か「月曜」のどちらかに合えばよい
    assert agent.cron_last_expected("0 3 29 * 1", NOW) == at(2026, 10, 29, 3, 0)


LOG = ("1793259600.1 host CRON[1]: (root) CMD (/opt/backup.sh --full)\n"
       "1793170000.2 host CRON[2]: (oa) CMD (echo hi >> /tmp/x)\n"
       "1793260000.0 host systemd[1]: something else\n")


def test_cron_log_parsing_keeps_last_run_per_command():
    runs, oldest = agent.parse_cron_log(LOG)
    assert runs["/opt/backup.sh --full"] == 1793259600.1 and oldest == 1793170000.2
    assert agent.parse_cron_log("") == ({}, None)


def _cron(cmd, sched):
    return {"name": "x", "source": "cron", "state": "", "schedule": sched, "command": cmd}


def test_cron_ran_as_scheduled():
    runs, oldest = agent.parse_cron_log("%d.0 h CRON[1]: (root) CMD (/opt/b.sh)\n" % at(2026, 10, 29, 2, 0))
    t = agent.apply_cron_status(_cron("/opt/b.sh", "0 2 * * *"), runs, oldest, NOW)
    assert t["overdue"] == "" and t["last_run"] == str(int(at(2026, 10, 29, 2, 0)))


def test_cron_missed_when_the_log_covers_the_expected_time():
    old = at(2026, 10, 27, 2, 0)   # 一昨日の実行はある。昨日と今日は無い
    runs, oldest = agent.parse_cron_log("%d.0 h CRON[1]: (root) CMD (/opt/b.sh)\n" % old)
    t = agent.apply_cron_status(_cron("/opt/b.sh", "0 2 * * *"), runs, oldest, NOW)
    assert t["overdue"] == "1"


def test_cron_unreadable_log_is_unknown_not_overdue():
    t = agent.apply_cron_status(_cron("/opt/b.sh", "0 2 * * *"), {}, None, NOW)
    assert (t["result"], t["overdue"]) == ("unknown", "") and "読めません" in t["detail"]


def test_cron_command_never_seen_in_a_log_that_does_not_reach_back_is_not_called_overdue():
    runs, oldest = agent.parse_cron_log("%d.0 h CRON[1]: (root) CMD (/opt/other.sh)\n" % at(2026, 10, 29, 11, 0))
    t = agent.apply_cron_status(_cron("/opt/b.sh", "0 2 * * *"), runs, oldest, NOW)
    assert t["overdue"] == ""   # ログは11時以降しか無く、2時の実行の有無は分からない


def test_cron_that_cannot_be_judged_says_nothing_misleading():
    runs, oldest = agent.parse_cron_log("%d.0 h CRON[1]: (root) CMD (/opt/other.sh)\n" % at(2026, 10, 29, 11, 0))
    t = agent.apply_cron_status(_cron("/opt/m.sh", "0 0 1 * *"), runs, oldest, NOW)   # 月次は7日の範囲では判定できない
    assert (t["detail"], t["overdue"]) == ("", "")


def test_run_parts_items_get_an_unknown_status_instead_of_none(monkeypatch):
    monkeypatch.setattr(agent, "run", lambda *a, **k: (1, ""))
    tasks = [{"name": "apport", "source": "cron.daily", "state": "", "schedule": "daily", "command": "x"}]
    agent.add_task_status(tasks, NOW)
    assert tasks[0]["result"] == "unknown" and tasks[0]["overdue"] == ""


# ---- 受信と表示 -------------------------------------------------------------
def test_receiver_keeps_status_fields():
    out = rx.sanitize({"v": 1, "tasks": [{"name": "a", "last_run": "5", "result": "fail", "overdue": "1",
                                         "detail": "0x1", "next_run": "9", "junk": "x"}]})
    assert out["tasks"][0]["overdue"] == "1" and "junk" not in out["tasks"][0]


def test_task_status_lines():
    now = 10_000_000.0
    assert task_status({"name": "a"}, now) == ""   # 古い agent の報告は、何も足さない
    line = task_status({"result": "ok", "last_run": str(int(now - 7200)), "overdue": ""}, now)
    assert "最終実行" in line and "成功" in line and "⚠" not in line
    late = task_status({"result": "unknown", "last_run": "", "overdue": "1"}, now)
    assert "予定どおりに実行されていません" in late and "最終実行 不明" in late
    assert "⚠" in task_status({"result": "fail", "detail": "0x1", "last_run": "", "overdue": ""}, now)


def test_inventory_alerts_and_summary_lines():
    d = {"services": [{"name": "a", "display": "", "state": "failed"}, {"name": "b", "display": "", "state": "running"}],
         "tasks": [{"name": "t1", "source": "cron", "state": "", "schedule": "x", "command": "c", "result": "unknown",
                    "overdue": "1", "last_run": "", "detail": ""},
                   {"name": "t2", "source": "cron", "state": "", "schedule": "x", "command": "c", "result": "fail",
                    "overdue": "", "last_run": "", "detail": ""}]}
    assert inventory_alerts(d) == (1, 1, 1)
    text = "\n".join(inventory_summary((1000.0, d), 1100.0))
    assert "予定どおりに実行されていない定期処理が 1 件" in text and "失敗した定期処理が 1 件" in text
    assert "失敗または再起動を繰り返しているサービスが 1 件" in text


def test_cron_log_is_read_by_identifier_not_by_unit(monkeypatch):
    """-u cron は短い処理の記録を取りこぼし、動いているのに「実行されていない」と誤った。"""
    seen = []

    def fake_run(cmd, timeout=10):
        seen.append(cmd)
        return 0, "%d.0 h CRON[1]: (root) CMD (/opt/b.sh)\n" % at(2026, 10, 29, 2, 0)
    monkeypatch.setattr(agent, "run", fake_run)
    tasks = [{"name": "b", "source": "cron", "state": "", "schedule": "0 2 * * *", "command": "/opt/b.sh"}]
    agent.add_task_status(tasks, now=at(2026, 10, 29, 3, 0))
    cmd = seen[0]
    assert "-u" not in cmd and cmd[1:1 + len(agent.CRON_LOG_SELECT)] == agent.CRON_LOG_SELECT
    assert tasks[0]["result"] == "ran" and tasks[0]["overdue"] == ""


def test_cron_log_lines_with_a_lowercase_identifier_are_read():
    runs, _ = agent.parse_cron_log("%d.0 h crond[1]: (root) CMD (/opt/c.sh)" % at(2026, 10, 29, 2, 0))
    assert "/opt/c.sh" in runs
