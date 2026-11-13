"""常駐するエージェント（毎分の報告、履歴のまとめ、二重起動の防止、ログを増やさない）。"""
import threading

import net_agent as agent

NOW = 1_800_000_000.0


def _point(ts, cpu, cpu_max=None, n=None, **kw):
    row = {"ts": ts, "cpu": cpu, "cpu_max": cpu if cpu_max is None else cpu_max, "mem": 50.0, "mem_max": 55.0,
           "disk": 1.0, "disk_max": 2.0, "net_mbps_max": 1.0, "net_err": 0}
    if n is not None:
        row["n"] = n
    row.update(kw)
    return row


# ---- 履歴のまとめ -----------------------------------------------------------
def test_recent_points_stay_as_they_are_and_old_ones_become_five_minute_averages():
    old = NOW - 5 * 3600
    base = old - old % 300
    history = [_point(base + i * 60, 10.0 * (i + 1), net_err=i) for i in range(5)]   # 同じ5分の枠に5点
    recent = [_point(NOW - 600 + i * 60, 20.0) for i in range(5)]
    out = agent.compact_history(history + recent, NOW)
    assert out[-5:] == recent                       # 直近3時間は、測った点のまま
    merged = out[:-5]
    assert len(merged) == 1
    m = merged[0]
    assert m["n"] == 5 and m["cpu"] == 30.0 and m["cpu_max"] == 50.0   # 平均は 10..50 の平均、最大は最大
    assert m["net_err"] == 0 + 1 + 2 + 3 + 4        # エラーは合計


def test_a_day_of_minute_points_stays_small():
    history = []
    for i in range(26 * 60):
        history = agent.compact_history(history + [_point(NOW - (26 * 60 - i) * 60, 10.0)], NOW - (26 * 60 - i) * 60)
    assert len(history) < 3 * 60 + 26 * 12 + 5       # 3時間は1分、残りは5分ごと
    assert sum(agent._weight(h) for h in history) == 26 * 60   # 元の点の数は失われない


def test_merged_points_weigh_by_the_number_they_stand_for():
    history = [_point(NOW - 600, 10.0, n=9), _point(NOW - 60, 100.0)]
    got = agent.day_summary(history, NOW)
    assert got["day_cpu"] == 19.0 and got["day_samples"] == 10   # (10*9 + 100*1) / 10


def test_loaded_history_ignores_a_bad_weight():
    assert agent._weight({"n": "x"}) == 1 and agent._weight({"n": 0}) == 1 and agent._weight({"n": True}) == 1


# ---- 二重起動の防止 ---------------------------------------------------------
def test_second_instance_is_refused_until_the_first_ends():
    first = agent.single_instance(47998)
    try:
        assert first is not None
        assert agent.single_instance(47998) is None
        assert agent.serve(lock_port=47998) == 0      # 2つ目はすぐ戻る
    finally:
        first.close()
    again = agent.single_instance(47998)
    assert again is not None
    again.close()


# ---- 毎分の報告 -------------------------------------------------------------
def _stub_fast(monkeypatch):
    monkeypatch.setattr(agent, "windows_services", lambda r: r.update(services=[{"name": "svc", "display": "", "state": "running", "path": ""}]))
    monkeypatch.setattr(agent, "linux_services", lambda r: r.update(services=[{"name": "svc", "display": "", "state": "running", "path": ""}]))
    monkeypatch.setattr(agent, "collect_docker", lambda r: r.update(containers=[{"name": "web", "image": "nginx:1", "status": "Up", "ports": "", "project": ""}]))
    monkeypatch.setattr(agent, "collect_metrics", lambda r, *a, **k: r.update(metrics={"cpu": 5.0}))


def test_report_uses_fresh_fast_items_and_cached_slow_items(monkeypatch):
    _stub_fast(monkeypatch)
    cache = agent.SlowCache()
    cache.data = {"tasks": [{"name": "t"}], "software": [{"name": "s", "version": "1", "vendor": ""}],
                  "versions": [{"kind": "os", "name": "OS", "version": "A"}], "weekly": {"ts": 1.0},
                  "libraries": [], "notes": ["cached note"]}
    one = agent.build_report(cache)
    two = agent.build_report(cache)
    for r in (one, two):
        assert r["tasks"] == [{"name": "t"}] and r["software"][0]["name"] == "s" and r["weekly"] == {"ts": 1.0}
        assert r["metrics"] == {"cpu": 5.0} and "cached note" in r["notes"]
        # 版は、重い方（OS など）と、毎分採るコンテナの画像を合わせる
        assert [v["name"] for v in r["versions"]] == ["OS", "web"]
    assert one["versions"] == two["versions"]          # 採り直していない回は同じ（変更履歴に差分が出ない）


def test_a_failing_fast_step_is_noted_and_the_rest_is_reported(monkeypatch):
    _stub_fast(monkeypatch)
    monkeypatch.setattr(agent, "collect_docker", lambda r: (_ for _ in ()).throw(RuntimeError("boom")))
    monkeypatch.setattr(agent, "windows_services", lambda r: None)
    monkeypatch.setattr(agent, "linux_services", lambda r: None)
    r = agent.build_report(agent.SlowCache())
    assert any("boom" in n for n in r["notes"]) and r["metrics"] == {"cpu": 5.0}


def test_slow_refresh_keeps_going_when_one_step_fails(monkeypatch):
    monkeypatch.setattr(agent, "windows_rest", lambda r: r.update(tasks=[{"name": "t"}]))
    monkeypatch.setattr(agent, "linux_rest", lambda r: r.update(tasks=[{"name": "t"}]))
    monkeypatch.setattr(agent, "collect_versions", lambda r: (_ for _ in ()).throw(RuntimeError("v")))
    monkeypatch.setattr(agent, "collect_weekly", lambda r: r.update(weekly={"ts": 2.0}))
    cache = agent.SlowCache()
    cache.refresh()
    got = cache.get()
    assert got["tasks"] == [{"name": "t"}] and got["weekly"] == {"ts": 2.0} and any("v" in n for n in got["notes"])


def test_a_docker_failure_keeps_the_previous_containers_so_history_shows_no_fake_removal(monkeypatch):
    _stub_fast(monkeypatch)
    cache = agent.SlowCache()
    first = agent.build_report(cache)
    assert [c["name"] for c in first["containers"]] == ["web"]

    def failing(r):
        r["notes"].append("Docker を取得できませんでした")
        return False
    monkeypatch.setattr(agent, "collect_docker", failing)
    second = agent.build_report(cache)
    assert [c["name"] for c in second["containers"]] == ["web"] and second["versions"] == first["versions"]
    monkeypatch.setattr(agent, "collect_docker", lambda r: None)    # 動いていて、コンテナが無いのは本当の変化
    assert agent.build_report(cache)["containers"] == []


def test_task_settings_lift_the_default_stops_and_the_lock_port_is_outside_the_ephemeral_range():
    s = agent.WINDOWS_TASK_SETTINGS
    assert "-ExecutionTimeLimit ([TimeSpan]::Zero)" in s and "-DontStopIfGoingOnBatteries" in s
    assert "-AllowStartIfOnBatteries" in s and "'net_agent'" in s
    assert agent.LOCK_PORT < 32768


def test_the_saved_history_with_merged_points_loads_back_and_keeps_the_error_difference(tmp_path):
    path = str(tmp_path / "h.json")
    old = NOW - 5 * 3600
    history = [_point(old - old % 300 + i * 60, 10.0, err_total=100 + i) for i in range(4)] + [_point(NOW - 60, 5.0, err_total=110)]
    history = agent.compact_history(history, NOW)
    agent.save_history(path, history)
    loaded = agent.load_history(path, NOW)
    assert len(loaded) == 2 and loaded[0]["n"] == 4 and loaded[0]["err_total"] == 103   # 最後の累計を残す
    assert loaded[-1]["err_total"] == 110                                                # 次の差分は、これを基準にする


# ---- 常駐ループ -------------------------------------------------------------
def test_serve_reports_every_period_and_only_logs_changes(monkeypatch, capsys):
    stop = threading.Event()
    sent = []
    monkeypatch.setattr(agent, "IS_WINDOWS", True)          # Linux 用の読み取りスレッドを使わない
    monkeypatch.setattr(agent, "single_instance", lambda port=0: object())
    monkeypatch.setattr(agent.SlowCache, "refresh", lambda self: None)
    monkeypatch.setattr(agent, "build_report", lambda cache, sampler=None: {"v": 1})

    def send(ip, report, port=0):
        sent.append(ip)
        if len(sent) >= 3:
            stop.set()
        return "OK"
    monkeypatch.setattr(agent, "send_report", send)
    assert agent.serve("192.0.2.1", 1, fast=0, slow=3600, stop=stop) == 0
    assert sent == ["192.0.2.1"] * 3
    assert capsys.readouterr().out.count("報告先") == 1       # 3回送っても、表示は1回


def test_serve_rediscovers_the_monitor_after_a_failure(monkeypatch):
    stop = threading.Event()
    found, calls = [], []
    monkeypatch.setattr(agent, "IS_WINDOWS", True)
    monkeypatch.setattr(agent, "single_instance", lambda port=0: object())
    monkeypatch.setattr(agent.SlowCache, "refresh", lambda self: None)
    monkeypatch.setattr(agent, "build_report", lambda cache, sampler=None: {"v": 1})
    monkeypatch.setattr(agent, "find_monitor", lambda port=0: found.append(1) or "192.0.2.9")

    def send(ip, report, port=0):
        calls.append(ip)
        if len(calls) == 1:
            raise OSError("down")
        if len(calls) >= 3:
            stop.set()
        return "OK"
    monkeypatch.setattr(agent, "send_report", send)
    agent.serve(None, 1, fast=0, slow=3600, stop=stop)
    assert calls == ["192.0.2.9"] * 3 and len(found) == 2    # 失敗の次は探し直し、見つかった後は探さない
