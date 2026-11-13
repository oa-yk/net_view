"""負荷の測定と表示。/proc の中身などは架空の例で固定する。"""
import json

import net_agent as agent
from netview import receiver as rx
from netview.ui import inventory_rows, inventory_summary, load_warnings, metric_rows

from test_engine import MACS, PC, cycle, env  # noqa: F401

STAT = "cpu  100 0 50 800 40 5 5 0 0 0\ncpu0 1 1 1 1 1 1 1 1 0 0\n"
MEM = "MemTotal:       1000000 kB\nMemFree:  100000 kB\nMemAvailable:    250000 kB\n"
DISK = ("   8       0 sda 100 0 800 10 50 0 400 5 0 {a} 15 0 0 0 0\n"
        "   8       1 sda1 100 0 800 10 50 0 400 5 0 9999 15 0 0 0 0\n"
        "   7       0 loop0 1 0 2 0 0 0 0 0 0 7777 0 0 0 0 0\n")
NET = ("Inter-|   Receive\n face |bytes    packets errs drop fifo frame compressed multicast|bytes\n"
       "    lo: 500 5 0 0 0 0 0 0 500 5 0 0 0 0 0 0\n"
       "  eth0: {rx} 10 {e} 1 0 0 0 0 {tx} 10 0 2 0 0 0 0\n"
       "docker0: 9999 9 9 9 0 0 0 0 9999 9 9 9 0 0 0 0\n")


def test_proc_parsers():
    assert agent.parse_proc_stat(STAT) == (100 + 50 + 5 + 5, 1000 - 0)   # 使用中 = 合計 - idle - iowait
    assert agent.parse_proc_stat("") == (0, 0)
    assert agent.parse_meminfo(MEM) == 75.0
    assert agent.parse_meminfo("") == 0.0
    assert agent.parse_diskstats(DISK.format(a=300)) == {"sda": 300}   # パーティションと loop は除く
    assert agent.parse_net_dev(NET.format(rx=1000, tx=2000, e=3)) == (3000, 3)   # lo と docker0 は除く。「破棄」（drop）は数えない


def _counters(t, busy, total, disk_ms, nbytes, errs, mem=50.0):
    return {"t": t, "cpu": (busy, total), "mem": mem, "disk": {"sda": disk_ms}, "net": (nbytes, errs)}


def test_linux_sample_between_two_readings():
    s = agent.linux_sample(_counters(0.0, 100, 1000, 0, 0, 0), _counters(2.0, 150, 1100, 1000, 2_000_000, 4))
    assert s["cpu"] == 50.0 and s["disk"] == 50.0       # 2秒のうち1秒、入出力に費やした
    assert s["net_bps"] == 1_000_000 and s["net_err"] == 4


def test_summaries_average_and_maximum():
    samples = [{"cpu": 10, "mem": 40, "disk": 0, "net_bps": 125_000, "net_err": 0},
               {"cpu": 90, "mem": 60, "disk": 100, "net_bps": 375_000, "net_err": 2}]
    s = agent.summarize_samples(samples)
    assert (s["cpu"], s["cpu_max"], s["mem"], s["mem_max"]) == (50.0, 90.0, 50.0, 60.0)
    assert (s["disk"], s["disk_max"], s["net_mbps"], s["net_mbps_max"], s["net_err"]) == (50.0, 100.0, 2.0, 3.0, 2)
    assert agent.summarize_samples([]) is None


def test_day_summary_uses_only_the_last_24_hours():
    h = lambda ts, cpu: {"ts": ts, "cpu": cpu, "cpu_max": cpu + 5, "mem": 50, "mem_max": 60, "disk": 1,   # noqa: E731
                         "disk_max": 2, "net_mbps_max": 3, "net_err": 1}
    now = 1_000_000.0
    day = agent.day_summary([h(now - 30 * 3600, 99), h(now - 3600, 20), h(now - 60, 40)], now)
    assert day["day_cpu"] == 30.0 and day["day_cpu_max"] == 45 and day["day_samples"] == 2 and day["day_net_err"] == 2
    assert agent.day_summary([], now) == {}


def test_history_file_round_trip_and_old_entries_are_dropped(tmp_path):
    path = str(tmp_path / "m.json")
    now = 1_000_000.0
    assert agent.load_history(path, now) == []                       # ファイルが無い
    full = lambda ts: {"ts": ts, "cpu": 1, "cpu_max": 2, "mem": 3, "mem_max": 4, "disk": 5, "disk_max": 6,   # noqa: E731
                        "net_mbps_max": 7, "net_err": 0}
    agent.save_history(path, [full(now - 40 * 3600), full(now - 60), {"ts": now - 30}, {"bad": 1}, "x"])
    assert [h["ts"] for h in agent.load_history(path, now)] == [now - 60]
    (tmp_path / "m.json").write_text("not json", encoding="utf-8")
    assert agent.load_history(path, now) == []                       # 壊れていても落ちない


def test_collect_metrics_on_linux_writes_history_and_reports_day_values(monkeypatch, tmp_path):
    monkeypatch.setattr(agent, "IS_WINDOWS", False)
    monkeypatch.setattr(agent.time, "sleep", lambda s: None)
    ticks = iter(range(100))
    monkeypatch.setattr(agent, "linux_counters", lambda: (lambda i: _counters(float(i), i * 10, i * 100, i * 200, i * 1000, 0))(next(ticks)))
    path = str(tmp_path / "m.json")
    report = {"notes": []}
    agent.collect_metrics(report, path, now=5_000_000.0)
    m = report["metrics"]
    assert m["cpu"] == 10.0 and m["day_samples"] == 1 and "day_cpu" in m
    agent.collect_metrics(report, path, now=5_000_000.0 + 1800)
    assert report["metrics"]["day_samples"] == 2 and len(json.load(open(path))) == 2


def test_unwritable_history_is_noted_but_does_not_stop_the_report(monkeypatch, tmp_path):
    monkeypatch.setattr(agent, "IS_WINDOWS", False)
    monkeypatch.setattr(agent.time, "sleep", lambda s: None)
    monkeypatch.setattr(agent, "linux_counters", lambda: _counters(0.0, 0, 100, 0, 0, 0))
    report = {"notes": []}
    agent.collect_metrics(report, str(tmp_path / "no" / "such" / "m.json"), now=1.0)
    assert "cpu" in report["metrics"] and any("履歴" in n for n in report["notes"])


def test_windows_samples_drop_the_first_reading_and_cap_percentages(monkeypatch):
    rows = [{"cpu": 0, "mem": 50, "disk": 0, "net": 0, "err": 5},
            {"cpu": 30, "mem": 50, "disk": 250, "net": 1000, "err": 5},
            {"cpu": 50, "mem": 51, "disk": 10, "net": 3000, "err": 8}]
    monkeypatch.setattr(agent, "_ps", lambda script: (0, json.dumps(rows)))
    got = agent.windows_samples()
    assert [s["cpu"] for s in got] == [30.0, 50.0] and got[0]["disk"] == 100.0   # 100% を超える値は丸める
    assert got[0]["net_err"] == 3 and got[1]["net_err"] == 0                      # 累積のエラー数は、差を1回だけ数える
    monkeypatch.setattr(agent, "_ps", lambda script: (1, "boom"))
    assert agent.windows_samples() is None


# ---- 受信と表示 -------------------------------------------------------------
def test_receiver_keeps_only_numeric_metrics():
    out = rx.sanitize({"v": 1, "metrics": {"cpu": 12.5, "mem": "90", "disk": True, "net_err": 1e12, "day_cpu": 3,
                                          "junk": 1, "cpu_max": float("nan")}})
    assert out["metrics"] == {"cpu": 12.5, "day_cpu": 3}
    assert rx.sanitize({"v": 1, "metrics": "x"})["metrics"] == {}


M = {"cpu": 12.0, "cpu_max": 40.0, "mem": 55.0, "mem_max": 60.0, "disk": 3.0, "disk_max": 9.0, "net_mbps": 1.2,
     "net_mbps_max": 5.0, "net_err": 0, "day_cpu": 85.0, "day_cpu_max": 99.0, "day_mem": 50.0, "day_mem_max": 95.0,
     "day_disk": 2.0, "day_disk_max": 8.0, "day_net_mbps_max": 6.0, "day_net_err": 120, "day_samples": 40}


def test_metric_rows_and_warnings():
    rows = dict((k, (n, s)) for k, n, s in metric_rows(M, {"avg": 3.2, "max": 20.0, "ok": 99, "n": 100}))
    assert "現在 12.0%" in rows["cpu"][1] and "平均 85.0%" in rows["cpu"][1]
    assert "失敗 1%" in rows["netmon"][1] and "平均 3 ms" in rows["netmon"][1]
    assert metric_rows({}) == []
    warns = "\n".join(load_warnings(M))
    assert "CPU の平均が 85.0%" in warns and "メモリ使用率の最大が 95.0%" in warns and "エラーが 120 件" in warns
    assert "ディスク" not in warns
    assert load_warnings({"cpu": 99.0}) == []   # 直近24時間の値が無ければ、現在の値だけでは警告しない


def test_summary_and_rows_include_load(env):
    inv = (1000.0, {"metrics": M, "services": [], "tasks": [], "containers": [], "software": [], "versions": [],
                    "notes": []})
    assert "CPU の平均" in "\n".join(inventory_summary(inv, 1100.0))
    assert [k for k, *_ in inventory_rows(inv, 1100.0)][:4] == ["metric"] * 4
    old = (1000.0, {"services": [], "tasks": [], "containers": [], "software": []})   # 古い agent の報告
    assert [r[1] for r in inventory_rows(old, 1100.0)] == ["agent"] and not any("直近24時間" in s for s in inventory_summary(old, 1100.0))


def test_engine_network_stats_from_the_monitors_own_records(env):
    eng, _, clock = env
    assert eng.network_stats(MACS[PC]) is None
    cycle(eng, clock, 3)
    s = eng.network_stats(MACS[PC])
    assert s["n"] == 3 and s["ok"] == 3
