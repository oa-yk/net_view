"""独立レビューで見つかった不具合の回帰テスト。"""
import ipaddress

import pytest

from netview.classify import classify
from netview.engine import DAY, Engine
from netview.oui import OuiDb
from netview.probe import Guard, OutOfScope, parse_arp
from netview.settings import Settings
from netview.store import Store
from netview.sysinfo import LocalNet, monitorable, parse_ipconfig
from netview.ui import App, short_vendor

from conftest import new_root
from test_engine import AP, GW, MACS, PC, FakeProber, cycle, env, status  # noqa: F401


# ---- 画面（レビュー指摘1: 自動巡回のあと画面が更新されない） ------------------
def test_ui_refreshes_after_auto_scan(env):
    pytest.importorskip("tkinter")
    eng, _, _ = env
    root = new_root()
    root.withdraw()
    try:
        app = App(root, eng, Settings())
        assert app.snap["last_scan"] is None
        app.tick()                  # 自動巡回を開始する
        app._worker.join(15)
        app.tick()                  # 完了を受けて画面を更新しなければならない
        assert app.snap["last_scan"] is not None
        assert "正常" in root.title()
    finally:
        root.destroy()


def test_short_vendor_drops_corporate_suffixes():
    assert short_vendor("I-O DATA, INC.") == "I-O DATA"
    assert short_vendor("TOSHIBA CLIENT SOLUTIONS CO., LTD.") == "TOSHIBA CLIENT SOLUTIONS"
    assert short_vendor("Shenzhen CYX Technology Co., Ltd.") == "Shenzhen CYX"
    assert short_vendor("BUFFALO.INC") == "BUFFALO"
    assert short_vendor(None) == ""


# ---- 観測の信頼性（指摘2・3） ------------------------------------------------
def test_no_network_on_monitor_pc_is_blind_not_everything_down(env):
    eng, _, clock = env
    cycle(eng, clock, 3)
    eng.localnets = []              # リンク断・IP 未取得
    cycle(eng, clock, 5)
    snap = eng.snapshot()
    assert snap["blind"]
    assert snap["overall"] == "ok"
    assert all(d["status"] == "up" for d in snap["devices"])


def test_gateway_down_with_network_present_is_recorded_as_real_outage(env):
    eng, p, clock = env
    cycle(eng, clock, 3)
    p.pingable.clear()
    p.in_arp.clear()
    cycle(eng, clock, 3)
    assert status(eng, GW) == "down"
    assert eng.snapshot()["overall"] == "ng"


def test_segment_change_replaces_guard_scope(tmp_path):
    clock = lambda: 1_000_000.0  # noqa: E731
    prober = FakeProber()
    prober.guard = Guard(["192.0.2.0/24"])
    new_net = LocalNet("198.51.100.10", ipaddress.ip_network("198.51.100.0/24"), "198.51.100.1")
    eng = Engine(Settings(), Store(str(tmp_path / "t.sqlite")), prober, OuiDb({}),
                 [LocalNet("192.0.2.10", ipaddress.ip_network("192.0.2.0/24"), GW)],
                 clock=clock, network_provider=lambda: [new_net])
    eng.run("routine")
    assert prober.guard.require("198.51.100.5") == "198.51.100.5"
    with pytest.raises(OutOfScope):
        prober.guard.require("192.0.2.5")          # 古いセグメントへは送らない


def test_scan_failure_is_exposed_not_swallowed(env):
    eng, p, _ = env

    def boom(cidr):
        raise RuntimeError("ping unavailable")
    p.sweep = boom
    assert eng.run("routine") is False
    assert "ping unavailable" in eng.snapshot()["error"]


# ---- 常時稼働の学習（指摘4） --------------------------------------------------
def test_long_outage_of_always_on_device_stays_alarm(env):
    eng, p, clock = env
    cycle(eng, clock, 60)
    p.pingable.discard(PC)
    p.in_arp.discard(PC)
    cycle(eng, clock, 200)          # 約33時間止まり続ける
    assert status(eng, PC) == "down"
    assert eng.snapshot()["overall"] == "ng"


def test_device_missing_for_two_weeks_is_considered_retired(env):
    eng, p, clock = env
    cycle(eng, clock, 60)
    p.pingable.discard(PC)
    p.in_arp.discard(PC)
    cycle(eng, clock, 5)
    assert status(eng, PC) == "down"
    clock.advance(15 * DAY)
    cycle(eng, clock, 1)
    assert status(eng, PC) == "off"
    assert eng.snapshot()["overall"] == "ok"


# ---- 範囲・ARP（指摘6・7・9・10・13） ----------------------------------------
def test_icmp_blocking_device_does_not_keep_badge_on_warn(env):
    eng, p, clock = env
    p.pingable.discard(GW)          # 最初から ICMP を返さないが ARP には載る
    cycle(eng, clock, 4)
    assert status(eng, GW) == "arp"
    assert eng.snapshot()["overall"] == "ok"


def test_zero_mac_arp_entries_are_ignored():
    text = "  192.0.2.50   00-00-00-00-00-00   無効\n  192.0.2.51   a4-00-00-00-00-33   動的\n"
    assert parse_arp(text) == {"192.0.2.51": "a4:00:00:00:00:33"}


def test_ip_keyed_device_is_merged_when_mac_becomes_known(env):
    eng, p, clock = env
    ghost = "192.0.2.99"
    p.pingable.add(ghost)           # ARP に載らない応答 → IP をキーに記録
    cycle(eng, clock)
    assert eng.store.device("ip-" + ghost)
    MACS[ghost] = "a4:00:00:00:00:63"
    try:
        p.in_arp.add(ghost)         # MAC が分かった
        cycle(eng, clock)
        assert eng.store.device("ip-" + ghost) is None
        assert eng.store.device(MACS[ghost])
    finally:
        del MACS[ghost]


def test_empty_traceroute_does_not_erase_previous_path(env):
    eng, p, _ = env
    eng.run("survey")
    assert len(eng.snapshot()["hops"]) == 2
    p.tracert = lambda target: []
    eng.run("survey")
    assert len(eng.snapshot()["hops"]) == 2


def test_ipconfig_with_two_addresses_takes_real_gateway():
    text = ("アダプター:\n  IPv4 : 192.0.2.10\n  mask : 255.255.255.0\n"
            "  IPv4 : 192.0.2.11\n  mask : 255.255.255.0\n  gw : 192.0.2.1\n")
    assert parse_ipconfig(text)[0].gateway == "192.0.2.1"


def test_vpn_adapter_and_duplicate_segment_are_not_monitored():
    text = ("Ethernet adapter Ethernet:\n  IPv4 : 192.0.2.10\n  mask : 255.255.255.0\n  gw : 192.0.2.1\n"
            "Wireless LAN adapter Wi-Fi:\n  IPv4 : 192.0.2.11\n  mask : 255.255.255.0\n  gw : 192.0.2.1\n"
            "PPP adapter Corp VPN:\n  IPv4 : 198.51.100.7\n  mask : 255.255.255.0\n  gw : 198.51.100.1\n")
    nets = monitorable(parse_ipconfig(text))
    assert [n.ip for n in nets] == ["192.0.2.10"]


def test_ambiguous_name_words_do_not_misclassify():
    assert classify(None, [], "CAMPUS-LAB").kind != "iot"
    assert classify(None, [], "BLUEPRINT-01").kind != "printer"
    assert classify(None, [], "PRN-2F").kind == "printer"
