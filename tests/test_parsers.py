import ipaddress

import pytest

from netview.probe import Guard, OutOfScope, parse_arp, parse_nbtstat, parse_tracert
from netview.sysinfo import parse_ipconfig

ARP_WIN = """
インターフェイス: 192.0.2.10 --- 0x5
  インターネット アドレス  物理アドレス          種類
  192.0.2.1             aa-bb-cc-00-00-01     動的
  192.0.2.20            aa-bb-cc-00-00-14     動的
  192.0.2.255           ff-ff-ff-ff-ff-ff     静的
  224.0.0.22            01-00-5e-00-00-16     静的
"""

TRACERT_EN = """
Tracing route to dns.example [203.0.113.8]
over a maximum of 20 hops:

  1    <1 ms    <1 ms    <1 ms  192.0.2.1
  2     *        *        *     Request timed out.
  3    12 ms    11 ms    12 ms  198.51.100.9
  4    15 ms    14 ms    15 ms  203.0.113.8

Trace complete.
"""

TRACERT_JA = """
dns.example [203.0.113.8] へのルートをトレースしています
経由するホップ数は最大 20 です:

  1    <1 ms    <1 ms    <1 ms  192.0.2.1
  2     *        *        *     要求がタイムアウトしました。
  3    12 ms    11 ms    12 ms  203.0.113.8

トレースを完了しました。
"""

IPCONFIG_JA = """
Windows IP 構成


イーサネット アダプター イーサネット:

   接続固有の DNS サフィックス . . . . .:
   IPv4 アドレス . . . . . . . . . . . .: 192.0.2.10
   サブネット マスク . . . . . . . . . .: 255.255.255.0
   デフォルト ゲートウェイ . . . . . . .: 192.0.2.1

イーサネット アダプター 切断中:

   メディアの状態. . . . . . . . . . . .: メディアは接続されていません
"""


def test_parse_arp_skips_broadcast_and_multicast():
    assert parse_arp(ARP_WIN) == {
        "192.0.2.1": "aa:bb:cc:00:00:01",
        "192.0.2.20": "aa:bb:cc:00:00:14",
    }


@pytest.mark.parametrize("text", [TRACERT_EN, TRACERT_JA])
def test_parse_tracert_marks_silent_router_as_none(text):
    hops = parse_tracert(text)
    assert hops[0] == {"n": 1, "ip": "192.0.2.1", "rtt": 1.0}
    assert hops[1] == {"n": 2, "ip": None, "rtt": None}
    assert hops[-1]["ip"] == "203.0.113.8"


def test_parse_nbtstat_takes_machine_name():
    text = "    PC-EXAMPLE-01  <00>  UNIQUE  Registered\n    WORKGRP  <00>  GROUP  Registered\n"
    assert parse_nbtstat(text) == "PC-EXAMPLE-01"


def test_parse_ipconfig_ignores_disconnected_adapter():
    nets = parse_ipconfig(IPCONFIG_JA)
    assert len(nets) == 1
    assert nets[0].ip == "192.0.2.10"
    assert nets[0].gateway == "192.0.2.1"
    assert nets[0].network == ipaddress.ip_network("192.0.2.0/24")


def test_virtual_adapter_without_gateway_is_not_monitored():
    from netview.sysinfo import monitorable
    text = IPCONFIG_JA + (
        "\nイーサネット アダプター 仮想:\n\n"
        "   IPv4 アドレス . . . . . . . . . . . .: 198.51.100.1\n"
        "   サブネット マスク . . . . . . . . . .: 255.255.255.0\n")
    nets = monitorable(parse_ipconfig(text))
    assert [n.ip for n in nets] == ["192.0.2.10"]
    only_virtual = monitorable(parse_ipconfig(text.split("イーサネット アダプター 切断中")[0].replace(
        "192.0.2.10", "198.51.100.2").replace("デフォルト ゲートウェイ . . . . . . .: 192.0.2.1", "")))
    assert only_virtual
    both = monitorable(parse_ipconfig(text), include_virtual=True)
    assert [n.ip for n in both] == ["192.0.2.10", "198.51.100.1"]


def test_parse_ipconfig_narrows_huge_segment():
    text = "アダプター:\n  IPv4 : 10.1.2.3\n  mask : 255.0.0.0\n  gw : 10.0.0.1\n"
    assert parse_ipconfig(text)[0].network == ipaddress.ip_network("10.1.2.0/24")


def test_guard_blocks_outside_segment_and_untrusted_trace_target():
    g = Guard(["192.0.2.0/24"], trace_targets=["203.0.113.8"])
    assert g.require("192.0.2.5") == "192.0.2.5"
    with pytest.raises(OutOfScope):
        g.require("198.51.100.1")
    with pytest.raises(OutOfScope):
        g.require_network("192.0.2.0/23")
    with pytest.raises(OutOfScope):
        g.require_trace_target("198.51.100.1")
    assert g.require_trace_target("203.0.113.8") == "203.0.113.8"

