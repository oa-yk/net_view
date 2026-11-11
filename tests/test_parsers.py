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



def _nbstat_reply(names):
    body = bytes([len(names)]) + b"".join(
        n.encode("cp932").ljust(15) + bytes([suffix, flags >> 8, flags & 0xFF]) for n, suffix, flags in names)
    return (b"\x13\x37\x84\x00\x00\x00\x00\x01\x00\x00\x00\x00" + b"\x20" + b"CK" + b"AA" * 15 + b"\x00"
            + b"\x00\x21\x00\x01\x00\x00\x00\x00" + (len(body) + 0).to_bytes(2, "big") + body)


def test_nbstat_reply_gives_the_unique_workstation_name():
    from netview.probe import parse_nbstat_reply
    data = _nbstat_reply([("WORKGROUP", 0, 0x8400), ("FILESERVER", 0, 0x0400), ("FILESERVER", 0x20, 0x0400)])
    assert parse_nbstat_reply(data) == "FILESERVER"


def test_nbstat_reply_that_is_garbage_gives_none():
    from netview.probe import parse_nbstat_reply
    assert parse_nbstat_reply(b"") is None and parse_nbstat_reply(b"\x00" * 20) is None


def test_re_enrichment_that_finds_no_name_keeps_the_known_name(tmp_path):
    from netview.store import Store
    st = Store(str(tmp_path / "t.sqlite"))
    st.upsert_devices([("a4:00:00:00:00:01", "192.0.2.5")], 1.0)
    st.set_enrichment("a4:00:00:00:00:01", None, "FILESERVER", [], 1.0, "pc", "高", [])
    st.set_enrichment("a4:00:00:00:00:01", None, None, [], 2.0, "pc", "高", [])
    assert st.device("a4:00:00:00:00:01")["name"] == "FILESERVER"


def test_nbstat_reply_with_a_compressed_name_pointer():
    from netview.probe import parse_nbstat_reply
    data = _nbstat_reply([("FILESERVER", 0, 0x0400)])
    head = data[:12]
    body = data[12 + 34:]   # 名前(34バイト)を圧縮ポインタ(2バイト)に置き換える
    assert parse_nbstat_reply(head + b"\xc0\x0c" + body) == "FILESERVER"


ARP_MAC = """\
? (192.0.2.1) at a4:0:0:0:1:b on en0 ifscope [ethernet]
? (192.0.2.9) at (incomplete) on en0 ifscope [ethernet]
? (192.0.2.255) at ff:ff:ff:ff:ff:ff on en0 ifscope [ethernet]
"""


def test_parse_arp_macos_zero_pads_octets():
    # macOS は桁を省いて表示する（0:5d → 00:5d）
    assert parse_arp(ARP_MAC) == {"192.0.2.1": "a4:00:00:00:01:0b"}


def test_ping_timeout_is_milliseconds_on_macos(monkeypatch):
    import netview.probe as probe
    seen = {}
    monkeypatch.setattr(probe.sys, "platform", "darwin")
    monkeypatch.setattr(probe, "run_command", lambda cmd, t: seen.setdefault("cmd", cmd) and "ttl=64 time=0.487 ms")
    p = probe.Prober(Guard(["192.0.2.0/24"]), ping_timeout_ms=1000)
    assert p.ping("192.0.2.1") == 0.487
    assert seen["cmd"][seen["cmd"].index("-W") + 1] == "1000"


IFCONFIG_MAC = """\
lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384
\tinet 127.0.0.1 netmask 0xff000000
en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
\tinet 192.0.2.77 netmask 0xffffff00 broadcast 192.0.2.255
\tstatus: active
utun3: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1380
\tinet 198.51.100.5 netmask 0xffffffff
"""
ROUTE_MAC = """\
   route to: default
    gateway: 192.0.2.1
  interface: en0
"""


def test_parse_ifconfig_macos():
    from netview.sysinfo import monitorable, parse_ifconfig
    nets = monitorable(parse_ifconfig(IFCONFIG_MAC, ROUTE_MAC))
    assert [(n.ip, str(n.network), n.gateway, n.adapter) for n in nets] == [
        ("192.0.2.77", "192.0.2.0/24", "192.0.2.1", "en0")]


def test_macos_utun_is_treated_as_vpn():
    from netview.sysinfo import LocalNet, monitorable
    import ipaddress
    nets = [LocalNet("192.0.2.77", ipaddress.ip_network("192.0.2.0/24"), "192.0.2.1", "en0"),
            LocalNet("198.51.100.5", ipaddress.ip_network("198.51.100.0/24"), "198.51.100.1", "utun3")]
    assert [n.adapter for n in monitorable(nets)] == ["en0"]
