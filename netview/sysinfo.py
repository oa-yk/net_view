"""この PC が属するセグメントとゲートウェイを OS のコマンドから知る。"""
import ipaddress
import re
import sys
from dataclasses import dataclass, field
from typing import List, Optional

from .probe import run_command

_IP = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")
MAX_PREFIX_SPAN = 22  # これより広いセグメントは自分の周りの /24 に絞る
# 他社・別拠点への入口になり得る VPN 系アダプタの名前
_VPN_NAME = re.compile(
    r"(?<![a-z])(vpn|tap|u?tun|ppp|wireguard|openvpn|zerotier|tailscale)(?![a-z])", re.I)   # utun は macOS


@dataclass
class LocalNet:
    ip: str
    network: ipaddress.IPv4Network
    gateway: Optional[str]
    adapter: str = ""
    aliases: List[str] = field(default_factory=list)   # 同じセグメントにある、この機器のほかの IP


def _is_mask(text: str) -> bool:
    try:
        ipaddress.ip_network("0.0.0.0/" + text)
        return True
    except ValueError:
        return False


def parse_ipconfig(text: str) -> List[LocalNet]:
    """`ipconfig` の出力（言語に依存しない）から {IP, マスク, GW} を取り出す。

    1つのアダプタに複数の IPv4 があると、並びは「IP, マスク, IP, マスク, GW」になる。
    """
    nets = []
    block = []
    name = ""

    def flush():
        ips = [i for blk in block for i in _IP.findall(blk)]
        if len(ips) >= 2 and _is_mask(ips[1]) and not ips[0].startswith(("169.254.", "127.")):
            net = ipaddress.ip_interface("%s/%s" % (ips[0], ips[1])).network
            if net.prefixlen < MAX_PREFIX_SPAN:
                net = ipaddress.ip_network("%s/24" % ips[0], strict=False)
            gw = ips[-1] if len(ips) >= 3 and len(ips) % 2 == 1 else None
            nets.append(LocalNet(ips[0], net, gw, name))

    for line in text.splitlines():
        if line.strip() and not line[0].isspace():  # アダプターの見出し行
            flush()
            block = []
            name = line.strip().rstrip(":")
        else:
            block.append(line)
    flush()
    return nets


def monitorable(nets: List[LocalNet], include_virtual: bool = False) -> List[LocalNet]:
    """監視対象にするネットワークを選ぶ。

    通常は GW を持ち、VPN 系でないものだけ。どれも該当しないときと include_virtual のときは
    全部（ただし同じセグメントの重複は1つにまとめる）。
    """
    if not include_virtual:
        picked = [n for n in nets if n.gateway and not _VPN_NAME.search(n.adapter)]
        nets = picked or nets
    seen, out = {}, []
    for n in nets:
        if n.network not in seen:
            seen[n.network] = n
            out.append(n)
        else:
            seen[n.network].aliases.append(n.ip)
    return out


def parse_ip_addr(addr_text: str, route_text: str) -> List[LocalNet]:
    """Linux の `ip -4 -o addr show` と `ip -4 route show default` から {IP, マスク, GW} を取り出す。"""
    gateways = {}
    for line in route_text.splitlines():
        m = re.match(r"\s*default\s+via\s+(\S+)(?:.*?\bdev\s+(\S+))?", line)
        if m and m.group(2):
            gateways.setdefault(m.group(2), m.group(1))
    nets = []
    for line in addr_text.splitlines():
        m = re.search(r"^\d+:\s+(\S+)\s+inet\s+(\d{1,3}(?:\.\d{1,3}){3})/(\d{1,2})", line)
        if not m:
            continue
        dev, ip, plen = m.group(1).split("@")[0], m.group(2), int(m.group(3))
        if ip.startswith(("169.254.", "127.")) or plen > 32:
            continue
        net = ipaddress.ip_network("%s/%d" % (ip, plen), strict=False)
        if net.prefixlen < MAX_PREFIX_SPAN:
            net = ipaddress.ip_network("%s/24" % ip, strict=False)
        nets.append(LocalNet(ip, net, gateways.get(dev), dev))
    return nets


def parse_ifconfig(if_text: str, route_text: str) -> List[LocalNet]:
    """macOS の `ifconfig` と `route -n get default` から {IP, マスク, GW} を取り出す。

    マスクは 16 進（0xffffff00）で出る。既定の経路のインターフェースだけが GW を持つ。
    """
    gw, gw_if = None, None
    for line in route_text.splitlines():
        m = re.match(r"\s*gateway:\s*(\S+)", line)
        if m:
            gw = m.group(1)
        m = re.match(r"\s*interface:\s*(\S+)", line)
        if m:
            gw_if = m.group(1)
    nets, dev = [], ""
    for line in if_text.splitlines():
        head = re.match(r"^([A-Za-z0-9]+):", line)
        if head:
            dev = head.group(1)
            continue
        m = re.match(r"\s+inet\s+(\d{1,3}(?:\.\d{1,3}){3})\s+netmask\s+(0x[0-9a-fA-F]{8})", line)
        if not m:
            continue
        ip = m.group(1)
        if ip.startswith(("169.254.", "127.")):
            continue
        mask = str(ipaddress.IPv4Address(int(m.group(2), 16)))
        if not _is_mask(mask):
            continue
        net = ipaddress.ip_interface("%s/%s" % (ip, mask)).network
        if net.prefixlen < MAX_PREFIX_SPAN:
            net = ipaddress.ip_network("%s/24" % ip, strict=False)
        nets.append(LocalNet(ip, net, gw if dev == gw_if else None, dev))
    return nets


def local_networks(include_virtual: bool = False) -> List[LocalNet]:
    if sys.platform == "win32":
        return monitorable(parse_ipconfig(run_command(["ipconfig"], 15)), include_virtual)
    if sys.platform == "darwin":
        return monitorable(parse_ifconfig(run_command(["ifconfig"], 15),
                                          run_command(["route", "-n", "get", "default"], 15)), include_virtual)
    nets = parse_ip_addr(run_command(["ip", "-4", "-o", "addr", "show"], 15),
                         run_command(["ip", "-4", "route", "show", "default"], 15))
    return monitorable(nets, include_virtual)
