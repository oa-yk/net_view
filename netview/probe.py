"""実際にパケットを送る層。送信の前に必ず Guard で範囲を確認する。

送ってよいのは「この PC が属するセグメント」と、経路追跡用に明示した外部アドレスだけ。
"""
import ipaddress
import re
import socket
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Dict, List, Optional

MAX_SWEEP_HOSTS = 1024


class OutOfScope(Exception):
    pass


class Guard:
    def __init__(self, networks, trace_targets=()):
        self.networks = [ipaddress.ip_network(n) for n in networks]
        self.trace_targets = {str(ipaddress.ip_address(t)) for t in trace_targets}

    def set_networks(self, networks):
        """この PC の所属セグメントが変わったとき、許可範囲を差し替える。"""
        self.networks = [ipaddress.ip_network(n) for n in networks]

    def require(self, ip: str) -> str:
        addr = ipaddress.ip_address(ip)
        if not any(addr in n for n in self.networks):
            raise OutOfScope("許可範囲外への送信を拒否: %s" % ip)
        return str(addr)

    def require_network(self, cidr: str):
        net = ipaddress.ip_network(cidr)
        self.require(str(net.network_address))
        self.require(str(net.broadcast_address))
        return net

    def require_trace_target(self, ip: str) -> str:
        addr = str(ipaddress.ip_address(ip))
        if addr not in self.trace_targets:
            raise OutOfScope("経路追跡の許可先ではありません: %s" % ip)
        return addr


_MAC = re.compile(r"(?i)\b([0-9a-f]{1,2}(?:[-:][0-9a-f]{1,2}){5})\b")   # macOS は桁を省く（0:5d:4d:f）
_IP = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")
_RTT = re.compile(r"[=<]\s*(\d+(?:\.\d+)?)\s*ms", re.I)
_HOP = re.compile(r"^\s*(\d+)\s+(.*)$")
_HOP_MS = re.compile(r"(<?\d+)\s*ms", re.I)
_NBT_NAME = re.compile(r"^\s*(\S+)\s+<00>\s+\S+", re.M)


def parse_arp(text: str) -> Dict[str, str]:
    """`arp -a` の出力から {ip: mac}。ブロードキャスト/マルチキャストは除く。"""
    table = {}
    for line in text.splitlines():
        ip = _IP.search(line)
        mac = _MAC.search(line)
        if not ip or not mac:
            continue
        m = ":".join(p.zfill(2) for p in mac.group(1).lower().replace("-", ":").split(":"))
        if m in ("ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00") or m.startswith("01:00:5e"):
            continue
        table[ip.group(1)] = m
    return table


def parse_tracert(text: str) -> List[dict]:
    """`tracert` の出力から [{n, ip or None, rtt or None}]。応答なしの行は ip=None。"""
    hops = []
    for line in text.splitlines():
        m = _HOP.match(line)
        if not m:
            continue
        rest = m.group(2)
        ips = _IP.findall(rest)
        ms = _HOP_MS.findall(rest)
        rtt = None
        if ms:
            rtt = 1.0 if ms[0].startswith("<") else float(ms[0])
        hops.append({"n": int(m.group(1)), "ip": ips[0] if ips else None, "rtt": rtt})
    return hops


# 登録機関ごとに項目名が違う。上にあるものほど「利用者の組織名」に近いので優先する
_WHOIS_KEYS = ("orgname", "org-name", "[organization]", "[組織名]", "owner", "descr", "organization", "netname")


def parse_whois(text: str) -> Optional[str]:
    """whois の出力から、IP を持つ組織の名前（ISP・会社名）。分からなければ None。"""
    found = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line[0] in "%#":
            continue
        if ":" in line and not line.startswith(("[", "a.", "b.", "c.", "d.", "e.", "f.", "g.", "h.")):
            key, _, val = line.partition(":")
        else:   # JPNIC: 「g. [Organization]      SO-Net Service」
            m = re.match(r"^(?:[a-z]\.\s*)?(\[[^\]]+\])\s+(.*)$", line)
            if not m:
                continue
            key, val = m.group(1), m.group(2)
        key, val = key.strip().lower(), val.strip()
        if val and key in _WHOIS_KEYS and key not in found:
            found[key] = val
    for key in _WHOIS_KEYS:
        if key in found:
            return re.sub(r"\s+\(\w+\)$", "", found[key])[:60]   # 末尾の組織 ID「(GOGL)」は省く
    return None


def parse_nbtstat(text: str) -> Optional[str]:
    m = _NBT_NAME.search(text)
    return m.group(1) if m else None


_NBSTAT_QUERY = (b"\x13\x37\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00" + b"\x20" + b"CK" + b"AA" * 15
                 + b"\x00\x00\x21\x00\x01")   # NetBIOS ノード状態の問い合わせ（名前「*」）


def parse_nbstat_reply(data: bytes) -> Optional[str]:
    """NetBIOS ノード状態の応答から、機器名（個別名・種類 00）を取り出す。読めなければ None。"""
    try:
        pos = 12
        pos = pos + 2 if data[pos] & 0xC0 == 0xC0 else data.index(b"\x00", pos) + 1
        pos += 10   # 種類・クラス・TTL・長さ
        count = data[pos]
        pos += 1
        for i in range(count):
            raw = data[pos + 18 * i: pos + 18 * i + 18]
            if len(raw) < 18:
                break
            flags = (raw[16] << 8) | raw[17]
            if raw[15] == 0 and not flags & 0x8000:   # 種類 00 かつ グループ名ではない
                for enc in ("utf-8", "cp932"):
                    try:
                        name = raw[:15].decode(enc).strip(" \x00")
                        return name or None
                    except UnicodeDecodeError:
                        continue
    except (IndexError, ValueError):
        pass
    return None


def _netbios_name(ip: str, timeout: float = 2.0) -> Optional[str]:
    """UDP 137 で機器名を直接尋ねる（OS のコマンドに頼らないので、Linux でも使える）。"""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        s.sendto(_NBSTAT_QUERY, (ip, 137))
        data, _ = s.recvfrom(1024)
    except OSError:
        return None
    finally:
        s.close()
    return parse_nbstat_reply(data)


def run_command(cmd: List[str], timeout: float) -> str:
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        out = subprocess.run(
            cmd, capture_output=True, timeout=timeout, creationflags=flags
        ).stdout
    except (subprocess.TimeoutExpired, OSError):
        return ""
    for enc in ("utf-8", "cp932"):
        try:
            return out.decode(enc)
        except UnicodeDecodeError:
            continue
    return out.decode("utf-8", errors="replace")


class Prober:
    def __init__(self, guard: Guard, ping_timeout_ms: int = 1000, tcp_timeout: float = 0.6):
        self.guard = guard
        self.ping_timeout_ms = ping_timeout_ms
        self.tcp_timeout = tcp_timeout

    def ping(self, ip: str) -> Optional[float]:
        """応答があれば往復時間(ms)、なければ None。"""
        ip = self.guard.require(ip)
        if sys.platform == "win32":
            cmd = ["ping", "-n", "1", "-w", str(self.ping_timeout_ms), ip]
        elif sys.platform == "darwin":
            cmd = ["ping", "-c", "1", "-W", str(self.ping_timeout_ms), ip]   # macOS の -W はミリ秒
        else:
            cmd = ["ping", "-c", "1", "-W", str(max(1, self.ping_timeout_ms // 1000)), ip]
        out = run_command(cmd, self.ping_timeout_ms / 1000 + 3)
        # Windows は到達不能でも終了コード 0 を返すので TTL の有無で判定する
        if "ttl=" not in out.lower():
            return None
        m = _RTT.search(out)
        return float(m.group(1)) if m else 0.0

    def tcp_open(self, ip: str, port: int) -> bool:
        """接続できたら True。接続して閉じるだけで、データは送らない。"""
        ip = self.guard.require(ip)
        try:
            with socket.create_connection((ip, port), timeout=self.tcp_timeout):
                return True
        except OSError:
            return False

    def arp_table(self) -> Dict[str, str]:
        """OS の ARP キャッシュを読む（パケットは送らない）。"""
        cmd = ["arp", "-a"] if sys.platform == "win32" else ["arp", "-an"]
        table = parse_arp(run_command(cmd, 10))
        if not table and sys.platform != "win32":   # net-tools が無い Linux は iproute2 の近隣テーブルを読む
            table = parse_arp(run_command(["ip", "-4", "neigh", "show"], 10))
        return table

    def sweep(self, cidr: str, workers: int = 32) -> Dict[str, float]:
        """セグメントを掃引し、ICMP 応答のあった {ip: rtt}。"""
        net = self.guard.require_network(cidr)
        hosts = [str(h) for h in net.hosts()]
        if len(hosts) > MAX_SWEEP_HOSTS:
            raise OutOfScope("掃引対象が大きすぎます: %d" % len(hosts))
        with ThreadPoolExecutor(max_workers=workers) as ex:
            rtts = list(ex.map(self.ping, hosts))
        return {h: r for h, r in zip(hosts, rtts) if r is not None}

    def tracert(self, target: str) -> List[dict]:
        target = self.guard.require_trace_target(target)
        cmd = (["tracert", "-d", "-h", "20", "-w", "1000", target] if sys.platform == "win32"
               else ["traceroute", "-n", "-m", "20", "-w", "1", target])
        return parse_tracert(run_command(cmd, 120))

    def hostname(self, ip: str) -> Optional[str]:
        """NetBIOS 名（対象へ直接問い合わせる）。取れなければ None。

        逆引きDNSは OS 設定の DNS サーバ（範囲外の可能性）へ問い合わせるので使わない。
        """
        ip = self.guard.require(ip)
        if sys.platform == "win32":
            name = parse_nbtstat(run_command(["nbtstat", "-A", ip], 5))
            if name:
                return name
        return _netbios_name(ip)
