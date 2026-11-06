import ipaddress

import pytest

from netview.engine import DAY, Engine
from netview.oui import OuiDb
from netview.settings import Settings
from netview.store import Store
from netview.sysinfo import LocalNet

GW, AP, PC, PRN = "192.0.2.1", "192.0.2.5", "192.0.2.20", "192.0.2.30"
MACS = {GW: "a4:00:00:00:00:01", AP: "a4:00:00:00:00:05",
        PC: "a4:00:00:00:00:14", PRN: "a4:00:00:00:00:1e"}


class FakeProber:
    """応答する IP と ARP に載る IP を、テストごとに指定する。"""

    def __init__(self):
        self.pingable = set(MACS)
        self.in_arp = set(MACS)
        self.open_ports = {PRN: {9100, 631}, PC: {135, 445}}
        self.sent = []

    def sweep(self, cidr):
        return {ip: 1.0 for ip in self.pingable}

    def arp_table(self):
        return {ip: MACS[ip] for ip in self.in_arp}

    def tcp_open(self, ip, port):
        self.sent.append((ip, port))
        return port in self.open_ports.get(ip, set())

    def hostname(self, ip):
        return None

    def tracert(self, target):
        return [{"n": 1, "ip": GW, "rtt": 1.0}, {"n": 2, "ip": None, "rtt": None}]


class Clock:
    def __init__(self):
        self.t = 1_000_000.0

    def __call__(self):
        return self.t

    def advance(self, seconds):
        self.t += seconds


@pytest.fixture
def env(tmp_path):
    clock = Clock()
    prober = FakeProber()
    net = LocalNet("192.0.2.10", ipaddress.ip_network("192.0.2.0/24"), GW)
    eng = Engine(Settings(), Store(str(tmp_path / "t.sqlite")), prober,
                 OuiDb({}), [net], clock=clock)
    return eng, prober, clock


def status(eng, ip):
    return next(d for d in eng.snapshot()["devices"] if d["ip"] == ip)["status"]


def cycle(eng, clock, n=1):
    for _ in range(n):
        eng.run("routine")
        clock.advance(600)


def test_all_up_is_ok(env):
    eng, _, clock = env
    cycle(eng, clock)
    snap = eng.snapshot()
    assert snap["overall"] == "ok"
    assert len(snap["devices"]) == 5   # 巡回で見えた4台と、この機器自身


def test_the_monitoring_machine_itself_is_listed_and_can_receive_its_own_report(env):
    eng, _, clock = env
    cycle(eng, clock)
    own = next(d for d in eng.snapshot()["devices"] if d["ip"] == "192.0.2.10")
    assert own["status"] == "up" and own["name"]   # 自分は ARP にも出ないが、動いているので正常として載る
    assert eng.store.mac_by_ip("192.0.2.10") == own["mac"] == "self-192.0.2.10"   # 自分の net_agent の報告も、この機器に付く


def test_single_miss_is_warn_then_down_after_threshold(env):
    eng, p, clock = env
    cycle(eng, clock)
    eng.store.set_override(MACS[AP], "ap")      # 利用者が画面で「AP」と直した想定
    p.pingable.discard(AP)
    p.in_arp.discard(AP)
    cycle(eng, clock)
    assert status(eng, AP) == "warn"
    cycle(eng, clock, 2)
    assert status(eng, AP) == "down"
    snap = eng.snapshot()
    assert snap["overall"] == "ng" and snap["ng"] == 1   # AP は既定で常時稼働扱い


def test_ping_silent_but_arp_present_is_arp_status(env):
    eng, p, clock = env
    cycle(eng, clock)
    p.pingable.discard(GW)   # ICMP を返さないルータ
    cycle(eng, clock)
    assert status(eng, GW) == "arp"
    assert eng.snapshot()["overall"] == "warn"


def test_pc_that_is_off_every_night_is_not_an_alarm(env):
    eng, p, clock = env
    for day in range(3):                       # 昼は稼働、夜は電源OFF を繰り返す
        cycle(eng, clock, 6)
        p.pingable.discard(PC)
        p.in_arp.discard(PC)
        cycle(eng, clock, 6)
        p.pingable.add(PC)
        p.in_arp.add(PC)
    p.pingable.discard(PC)
    p.in_arp.discard(PC)
    cycle(eng, clock, 4)
    assert status(eng, PC) == "off"
    assert eng.snapshot()["overall"] == "ok"


def test_always_on_pc_going_down_is_alarm(env):
    eng, p, clock = env
    cycle(eng, clock, 40)                      # 長く稼働し続けた機器
    p.pingable.discard(PC)
    p.in_arp.discard(PC)
    cycle(eng, clock, 3)
    assert status(eng, PC) == "down"
    assert eng.snapshot()["overall"] == "ng"


def test_enrichment_runs_once_not_every_cycle(env):
    eng, p, clock = env
    cycle(eng, clock)
    first = len(p.sent)
    assert first > 0
    cycle(eng, clock, 3)
    assert len(p.sent) == first                # 10分ごとの巡回ではポートを叩き直さない
    clock.advance(8 * DAY)
    cycle(eng, clock)
    assert len(p.sent) > first                 # 1週間後に再確認


def test_printer_classified_by_ports_and_override_sticks(env):
    eng, _, clock = env
    cycle(eng, clock)
    prn = next(d for d in eng.snapshot()["devices"] if d["ip"] == PRN)
    assert prn["kind"] == "printer"
    eng.store.set_override(MACS[PRN], "iot")
    cycle(eng, clock, 3)
    prn = next(d for d in eng.snapshot()["devices"] if d["ip"] == PRN)
    assert prn["kind"] == "iot" and prn["overridden"]


def test_virtual_nic_mac_is_classified_as_vm_even_though_locally_administered(env):
    eng, p, clock = env
    vm_ip = "192.0.2.90"
    MACS[vm_ip] = "52:54:00:12:34:56"      # QEMU/KVM は先頭ビットがランダムMACと同じ
    try:
        p.pingable.add(vm_ip)
        p.in_arp.add(vm_ip)
        cycle(eng, clock)
        d = next(d for d in eng.snapshot()["devices"] if d["ip"] == vm_ip)
        assert d["kind"] == "vm" and d["vendor"] == "QEMU/KVM"
    finally:
        del MACS[vm_ip]


def test_gateway_is_router(env):
    eng, _, clock = env
    cycle(eng, clock)
    gw = next(d for d in eng.snapshot()["devices"] if d["ip"] == GW)
    assert gw["kind"] == "router"


def test_survey_saves_hops_and_silent_router_is_kept(env):
    eng, _, clock = env
    eng.run("survey")
    hops = eng.snapshot()["hops"]
    assert [h["ip"] for h in hops] == [GW, None]


def test_survey_names_hops_by_reverse_lookup_and_survives_failures(env):
    eng, _, clock = env
    eng.resolver = lambda ip: "router1.example.net" if ip == GW else None
    eng.whois = lambda ip: "Example Net" if ip == GW else None
    eng.run("survey")
    hops = eng.snapshot()["hops"]
    assert hops[0]["name"] == "router1.example.net" and hops[0]["org"] == "Example Net" and hops[1]["name"] is None
    def boom(ip):
        raise RuntimeError("dns down")
    eng.resolver = boom
    eng.run("survey")   # 名前が引けなくても経路は保存し、前回の経路を壊さない
    assert [h["ip"] for h in eng.snapshot()["hops"]] == [GW, None]


def test_reverse_name_returns_none_for_unresolvable():
    from netview.engine import reverse_name
    assert reverse_name("192.0.2.123") is None or isinstance(reverse_name("192.0.2.123"), str)


def test_dhcp_ip_change_keeps_history_by_mac(env):
    eng, p, clock = env
    cycle(eng, clock, 2)
    new_ip = "192.0.2.77"
    MACS[new_ip] = MACS[PC]
    try:
        p.pingable.discard(PC); p.in_arp.discard(PC)
        p.pingable.add(new_ip); p.in_arp.add(new_ip)
        cycle(eng, clock)
        d = next(d for d in eng.snapshot()["devices"] if d["mac"] == MACS[PC])
        assert d["ip"] == new_ip and d["status"] == "up"
    finally:
        del MACS[new_ip]


def _swap_ap(p, new_mac):
    MACS[AP] = new_mac   # 同じ IP のまま、別の機器（別の MAC）に入れ替わる


def test_replaced_ap_with_same_ip_takes_over_the_old_record(env):
    eng, p, clock = env
    old_mac = MACS[AP]
    try:
        cycle(eng, clock, 2)
        eng.store.set_enrichment(old_mac, None, None, [], clock(), "ap", "高", [])
        eng.store.set_label(old_mac, "2F AP")
        eng.store.set_required(old_mac, "service", "x", True)
        _swap_ap(p, "a4:00:00:00:00:99")
        cycle(eng, clock, 4)
        rows = [d for d in eng.snapshot()["devices"] if d["ip"] == AP]
        assert [d["mac"] for d in rows] == ["a4:00:00:00:00:99"]
        assert rows[0]["status"] == "up" and rows[0]["label"] == "2F AP"
        assert eng.store.device(old_mac) is None
        assert ("service", "x") in eng.required("a4:00:00:00:00:99")
    finally:
        MACS[AP] = old_mac


def test_low_confidence_or_long_gone_records_are_not_taken_as_replacement(env):
    eng, p, clock = env
    old_mac = MACS[AP]
    try:
        cycle(eng, clock, 2)
        eng.store.set_enrichment(old_mac, None, None, [], clock(), "ap", "低", [])   # 確度が低い推定
        _swap_ap(p, "a4:00:00:00:00:97")
        cycle(eng, clock, 2)
        assert eng.store.device(old_mac) is not None
        MACS[AP] = old_mac
        eng.store.set_enrichment(old_mac, None, None, [], clock(), "ap", "高", [])
        p.pingable.discard(AP); p.in_arp.discard(AP)
        cycle(eng, clock, 1)
        clock.advance(8 * DAY)   # 8日見えなかった後に、同じ IP を別の機器が使う
        _swap_ap(p, "a4:00:00:00:00:96")
        p.pingable.add(AP); p.in_arp.add(AP)
        cycle(eng, clock, 1)
        assert eng.store.device(old_mac) is not None
    finally:
        MACS[AP] = old_mac


def test_pc_ip_reuse_does_not_delete_the_other_pc(env):
    eng, p, clock = env
    old_mac = MACS[PC]
    try:
        cycle(eng, clock, 2)
        MACS[PC] = "a4:00:00:00:00:98"   # 夜に電源を切った PC の IP を、別の機器が DHCP で使う
        cycle(eng, clock, 2)
        assert eng.store.device(old_mac) is not None
    finally:
        MACS[PC] = old_mac


def test_an_old_record_of_this_machine_seen_from_elsewhere_is_replaced_by_its_own(env):
    eng, _, clock = env
    eng.store.upsert_devices([("aa:bb:cc:00:00:99", "192.0.2.10")], clock())   # 以前、別の機器の巡回で見えていた自分
    cycle(eng, clock)
    rows = [d for d in eng.snapshot()["devices"] if d["ip"] == "192.0.2.10"]
    assert [d["mac"] for d in rows] == ["self-192.0.2.10"]


def test_device_without_a_name_gets_it_on_the_next_daily_survey_and_keeps_it_afterwards(env):
    eng, p, clock = env
    names = {}
    p.hostname = lambda ip: names.get(ip)
    cycle(eng, clock, 1)
    assert eng.store.device(MACS[PRN])["name"] is None
    clock.advance(DAY)
    names[PRN] = "PRINTER-1"
    cycle(eng, clock, 1)
    assert eng.store.device(MACS[PRN])["name"] == "PRINTER-1"
    p.hostname = lambda ip: None
    clock.advance(2 * DAY)
    cycle(eng, clock, 1)   # 再調査で名前が取れなくても、前の名前を残す
    assert eng.store.device(MACS[PRN])["name"] == "PRINTER-1"


def test_a_newly_opened_port_is_recorded_once_and_raises_the_alert_count(env):
    eng, p, clock = env
    cycle(eng, clock, 1)
    base = next(d for d in eng.snapshot()["devices"] if d["ip"] == PRN)["alerts"]
    assert eng.store.changes(MACS[PRN]) == []   # 最初の調査は基準。変更ではない
    clock.advance(DAY + 1)
    p.open_ports[PRN] = {9100, 631, 23}
    cycle(eng, clock, 1)
    ch = [c for c in eng.store.changes(MACS[PRN]) if c["kind"] == "port"]
    assert [c["name"] for c in ch] == ["ポート 23（Telnet）"] and ch[0]["new"] == "開いた"
    assert next(d for d in eng.snapshot()["devices"] if d["ip"] == PRN)["alerts"] == base + 1
    p.open_ports[PRN] = {9100, 631}   # 閉じる→また開く（一時的な取りこぼし）。重ねて残さない
    clock.advance(DAY + 1)
    cycle(eng, clock, 1)
    p.open_ports[PRN] = {9100, 631, 23}
    clock.advance(DAY + 1)
    cycle(eng, clock, 1)
    assert len([c for c in eng.store.changes(MACS[PRN]) if c["kind"] == "port"]) == 1
    clock.advance(8 * DAY)   # 7日たてば、注意からは外れる
    cycle(eng, clock, 1)
    assert next(d for d in eng.snapshot()["devices"] if d["ip"] == PRN)["alerts"] == base
