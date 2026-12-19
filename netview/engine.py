"""巡回と状態判定。

- 普段（巡回）: この PC のセグメントを掃引し、ARP と合わせて機器の生死を記録する。
- 初回調査（手動）: 加えて、外部アドレスまでの経路（ルータ）を追う。
"""
import ipaddress
import json
import shutil
import socket
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Callable, Dict, List, Optional

from . import classify
from .probe import parse_whois
from .oui import OuiDb, is_random, virtual_platform
from .settings import Settings
from .store import Store
from .sysinfo import LocalNet

PORTS = (22, 23, 80, 135, 139, 443, 445, 515, 554, 631, 1883, 3389, 8883, 9100)
ENRICH_INTERVAL = 86400      # ポートの調べ直し。新しく開いたポートに、翌日までに気づくため
PORT_NAMES = {22: "SSH", 23: "Telnet", 80: "HTTP", 135: "RPC", 139: "NetBIOS", 443: "HTTPS", 445: "SMB",
              515: "LPD", 554: "RTSP", 631: "IPP", 1883: "MQTT", 3389: "RDP", 8883: "MQTT/TLS", 9100: "RAW印刷"}
PORT_ALERT_DAYS = 7          # 新しく開いたポートを注意として示す期間
REPLACEABLE_KINDS = ("router", "ap", "printer", "iot")   # IP を固定で使う種類。交換されても IP は同じ
REPLACE_WITHIN = 7 * 86400   # 交換とみなすのは、古い機器が最後に見えてからこの間に限る
HIDE_AFTER = 30 * 86400    # これだけ見えない機器は一覧から外し、記録もやめる
RETIRE_AFTER = 14 * 86400  # これだけ見えない機器は廃止されたとみなし、異常として知らせない
DAY = 86400
MIN_SAMPLES = 30   # 稼働率を信用するのに必要な記録数
# 最初に用意するカテゴリ（名称は利用者が画面で変えられる）。表示の順もこの並びで始まる。
DEFAULT_CATEGORIES = (
    ("router", "ルータ / GW / AP"), ("printer", "プリンター / 複合機"), ("iot", "IoT 機器"),
    ("pc", "PC"), ("vm", "仮想マシン"), ("unknown", "種類不明"),
)
KIND_ALIAS = {"ap": "router"}   # 無線LANの区分は設けず、ネットワーク機器としてまとめる


def inventory_alerts(d: dict):
    """機器の報告の中の、注意が要る項目の数。(失敗したサービス, 予定どおりでない定期処理, 失敗した定期処理)"""
    return tuple(len(x) for x in inventory_problems(d))


def inventory_problems(d: dict):
    """注意が要る項目そのもの。(失敗したサービス, 予定どおりでない定期処理, 失敗した定期処理)"""
    svc = [s for s in d.get("services", []) if s.get("state") in ("failed", "restarting")]
    late = [t for t in d.get("tasks", []) if t.get("overdue") == "1"]
    bad = [t for t in d.get("tasks", []) if t.get("result") == "fail" and t.get("overdue") != "1"
           and str(t.get("state", "")).lower() != "disabled"]   # 無効にしたタスクの古い失敗は数えない
    return svc, late, bad


STALE_AFTER = 10 * 60    # 報告がこれより古ければ「止まっている」とみなす（報告は1分ごと）
# 直近24時間の負荷で「高め」とみなす値（%）。警告は詳細画面に出すだけで、カードの警告には数えない
LOAD_WARN = (("day_cpu", 80, "CPU の平均"), ("day_mem_max", 90, "メモリ使用率の最大"), ("day_disk", 80, "ディスクの混み具合の平均"))
NET_ERR_WARN = 100       # 直近24時間のネットワークのエラーがこれ以上なら知らせる
KIND_ITEMS = (("service", "services"), ("container", "containers"), ("task", "tasks"))


def item_key(kind: str, item: dict) -> str:
    """「必須」の印を付ける項目の識別。定期処理は、同じ名前（例: /etc/crontab）が並ぶので、コマンドも含める。"""
    if kind == "task":
        return "%s|%s" % (item.get("name", ""), item.get("command", ""))
    return item.get("name", "")


def required_problems(d: dict, required) -> list:
    """必須の印が付いた項目のうち、問題があるもの [(種別, 識別, 理由)]。
    失敗したサービス・失敗/遅れた定期処理は inventory_alerts が数えるので、ここでは「止まっている・見当たらない」だけ。"""
    out = []
    for kind, field in KIND_ITEMS:
        present = {item_key(kind, i): i for i in d.get(field, [])}
        for k_kind, key in sorted(required):
            if k_kind != kind:
                continue
            item = present.get(key)
            if item is None:
                out.append((kind, key, "報告に見当たりません"))
            elif kind == "service" and item.get("state") == "stopped":
                out.append((kind, key, "停止しています"))
            elif kind == "container" and not str(item.get("status", "")).lower().startswith("up"):
                out.append((kind, key, "動いていません（%s）" % item.get("status", "")))
            elif kind == "task" and str(item.get("state", "")).lower() == "disabled":
                out.append((kind, key, "無効になっています"))
    return out


CERT_WARN_DAYS = 30      # 証明書の期限がこれ以内なら、詳細画面で知らせる
CERT_ALERT_DAYS = 14     # これ以内（期限切れを含む）なら、カードの警告に数える
CLOCK_WARN = 120         # 機器の時計と監視 PC の時計の差（秒）。これ以上で詳細画面に知らせる
CLOCK_ALERT = 300        # これ以上なら、カードの警告に数える（認証や証明書の検証が通らなくなる目安）
LOG_SURGE_FACTOR = 3     # ログのエラーが前の週のこの倍数以上になり、かつ件数が下の値以上なら「急増」
LOG_SURGE_MIN = 20


def cert_days(d: dict, now: float, served_only: bool = False) -> list:
    """週1回の点検で分かった証明書 [(名前, 提示元, 期限までの日数)]。期限が近い順。期限切れは負の値。
    served_only: 実際にポートで提示しているものだけ（証明書ストアには、使っていない古い証明書も残るので、警告は提示中のものに絞る）。"""
    certs = d.get("weekly", {}).get("certs", [])
    return sorted(((c["name"], c.get("source", ""), (c["expires"] - now) / 86400.0) for c in certs
                   if c.get("expires") is not None and (not served_only or c.get("source", "").startswith("ポート"))),
                  key=lambda x: x[2])


def log_surges(d: dict) -> list:
    """ログのエラーが前の週より急に増えた発生源 [(名前, 件数, 前の週の件数)]。前の週が分からないものは判定しない。"""
    out = []
    for l in d.get("weekly", {}).get("logs", []):
        count, prev = l.get("count"), l.get("prev")
        if prev is not None and count is not None and count >= LOG_SURGE_MIN and count >= prev * LOG_SURGE_FACTOR:
            out.append((l["name"], count, prev))
    return out


def clock_problem(d: dict, limit: float) -> bool:
    off = d.get("clock_offset")
    return off is not None and abs(off) >= limit


def inventory_alert_count(d: dict, required=(), now=None) -> int:
    n = sum(inventory_alerts(d)) + len(required_problems(d, required))
    if now is not None:
        n += sum(1 for _, _, days in cert_days(d, now, served_only=True) if days <= CERT_ALERT_DAYS)
    n += sum(1 for f in d.get("security", []) if f["kind"] == "eol" and f["level"] == "ng")
    return n + (1 if clock_problem(d, CLOCK_ALERT) else 0)


REVERSE_TIMEOUT = 4   # 逆引きに待つ秒数。引けない経路で巡回を止めないため


def reverse_name(ip: str) -> Optional[str]:
    """IP の逆引き（nslookup と同じ PTR の問い合わせ）。引けなければ None。"""
    out = []

    def work():
        try:
            out.append(socket.gethostbyaddr(ip)[0])
        except (OSError, UnicodeError):
            pass
    t = threading.Thread(target=work, daemon=True)
    t.start()
    t.join(REVERSE_TIMEOUT)
    name = out[0] if out else None
    return name if name and name != ip else None


WHOIS_TIMEOUT = 12


def lookup_org(ip: str) -> Optional[str]:
    """公開 IP を持つ組織名（ISP・会社名）。whois コマンドが無い・引けない・私設アドレスなら None。"""
    try:
        if not ipaddress.ip_address(ip).is_global:
            return None
        exe = shutil.which("whois")
        if not exe:
            return None
        r = subprocess.run([exe, ip], capture_output=True, timeout=WHOIS_TIMEOUT)
        return parse_whois(r.stdout.decode("utf-8", "replace"))
    except (OSError, ValueError, subprocess.SubprocessError):
        return None


class Engine:
    def __init__(self, settings: Settings, store: Store, prober, oui: OuiDb,
                 localnets: List[LocalNet], clock=time.time,
                 network_provider: Optional[Callable[[], List[LocalNet]]] = None, resolver=None, whois=None):
        self.resolver = resolver or reverse_name
        self.whois = whois or lookup_org
        self.s = settings
        self.store = store
        self.prober = prober
        self.oui = oui
        self.localnets = localnets
        self.clock = clock
        self.vuln = None   # VulnDb（あれば、報告された導入ソフトを脆弱性情報と照合する）
        self.network_provider = network_provider
        self._run_lock = threading.Lock()
        self.scanning = False
        self.last_error: Optional[str] = None
        self.store.ensure_builtin_categories(list(DEFAULT_CATEGORIES))

    # ---- カテゴリ ---------------------------------------------------
    def move_device(self, mac: str, cat_id: Optional[int]) -> bool:
        """機器をカテゴリへ移す。None は自動の振り分けに戻す。

        既定のカテゴリへ移すと機器の種類（常時監視の判断に使う）も変わる。
        利用者が作ったカテゴリへ移しても、種類は自動のまま。"""
        if self.store.device(mac) is None:
            return False
        if cat_id is None:
            self.store.set_override(mac, None)
            self.store.set_category_id(mac, None)
            return True
        cat = next((c for c in self.store.categories() if c["id"] == cat_id), None)
        if cat is None:
            return False
        if cat["builtin_kind"]:
            self.store.set_override(mac, cat["builtin_kind"])
            self.store.set_category_id(mac, None)
        else:
            self.store.set_override(mac, None)
            self.store.set_category_id(mac, cat_id)
        return True

    # ---- 実行 -------------------------------------------------------
    def run(self, kind: str = "routine") -> bool:
        """巡回を1回実行する。実行中なら何もせず False。失敗は last_error に残す。"""
        if not self._run_lock.acquire(blocking=False):
            return False
        self.scanning = True
        try:
            self._refresh_networks()
            if kind == "survey" and self.localnets:
                self.survey()
            observable = self.routine_scan()
            self.store.add_scan(self.clock(), kind, blind=not observable)
            self.store.prune(self.clock() - self.s.retain_days * DAY)
            self.last_error = None
            return True
        except Exception as e:   # 巡回の失敗を握りつぶさず、画面に出せるよう残す
            self.last_error = "%s: %s" % (type(e).__name__, e)
            return False
        finally:
            self.scanning = False
            self._run_lock.release()

    def _refresh_networks(self):
        """この PC の所属セグメントは変わり得る（DHCP・持ち込み・VPN）。巡回のたびに取り直す。"""
        if not self.network_provider:
            return
        nets = self.network_provider()
        self.localnets = nets
        guard = getattr(self.prober, "guard", None)
        if guard is not None:
            guard.set_networks([str(n.network) for n in nets])

    def _safe_name(self, ip):
        try:
            return self.resolver(ip), self.whois(ip)
        except Exception:   # 名前が引けなくても、経路は保存する
            return None, None

    def survey(self):
        hops = self.prober.tracert(self.s.trace_target)
        ips = sorted({h["ip"] for h in hops if h["ip"]})
        if ips:   # 経路上のルータの名前（逆引き）。引けないものは名前なし
            with ThreadPoolExecutor(max_workers=min(8, len(ips))) as pool:
                names = dict(zip(ips, pool.map(self._safe_name, ips)))
            for h in hops:
                h["name"], h["org"] = names.get(h["ip"], (None, None))
        self.store.save_hops(self.clock(), hops)

    def routine_scan(self) -> bool:
        """機器の生死を記録する。この PC にネットワークが無いときは観測不能とし、何も記録しない。"""
        if not self.localnets:
            return False
        ts = self.clock()
        own = self._own_ips()
        rtts: Dict[str, float] = {}
        for ln in self.localnets:
            rtts.update(self.prober.sweep(str(ln.network)))
        arp = self.prober.arp_table()

        observed: Dict[str, tuple] = {}   # mac -> (ip, method, rtt)
        for ip, mac in arp.items():
            if ip in own or not self._in_local(ip):
                continue
            observed[mac] = (ip, "ping" if ip in rtts else "arp", rtts.get(ip))
        seen_ips = {v[0] for v in observed.values()}
        for ip, rtt in rtts.items():   # ARP に載らなかった応答は IP をキーにする
            if ip not in own and ip not in seen_ips:
                observed["ip-" + ip] = (ip, "ping", rtt)
        for d in self.store.devices():   # 以前、別の機器から見えていた自分の記録（MAC つき）は、自分の記録に一本化する
            if d["ip"] in own and not d["mac"].startswith("self-"):
                self.store.delete_device(d["mac"])
        for ip in sorted(own):   # この機器自身も監視する（自分は ARP にも ping 応答にも出ないので、動いていることから記録する）
            observed["self-" + ip] = (ip, "ping", 0.0)   # MAC ではなく自分の IP で見分ける（報告は、この印の機器に付く）

        # MAC が分かった IP の「IPだけで記録した機器」は、重複なので統合する
        for mac, (ip, _, _) in observed.items():
            if not mac.startswith(("ip-", "self-")) and self.store.device("ip-" + ip):
                self.store.delete_device("ip-" + ip)

        replaced = self._replaced(observed)   # 同じ IP に別の MAC が現れた = 機器の交換
        known = {d["mac"] for d in self.store.devices()
                 if d["last_seen"] is not None and ts - d["last_seen"] <= HIDE_AFTER} - set(replaced)
        self.store.upsert_devices([(mac, v[0]) for mac, v in observed.items()], ts)
        for old, new in replaced.items():
            self.store.replace_device(old, new)
        rows = [(ts, mac, 1, v[1], v[2]) for mac, v in observed.items()]
        for mac in known - set(observed):
            rows.append((ts, mac, 0, "none", None))
        self.store.add_results(rows)
        self._enrich(list(observed))
        return True

    def _replaced(self, observed: Dict[str, tuple]) -> Dict[str, str]:
        """{古い MAC: 新しい MAC}。IP を固定で使う種類（ルータ・AP・プリンタ・IoT）の機器が見えなくなり、
        同じ IP に別の MAC が現れたとき、交換とみなす。PC などは DHCP で IP が使い回されるので対象にしない。"""
        gateways = {ln.gateway for ln in self.localnets if ln.gateway}
        by_ip = {v[0]: mac for mac, v in observed.items() if not mac.startswith(("ip-", "self-"))}
        out: Dict[str, str] = {}
        for d in self.store.devices():
            mac = d["mac"]
            new = by_ip.get(d["ip"])
            if new is None or new == mac or mac in observed or mac.startswith(("ip-", "self-")):
                continue
            if d["last_seen"] is None or self.clock() - d["last_seen"] > REPLACE_WITHIN:
                continue   # 見えなくなって長い記録は、交換ではなく別の機器の使い回し
            sure = d["kind_override"] or ("router" if d["ip"] in gateways else None) \
                or (d["kind_auto"] if d["conf"] == "高" else None)   # 推定の確度が低い種類では、消さない
            if sure in REPLACEABLE_KINDS:
                out[mac] = new
        return out

    def _record_new_ports(self, mac, before, ports):
        """前回の調査より後に新しく開いたポートを、変更の履歴に残す（最初の調査は基準なので残さない）。
        応答が一時的に取れなかっただけのポートが、再び開いて見えても、一定期間内の同じポートは重ねて残さない。"""
        if before is None or before["enriched_ts"] is None or not before["ports"]:
            return
        now = self.clock()
        old = set(json.loads(before["ports"]))
        recent = {c["name"] for c in self.store.changes(mac, 100)
                  if c["kind"] == "port" and now - c["ts"] <= PORT_ALERT_DAYS * 86400}
        for p in sorted(set(ports) - old):
            name = "ポート %d（%s）" % (p, PORT_NAMES.get(p, "?"))
            if name not in recent:
                self.store.add_change(mac, now, "port", name, "", "開いた")

    def new_ports(self, mac, now):
        """最近、新しく開いたポートの数（機器一覧の注意の数に加える）。"""
        return len({c["name"] for c in self.store.changes(mac, 100)
                    if c["kind"] == "port" and now - c["ts"] <= PORT_ALERT_DAYS * 86400})

    def _own_ips(self):
        return {ip for n in self.localnets for ip in [n.ip] + list(getattr(n, "aliases", []))}

    def is_local(self, ip: str) -> bool:
        """監視しているセグメントの中のアドレスか（報告の受信を許す範囲）。"""
        return self._in_local(ip)

    def network_stats(self, mac: str, hours: int = 24):
        """監視 PC から見たこの機器への応答（直近）。{"avg": ms, "max": ms, "ok": 回数, "n": 回数} か、記録が無ければ None。"""
        avg, mx, ok, n = self.store.rtt_stats(mac, self.clock() - hours * 3600)
        return {"avg": avg, "max": mx, "ok": ok, "n": n} if n else None

    def changes(self, mac: str, n: int = 200):
        """報告から分かった変更の履歴（新しい順）。バージョンの変更・ソフトの追加と削除。"""
        return self.store.changes(mac, n)

    def required(self, mac: str):
        return self.store.required(mac)

    def set_required(self, mac: str, kind: str, key: str, on: bool):
        self.store.set_required(mac, kind, key, on)

    def inventory(self, mac: str):
        """機器から報告された内容。(報告時刻, 内容) か、報告がなければ None。"""
        row = self.store.inventory(mac)
        if not row:
            return None
        data = json.loads(row["data"])
        if self.vuln:   # サポート終了・悪用された脆弱性との照合（手元のデータだけで行う）
            try:
                data["security"] = self.vuln.assess(data)
            except Exception:   # 照合の不具合で、機器一覧や通知を止めない
                data["security"] = []
        return row["ts"], data

    def _in_local(self, ip: str) -> bool:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(addr in ln.network for ln in self.localnets)

    def _enrich(self, macs: List[str]):
        """新しい機器と、1日以上調べていない機器だけ、ポート・名前・種類を調べ直す（名前が取れなかった機器もここで試し直す）。"""
        now = self.clock()
        self._own_name = socket.gethostname()   # 並列に調べる前に、1回だけ取る
        todo = []
        for mac in macs:
            d = self.store.device(mac)
            if d["enriched_ts"] is None or now - d["enriched_ts"] > ENRICH_INTERVAL:
                todo.append((mac, d["ip"]))
        if not todo:
            return
        with ThreadPoolExecutor(max_workers=16) as ex:
            list(ex.map(lambda t: self._enrich_one(*t), todo))

    def _enrich_one(self, mac: str, ip: str):
        ports = [p for p in PORTS if self.prober.tcp_open(ip, p)]
        name = self._own_name if ip in self._own_ips() else self.prober.hostname(ip)
        name = name or (self.store.device(mac) or {"name": None})["name"]   # 取れなかったときは、前の名前で種類を判定する
        no_mac = mac.startswith(("ip-", "self-"))
        random_mac = (not no_mac) and is_random(mac)
        vendor = None if no_mac else self.oui.vendor(mac)
        platform = None if no_mac else virtual_platform(mac)
        if platform:   # 仮想NICの MAC は種類を確定できる（ランダムMAC判定より優先）
            c = classify.Classification("vm", "高", ["仮想NICのMAC（%s）" % platform])
            vendor = platform
        else:
            c = classify.classify(vendor, ports, name, random_mac)
        before = self.store.device(mac)
        self.store.set_enrichment(mac, vendor, name, ports, self.clock(),
                                  c.kind, c.confidence, c.evidence)
        self._record_new_ports(mac, before, ports)

    # ---- 状態の算出 -------------------------------------------------
    def remove_device(self, mac: str) -> bool:
        """利用者が機器の記録を消す。この PC 自身（self-）は、巡回のたびに作り直されるので消せない。"""
        if self.store.device(mac) is None or mac.startswith("self-"):
            return False
        self.store.forget_device(mac)
        return True

    @staticmethod
    def _name_key(name) -> str:
        return str(name or "").strip().lower().split(".")[0]   # ドメインの違い（PC-DEV-01 と PC-DEV-01.local）は同じ名前とみなす

    def same_name_devices(self, mac: str) -> list:
        """同じ名前（報告された機器名、なければ検出した名前）の、他の記録。DHCP や NIC の違いで、同じ機器が複数出るのを見つける。"""
        now = self.clock()

        def key(d):
            row = self.store.inventory(d["mac"])
            host = json.loads(row["data"]).get("host") if row else None
            return self._name_key(host or d["name"])

        me = self.store.device(mac)
        if me is None or mac.startswith("self-") or not key(me):
            return []
        mine, found = key(me), []
        for d in self.store.devices():
            if d["mac"] == mac or d["mac"].startswith("self-") or d["last_seen"] is None or now - d["last_seen"] > HIDE_AFTER:
                continue
            if key(d) == mine:
                found.append({"mac": d["mac"], "ip": d["ip"], "last_seen": d["last_seen"],
                              "reporting": self.store.inventory(d["mac"]) is not None})
        return sorted(found, key=lambda x: -(x["last_seen"] or 0))

    def snapshot(self) -> dict:
        now = self.clock()
        gateways = {ln.gateway for ln in self.localnets if ln.gateway}
        cats = self.store.categories()
        devices = []
        for d in self.store.devices():
            if d["last_seen"] is None or now - d["last_seen"] > HIDE_AFTER:
                continue
            devices.append(self._device_view(d, now, gateways, cats))
        ng = sum(1 for v in devices if v["critical"] and v["status"] == "down")
        warn = sum(1 for v in devices
                   if v["critical"] and not v["icmp_blocked"] and v["status"] in ("warn", "arp"))
        last_scan, blind = self.store.last_scan()
        return {
            "now": now,
            "scanning": self.scanning,
            "last_scan": last_scan,
            "blind": blind or not self.localnets,   # この PC 側にネットワークが無く、観測できていない
            "error": self.last_error,
            "interval_minutes": self.s.interval_minutes,
            "overall": "ng" if ng else ("warn" if warn else "ok"),
            "ng": ng, "warn": warn,
            "this_pc": [ln.ip for ln in self.localnets],
            "gateways": sorted(gateways),
            "hops": self.store.last_hops(),
            "categories": [{"id": c["id"], "name": c["name"], "builtin": c["builtin_kind"] is not None}
                           for c in cats],
            "devices": devices,
        }

    @staticmethod
    def _category_of(d, kind: str, cats) -> int:
        """機器が並ぶカテゴリの id。利用者が移した先があればそれ、なければ種類から決める。"""
        if d["category_id"] is not None and any(c["id"] == d["category_id"] for c in cats):
            return d["category_id"]
        by_kind = {c["builtin_kind"]: c["id"] for c in cats if c["builtin_kind"]}
        return by_kind.get(KIND_ALIAS.get(kind, kind), by_kind["unknown"])

    def _device_view(self, d, now: float, gateways, cats) -> dict:
        mac = d["mac"]
        streak = self.store.fail_streak(mac)
        latest = self.store.recent(mac, 1)
        if latest and latest[0]["ok"]:
            status = "up" if latest[0]["method"] == "ping" else "arp"
        elif streak >= self.s.fail_threshold:
            status = "down"
        elif streak:
            status = "warn"
        else:
            status = "unknown"

        # 稼働率は「現在の停止期間を除いて」見る。長い障害で自分の基準が崩れて、
        # 障害が「普段から電源OFF」扱いになるのを防ぐ。
        ok, n = self.store.availability(mac, now - 7 * DAY)
        n_base = max(n - streak, 0)
        avail = (ok / n_base) if n_base else None
        kind = d["kind_override"] or ("router" if d["ip"] in gateways else None) \
            or d["kind_auto"] or "unknown"
        if n_base >= MIN_SAMPLES:
            critical = avail >= self.s.always_on_ratio
        else:
            critical = kind in ("router", "ap")
        if now - d["last_seen"] > RETIRE_AFTER:
            critical = False   # 長く見えない機器は廃止されたとみなす
        if status == "down" and not critical:
            status = "off"     # 普段から電源が入っていない機器の停止は異常として扱わない
        inv = self.inventory(mac)
        required = self.store.required(mac)
        alerts = (inventory_alert_count(inv[1], required, now) if inv else 0) + self.new_ports(mac, now)
        if inv and required and now - inv[0] > STALE_AFTER:
            alerts += 1   # 必須の項目があるのに報告が止まっている（動いているか確認できない）
        return {
            "reporting": inv is not None, "alerts": alerts, "required": len(required),
            "mac": mac, "ip": d["ip"], "name": d["name"], "vendor": d["vendor"],
            "label": d["label"] or "",
            "kind": kind, "auto_kind": d["kind_auto"], "conf": d["conf"] or "-",
            "category": self._category_of(d, kind, cats),
            "overridden": bool(d["kind_override"]) or d["category_id"] is not None,
            "evidence": json.loads(d["evidence"]) if d["evidence"] else [],
            "ports": json.loads(d["ports"]) if d["ports"] else [],
            "status": status, "critical": critical, "avail": avail,
            "samples": n_base, "note": d["note"] or "", "last_seen": d["last_seen"],
            # ICMP を一度も返さない機器の「ARPのみ」は通常の姿であり、注意としては数えない
            "icmp_blocked": status == "arp" and not self.store.ever_ping(mac, now - 7 * DAY),
        }

    def history(self, mac: str, n: int = 30):
        return [dict(r) for r in self.store.recent(mac, n)]
