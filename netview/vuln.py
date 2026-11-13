"""導入ソフトと公表された脆弱性・サポート期限との照合。

- サポート終了(EOL): endoflife.date の公開データ。版が分かるものについて、終了済み・まもなく終了を示す。
- 悪用が確認された脆弱性: 米 CISA の KEV カタログ。KEV には影響する版の範囲が無いので、
  製品名が一致したものを「版の確認が必要」と示すだけで、該当すると断定しない。
照合は手元に保存したデータだけで行い、取得（外部への通信）は別の関数で、1日に1回だけ行う。
"""
import datetime
import json
import math
import os
import re
import threading
import time
import urllib.error
import urllib.request

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EOL_URL = "https://endoflife.date/api/%s.json"
REFRESH_AFTER = 24 * 3600
KEV_RECENT_DAYS = 120    # この期間に追加された脆弱性だけを示す（古いものまで出すと、見る気がなくなる）
EOL_SOON_DAYS = 180
FETCH_TIMEOUT = 20
OSV_QUERY_URL = "https://api.osv.dev/v1/querybatch"
OSV_VULN_URL = "https://api.osv.dev/v1/vulns/%s"
OSV_STALE = 24 * 3600     # 同じ（パッケージ, 版）は、1日に1回だけ問い合わせる
OSV_BATCH = 100           # 1回の問い合わせに入れる件数
OSV_KEEP = 30 * 24 * 3600   # 見なくなった結果を残す期間
OSV_DETAIL_MAX = 150      # 1回の更新で、重大度を調べに行く脆弱性の数（残りは次の回）

# 導入ソフト・ミドルの名前に含まれる語（単語単位） → endoflife.date の製品名
EOL_PRODUCTS = {
    "ubuntu": "ubuntu", "debian": "debian", "python": "python", "nodejs": "nodejs", "nginx": "nginx",
    "docker": "docker-engine", "tomcat": "tomcat", "postgresql": "postgresql", "mysql": "mysql",
    "mariadb": "mariadb", "php": "php", "redis": "redis", "macos": "macos",
}
NOT_THE_PRODUCT = {"compose", "cli", "buildx", "desktop", "doc", "docs", "dev", "client", "manager",
                   "workbench", "shell", "connector", "router", "utilities", "odbc", "studio", "plugin", "driver"}   # 製品の付属品は版が別
GENERIC = {"windows", "microsoft", "office", "server", "linux", "kernel", "web", "client", "desktop", "app",
           "tool", "tools", "system", "service", "manager", "base", "core", "common", "library", "sdk",
           "backup", "docs", "support", "center", "media", "remote", "software", "update", "cloud", "data"}


def tokens(text):
    return re.findall(r"[a-z0-9]+", (text or "").lower())


def _version_of(text):
    m = re.search(r"\d+(?:\.\d+)+", text or "")
    return m.group(0) if m else None


def _item_version(name, version):
    """名前か版の文字列から、数字の版を取り出す（deb の「1:2.43.0-1ubuntu7」→ 2.43.0）。"""
    v = version or ""
    v = re.sub(r"^\d+:", "", v)
    return _version_of(v) or _version_of(name)


def eol_slug(name):
    low = (name or "").lower()
    toks = set(tokens(low.replace("node.js", "nodejs")))
    if toks & NOT_THE_PRODUCT:
        return None
    if ".net" in low and "framework" not in low:
        return "dotnet"
    for word, slug in EOL_PRODUCTS.items():
        if word in toks:
            return slug
    return None


def match_cycle(cycles, version):
    """版に当てはまる系列（"24.04"、"8.5"、"3" など）。いちばん細かく一致したもの。"""
    best = None
    for c in cycles:
        if not isinstance(c, dict):
            continue
        cyc = str(c.get("cycle", ""))
        if cyc and (version == cyc or version.startswith(cyc + ".")) and (best is None or len(cyc) > len(str(best["cycle"]))):
            best = c
    return best


def eol_date(cycle):
    """サポート終了日。終了済みで日付が無ければ過去の日付を、未定（延長中など）なら None。"""
    e = cycle.get("eol")
    if e is True:
        return datetime.date(1970, 1, 1)
    if isinstance(e, str):
        try:
            return datetime.date.fromisoformat(e)
        except ValueError:
            return None
    return None


def eol_findings(entries, eol_data, today):
    """entries: [(名前, 版の文字列)]。eol_data: {製品名: 系列の一覧}。同じ製品・同じ系列は1件にまとめる。"""
    out, seen = [], set()
    for name, version in entries:
        slug = eol_slug(name)
        ver = _item_version(name, version)
        if slug == "debian":   # Debian の版は整数（12）。カーネルの版（6.1）を取り違えない
            m = re.search(r"\d+(?:\.\d+)*", name)
            ver = m.group(0) if m else None
        if not slug or not ver or not isinstance(eol_data.get(slug), list):
            continue
        if slug == "macos" and not (name or "").lower().startswith("macos"):
            continue   # 名前に macOS を含むだけのソフト（「… for macOS」など）を、OS と取り違えない
        cyc = match_cycle(eol_data[slug], ver)
        end = eol_date(cyc) if cyc else None
        if end is None or (slug, cyc["cycle"]) in seen:
            continue
        seen.add((slug, cyc["cycle"]))
        days = (end - today).days
        label = "%s（版 %s）" % (name, ver) if ver not in name else name
        if days < 0:
            out.append({"kind": "eol", "level": "ng", "name": slug + " " + str(cyc["cycle"]), "version": ver,
                        "text": "%s はサポートが終了しています（%s）" % (label, end.isoformat() if end.year > 1970 else "終了済み")})
        elif days <= EOL_SOON_DAYS:
            out.append({"kind": "eol", "level": "soon", "name": slug + " " + str(cyc["cycle"]), "version": ver,
                        "text": "%s は %s にサポートが終了します（あと %d 日）" % (label, end.isoformat(), days)})
    return out


def osv_ecosystem(d):
    """報告から、OSV.dev のパッケージ体系の名前（Ubuntu:24.04:LTS、Debian:12）。分からなければ None。"""
    if d.get("os") != "linux":
        return None
    for v in d.get("versions", []):
        if v.get("kind") != "os":
            continue
        text = (v.get("version") or "").split(" (kernel")[0]
        m = re.match(r"Ubuntu (\d+\.\d+)", text)
        if m:
            return "Ubuntu:%s%s" % (m.group(1), ":LTS" if "LTS" in text else "")
        m = re.match(r"Debian\D*(\d+)", text)
        if m:
            return "Debian:" + m.group(1)
    return None


def osv_keys(d):
    """版ごとの照合に使う [(体系, パッケージ名, 版)]。Linux の deb パッケージだけ（版の書式が決まっているため）。"""
    out = [(l["eco"], osv_lib_name(l["eco"], l["name"]), l["version"]) for l in d.get("libraries", [])
           if l.get("eco") in ("PyPI", "npm") and l.get("name") and l.get("version")]
    eco = osv_ecosystem(d)
    if eco:
        out += [(eco, s["name"], s["version"]) for s in d.get("software", [])
                if s.get("name") and s.get("version") and re.match(r"^[a-z0-9][a-z0-9+.\-]*$", s["name"])]
    return out


def osv_lib_name(eco, name):
    """OSV.dev の登録名に揃える（PyPI は小文字で、区切りは - に統一）。"""
    return re.sub(r"[-_.]+", "-", name).lower() if eco == "PyPI" else name


def osv_key(k):
    return "|".join(k)


CVSS3_WEIGHTS = {"AV": {"N": .85, "A": .62, "L": .55, "P": .2}, "AC": {"L": .77, "H": .44},
                 "UI": {"N": .85, "R": .62}, "CIA": {"H": .56, "L": .22, "N": 0.0}}


def cvss3_score(vector):
    """CVSS v3 の基本評価値（0〜10）。読めなければ None。"""
    try:
        m = dict(p.split(":") for p in vector.split("/")[1:])
        scope_changed = m["S"] == "C"
        pr = {"N": .85, "L": .68 if scope_changed else .62, "H": .5 if scope_changed else .27}[m["PR"]]
        iss = 1 - (1 - CVSS3_WEIGHTS["CIA"][m["C"]]) * (1 - CVSS3_WEIGHTS["CIA"][m["I"]]) * (1 - CVSS3_WEIGHTS["CIA"][m["A"]])
        impact = 7.52 * (iss - .029) - 3.25 * (iss - .02) ** 15 if scope_changed else 6.42 * iss
        expl = 8.22 * CVSS3_WEIGHTS["AV"][m["AV"]] * CVSS3_WEIGHTS["AC"][m["AC"]] * pr * CVSS3_WEIGHTS["UI"][m["UI"]]
    except (KeyError, ValueError, AttributeError):
        return None
    if impact <= 0:
        return 0.0
    total = min((impact + expl) * (1.08 if scope_changed else 1), 10)
    return math.ceil(round(total * 10, 6)) / 10


def osv_severity(vuln):
    """脆弱性の詳細から重大度（critical / high / medium / low / unknown）。配布元の評価があればそれ、なければ CVSS から。"""
    best = None
    given = ((vuln.get("database_specific") or {}).get("severity") if isinstance(vuln, dict) else None)
    if isinstance(given, str) and given.lower() in ("critical", "high", "moderate", "medium", "low"):
        return {"moderate": "medium"}.get(given.lower(), given.lower())   # GitHub の評価（GHSA）
    for s in vuln.get("severity", []) if isinstance(vuln, dict) else []:
        if not isinstance(s, dict):
            continue
        score = str(s.get("score", ""))
        if score.lower() in ("critical", "high", "medium", "low"):
            return score.lower()
        v = cvss3_score(score) if score.startswith("CVSS:3") else None
        if v is not None and (best is None or v > best):
            best = v
    if best is None:
        return "unknown"
    return "critical" if best >= 9 else "high" if best >= 7 else "medium" if best >= 4 else "low"


def osv_findings(keys, osv, detail):
    """keys: [(体系, 名前, 版)]。osv: {キー: {"ids": [...]}}、detail: {脆弱性ID: 重大度}。
    重大・高のものがあるパッケージは1件ずつ、中・低だけのものは1行にまとめる。"""
    out, minor = [], 0
    for k in keys:
        hit = osv.get(osv_key(k))
        if not hit or not hit.get("ids"):
            continue
        ids = hit["ids"]
        high = [i for i in ids if detail.get(i) in ("critical", "high")]
        if high:
            shown = "、".join(i.replace("UBUNTU-", "").replace("DEBIAN-", "") for i in high[:3])
            label = "%s（%s）" % (k[1], k[0]) if k[0] in ("PyPI", "npm") else k[1]
            out.append({"kind": "osv", "level": "soon", "name": k[1], "version": k[2],
                        "text": "%s（版 %s）: 重大度が高い既知の脆弱性が %d 件あります（%s%s）。パッケージの更新で直るか確認してください" % (
                            label, k[2], len(high), shown, " ほか%d件" % (len(high) - 3) if len(high) > 3 else "")})
        else:
            minor += 1
    if minor:
        out.append({"kind": "osv", "level": "info", "name": "osv", "version": None,
                    "text": "%d 個のパッケージに、重大度が中・低（または未確認）の既知の脆弱性があります" % minor})
    return out


def kev_findings(entries, kev, today):
    """製品名が一致した、最近追加された悪用済みの脆弱性。一致=該当ではない（版の確認が必要）。"""
    recent = []
    for v in kev:
        try:
            added = datetime.date.fromisoformat(v.get("dateAdded", ""))
        except ValueError:
            continue
        if (today - added).days <= KEV_RECENT_DAYS:
            recent.append((tokens(v.get("product")), tokens(v.get("vendorProject")), v))
    groups = {}   # 該当する CVE の組 → そのソフト名（同じ脆弱性に当たるソフトは1件にまとめる）
    for name, version in entries:
        have = set(tokens(name))
        hits = []
        for ptoks, vtoks, v in recent:
            if not ptoks or all(t in GENERIC for t in ptoks):
                continue
            if not set(ptoks) <= have:
                continue
            if len(ptoks) == 1 and len(ptoks[0]) < 4 and not (vtoks and set(vtoks) <= have):
                continue   # 短い名前（git など）は、メーカー名も一致したときだけ
            hits.append(v)
        if hits:
            groups.setdefault(tuple(sorted(h["cveID"] for h in hits)), []).append((name, version))
    out = []
    for ids, names in groups.items():
        first = names[0][0]
        more = " ほか%d件のソフト" % (len(names) - 1) if len(names) > 1 else ""
        out.append({"kind": "kev", "level": "info", "name": first, "version": _item_version(*names[0]),
                    "text": "%s%s: 最近、悪用が確認された脆弱性の公表があります（%s%s）。版が該当するか確認してください" % (
                        first, more, "、".join(ids[:3]), " ほか%d件" % (len(ids) - 3) if len(ids) > 3 else "")})
    return out


def entries_of(d):
    """報告から (名前, 版) の一覧。OS・ミドルと導入ソフト。"""
    out = []
    for v in d.get("versions", []):
        if v.get("kind") in ("os", "runtime"):
            name = v.get("name") or ""
            ver = v.get("version") or ""
            if v.get("kind") == "os":   # OS は名前が「OS」で版の側に製品名が入っている（「(kernel …)」は版ではない）
                name = ver = ver.split(" (kernel")[0]
            out.append((name, ver))
    for s in d.get("software", []):
        out.append((s.get("name") or "", s.get("version") or ""))
    return out


class VulnDb:
    """保存済みの KEV と EOL のデータ。assess は通信しない。"""

    def __init__(self, base_dir, clock=time.time, fetch=None, post=None):
        self.dir = base_dir
        self.clock = clock
        self.fetch = fetch or self._http
        self.post = post or self._http_post
        self.kev = []
        self.eol = {}
        self.osv = {}       # 版ごとの照合の結果 {キー: {"ids": [...], "ts": 取得時刻}}
        self.detail = {}    # 脆弱性ID → 重大度
        self.wanted = {}    # 照合したいキー（報告から集める）
        self.updated = None
        self._stop = threading.Event()
        self.load()

    @staticmethod
    def _http(url):
        req = urllib.request.Request(url, headers={"User-Agent": "net_view"})
        with urllib.request.urlopen(req, timeout=FETCH_TIMEOUT) as r:
            return json.loads(r.read().decode("utf-8"))

    @staticmethod
    def _http_post(url, payload):
        req = urllib.request.Request(url, data=json.dumps(payload).encode("utf-8"),
                                     headers={"User-Agent": "net_view", "Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=FETCH_TIMEOUT) as r:
            return json.loads(r.read().decode("utf-8"))

    def _path(self, name):
        return os.path.join(self.dir, name)

    def load(self):
        try:
            with open(self._path("vuln_cache.json"), encoding="utf-8") as f:
                c = json.load(f)
            self.kev, self.eol, self.updated = c.get("kev", []), c.get("eol", {}), c.get("updated")
            self.osv, self.detail = c.get("osv", {}), c.get("detail", {})
        except (OSError, ValueError):
            pass

    def refresh(self, force=False):
        """1日に1回、取得して保存する。失敗した分は前の内容を残す。取得できたら True。"""
        if not force and self.updated and self.clock() - self.updated < REFRESH_AFTER:
            return False
        ok = False   # KEV が取れたときだけ「更新した」とする（取れなければ、次の巡回でまた試す）
        try:
            data = self.fetch(KEV_URL)
            kev = [{k: v.get(k) for k in ("cveID", "vendorProject", "product", "dateAdded")}
                   for v in data.get("vulnerabilities", []) if isinstance(v, dict)]
            if kev:
                self.kev, ok = kev, True
        except Exception:
            pass
        for slug in sorted(set(EOL_PRODUCTS.values()) | {"dotnet"}):
            try:
                cycles = self.fetch(EOL_URL % slug)
                if isinstance(cycles, list) and all(isinstance(c, dict) for c in cycles):   # 形が違うものは使わない
                    self.eol[slug] = cycles
            except Exception:
                pass
        if ok:
            self.updated = self.clock()
            self._save()
        return ok

    def _save(self):
        tmp = self._path("vuln_cache.json.tmp")
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump({"kev": self.kev, "eol": self.eol, "updated": self.updated, "osv": self.osv,
                       "detail": self.detail}, f, ensure_ascii=False)
        os.replace(tmp, self._path("vuln_cache.json"))

    def refresh_osv(self):
        """報告から集めた（パッケージ, 版）を OSV.dev に問い合わせる。1日に1回だけ。取得できた件数を返す。"""
        now = self.clock()
        todo = sorted(k for k in list(self.wanted) if now - self.osv.get(k, {}).get("ts", 0) >= OSV_STALE)
        done = 0
        for i in range(0, len(todo), OSV_BATCH):
            chunk = todo[i:i + OSV_BATCH]
            queries = [{"package": {"name": k.split("|")[1], "ecosystem": k.split("|")[0]}, "version": k.split("|")[2]}
                       for k in chunk]
            try:
                results = self.post(OSV_QUERY_URL, {"queries": queries}).get("results", [])
            except Exception:
                break   # 取れなかった分は、前の結果を残して次の回に回す
            if len(results) != len(chunk):
                break
            for k, r in zip(chunk, results):
                ids = sorted({v["id"] for v in (r or {}).get("vulns", []) if isinstance(v, dict) and v.get("id")})
                self.osv[k] = {"ids": ids, "ts": now}
                done += 1
        for k in [k for k, v in self.osv.items() if now - v.get("ts", 0) > OSV_KEEP and k not in self.wanted]:
            del self.osv[k]   # 見なくなった機器・版の結果は、残し続けない
        need = sorted({i for k in list(self.wanted) for i in self.osv.get(k, {}).get("ids", [])
                       if i not in self.detail})
        for vid in need[:OSV_DETAIL_MAX]:
            try:
                self.detail[vid] = osv_severity(self.fetch(OSV_VULN_URL % vid))
            except urllib.error.HTTPError as e:
                if e.code != 404:
                    break
                self.detail[vid] = "unknown"   # 取り下げられた脆弱性。1件のために、残りの取得が止まらないように
            except Exception:
                break
        if done or need:
            self._save()
        return done

    def assess(self, d):
        today = datetime.date.fromtimestamp(self.clock())
        entries = entries_of(d)
        eol = eol_findings(entries, self.eol, today)
        if d.get("os") == "linux":   # 配布元のパッケージは、上流が終了しても修正が続くことがある。OS 自体の終了だけを障害にする
            for f in eol:
                if f["level"] in ("ng", "soon") and f["name"].split()[0] not in ("ubuntu", "debian"):
                    f["level"] = "info"
                    f["text"] += "。配布元（OS）が修正を続けている場合があります"
        keys = osv_keys(d)
        for k in keys:
            self.wanted[osv_key(k)] = True   # 次の更新で問い合わせる（assess 自体は通信しない）
        return eol + kev_findings(entries, self.kev, today) + osv_findings(keys, self.osv, self.detail)

    def start(self, interval=3600):
        def loop():
            while not self._stop.is_set():
                for step in (self.refresh, self.refresh_osv):
                    try:
                        step()
                    except Exception:
                        pass
                self._stop.wait(interval)
        threading.Thread(target=loop, daemon=True).start()

    def stop(self):
        self._stop.set()
