import datetime
import json

from netview.vuln import VulnDb, entries_of, eol_findings, kev_findings, match_cycle

TODAY = datetime.date(2026, 11, 6)
EOL = {
    "ubuntu": [{"cycle": "24.04", "eol": "2029-05-31"}, {"cycle": "18.04", "eol": "2023-05-31"}],
    "tomcat": [{"cycle": "8.5", "eol": "2024-03-31"}, {"cycle": "10.1", "eol": False}],
    "python": [{"cycle": "3.9", "eol": "2027-01-10"}, {"cycle": "3.10", "eol": "2026-12-01"}],
}
REPORT = {
    "versions": [{"kind": "os", "name": "OS", "version": "Ubuntu 18.04.6 LTS (kernel 5.4.0)"},
                 {"kind": "runtime", "name": "Python", "version": "3.10.12"},
                 {"kind": "container", "name": "app", "version": "example/app:1"}],
    "software": [{"name": "Apache Tomcat 8.5", "version": "8.5.32"},
                 {"name": "python3-pip", "version": "22.0.2"}, {"name": "git", "version": "1:2.43.0-1"}],
}


def test_cycle_is_matched_by_the_most_specific_prefix():
    assert match_cycle(EOL["python"], "3.10.12")["cycle"] == "3.10"   # 3.1 と取り違えない
    assert match_cycle(EOL["python"], "3.11.0") is None


def test_ended_and_soon_ending_support_are_found_but_unknown_and_extended_ones_are_not():
    found = eol_findings(entries_of(REPORT), EOL, TODAY)
    by = {(f["name"].split()[0], f["level"]) for f in found}
    assert ("ubuntu", "ng") in by and ("tomcat", "ng") in by and ("python", "soon") in by
    assert len(found) == 3   # python3-pip(別製品)・git(対象外)・コンテナは出さない


def test_kev_matches_by_product_words_only_for_recent_entries_and_short_names_need_the_vendor():
    kev = [
        {"cveID": "CVE-2026-0001", "vendorProject": "Apache", "product": "Tomcat", "dateAdded": "2026-10-20"},
        {"cveID": "CVE-2020-0002", "vendorProject": "Apache", "product": "Tomcat", "dateAdded": "2020-01-01"},
        {"cveID": "CVE-2026-0003", "vendorProject": "Other", "product": "Git", "dateAdded": "2026-10-20"},
        {"cveID": "CVE-2026-0004", "vendorProject": "Microsoft", "product": "Windows", "dateAdded": "2026-10-20"},
    ]
    found = kev_findings(entries_of(REPORT), kev, TODAY)
    assert [f["name"][:6] for f in found] == ["Apache"]
    assert "CVE-2026-0001" in found[0]["text"] and "CVE-2020-0002" not in found[0]["text"]
    assert found[0]["level"] == "info"   # 版の確認が要るので、障害にはしない


def test_cache_is_used_when_the_network_fails_and_refreshed_only_once_a_day(tmp_path):
    now = [1_000_000.0]
    calls = []

    def fetch(url):
        calls.append(url)
        return {"vulnerabilities": [{"cveID": "CVE-1", "vendorProject": "V", "product": "Pname", "dateAdded": "2026-11-01"}]} \
            if "cisa" in url else [{"cycle": "1", "eol": "2020-01-01"}]
    db = VulnDb(str(tmp_path), clock=lambda: now[0], fetch=fetch)
    assert db.refresh() is True and len(db.kev) == 1
    n = len(calls)
    assert db.refresh() is False and len(calls) == n   # 1日以内は取りに行かない
    now[0] += 2 * 86400

    def broken(url):
        raise OSError("offline")
    db2 = VulnDb(str(tmp_path), clock=lambda: now[0], fetch=broken)
    assert len(db2.kev) == 1                  # 前に保存した内容を使う
    assert db2.refresh() is False and len(db2.kev) == 1
    assert json.load(open(tmp_path / "vuln_cache.json", encoding="utf-8"))["updated"]


def test_linux_distro_packages_past_upstream_eol_are_not_alarms_but_the_os_itself_is(tmp_path):
    db = VulnDb(str(tmp_path), clock=lambda: 1_793_000_000.0, fetch=lambda u: [])
    db.eol = {"ubuntu": EOL["ubuntu"], "nginx": [{"cycle": "1.24", "eol": "2024-04-23"}]}
    rep = {"os": "linux", "versions": [{"kind": "os", "name": "OS", "version": "Ubuntu 18.04.6 LTS"},
                                       {"kind": "runtime", "name": "nginx", "version": "1.24.0"}]}
    levels = {f["name"].split()[0]: f["level"] for f in db.assess(rep)}
    assert levels == {"ubuntu": "ng", "nginx": "info"}


def test_dotnet_version_manager_is_not_taken_for_the_runtime():
    from netview.vuln import eol_slug
    assert eol_slug(".NET") == "dotnet" and eol_slug("Microsoft .NET Version Manager (x64)") is None


def test_debian_uses_its_integer_release_not_the_kernel_version():
    eol = {"debian": [{"cycle": "12", "eol": "2028-06-30"}, {"cycle": "6", "eol": "2016-02-29"}]}
    rep = {"versions": [{"kind": "os", "name": "OS", "version": "Debian GNU/Linux 12 (bookworm) (kernel 6.1.0-13)"}]}
    assert eol_findings(entries_of(rep), eol, TODAY) == []


def test_mysql_accessories_are_not_taken_for_the_server_and_odd_cache_shapes_are_ignored(tmp_path):
    eol = {"mysql": [{"cycle": "8.0", "eol": "2026-04-30"}]}
    for name in ("MySQL Workbench 8.0 CE", "MySQL Shell 8.0.36", "MySQL Connector/ODBC 8.0"):
        assert eol_findings([(name, "8.0.36")], eol, TODAY) == []
    assert len(eol_findings([("MySQL Server 8.0", "8.0.36")], eol, TODAY)) == 1
    assert eol_findings([("MySQL Server 8.0", "8.0.36")], {"mysql": "broken"}, TODAY) == []
    assert eol_findings([("MySQL Server 8.0", "8.0.36")], {"mysql": ["broken"]}, TODAY) == []
    db = VulnDb(str(tmp_path), clock=lambda: 1_793_000_000.0,
                fetch=lambda u: {"vulnerabilities": []} if "cisa" in u else "broken")
    assert db.refresh() is False and db.eol == {}   # 形が違う取得結果は使わず、「更新した」ともしない

