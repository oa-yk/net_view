"""経路の組織名（whois）: 登録機関ごとの形式の読み取り。"""
from netview.probe import parse_whois

JPNIC = ("[ JPNIC database provides information regarding IP address ]\n"
         "a. [Network Number]   192.0.2.0/24\n"
         "g. [Organization]               Example Net Service\n")
ARIN = ("NetName:        EXNET\nOrganization:   Example Corp (EXC)\n"
        "OrgName:        Example Corp\nOrgId:          EXC\n")
APNIC = ("inetnum: 198.51.100.0 - 198.51.100.255\nnetname:        Example-Net\n"
         "descr:          Example Communications Inc.\ndescr:          1-2-3 Somewhere\ncountry:        JP\n")
RIPE = "% comment\norg-name:       Example Telecom GmbH\ndescr: other\n"


def test_parse_whois_handles_each_registry_format():
    assert parse_whois(JPNIC) == "Example Net Service"
    assert parse_whois(ARIN) == "Example Corp"
    assert parse_whois(APNIC) == "Example Communications Inc."
    assert parse_whois(RIPE) == "Example Telecom GmbH"


def test_parse_whois_without_owner_is_none():
    assert parse_whois("") is None
    assert parse_whois("No match for 192.0.2.1\n") is None


def test_lookup_org_skips_private_addresses_without_running_whois(monkeypatch):
    import subprocess
    from netview import engine
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: (_ for _ in ()).throw(AssertionError("must not run")))
    assert engine.lookup_org("192.168.1.1") is None
    assert engine.lookup_org("not-an-ip") is None
