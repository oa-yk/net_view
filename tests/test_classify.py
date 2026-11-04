from netview.classify import classify
from netview.oui import OuiDb, is_random


def test_oui_prefers_longest_assignment(tmp_path):
    p = tmp_path / "oui.csv"
    p.write_text(
        "Registry,Assignment,Organization Name,Organization Address\n"
        "MA-L,A4BBCC,Example Large Co,addr\n"
        "MA-M,A4BBCD0,Example Medium Co,addr\n",
        encoding="utf-8")
    db = OuiDb.load(str(p))
    assert db.vendor("a4:bb:cc:00:00:01") == "Example Large Co"
    assert db.vendor("a4-BB-CD-0F-00-01") == "Example Medium Co"
    assert db.vendor("11:22:33:44:55:66") is None


def test_random_mac_has_no_vendor(tmp_path):
    p = tmp_path / "oui.csv"
    p.write_text("Registry,Assignment,Organization Name,Organization Address\n"
                 "MA-L,A4BBCC,Example Large Co,addr\n", encoding="utf-8")
    assert is_random("ae:bb:cc:00:00:01")
    assert OuiDb.load(str(p)).vendor("ae:bb:cc:00:00:01") is None


def test_missing_oui_file_gives_empty_db(tmp_path):
    assert OuiDb.load(str(tmp_path / "none.csv")).vendor("a4:bb:cc:00:00:01") is None


def test_printer_port_beats_ambiguous_vendor():
    c = classify("Hewlett Packard", [9100, 631], None)
    assert c.kind == "printer"
    assert any("9100" in e for e in c.evidence)


def test_vendor_alone_is_not_overconfident_for_multi_product_makers():
    c = classify("Canon Inc.", [], None)
    assert c.kind == "printer"
    assert c.confidence != "高"


def test_windows_ports_make_pc():
    assert classify("Realtek Semiconductor", [135, 445, 3389], None).kind == "pc"


def test_unknown_when_no_evidence():
    c = classify(None, [], None, random_mac=True)
    assert (c.kind, c.confidence) == ("unknown", "-")
    assert any("ランダム" in e for e in c.evidence)
