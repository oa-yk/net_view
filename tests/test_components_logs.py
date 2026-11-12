"""付属・部品の折りたたみと、ログのエラーの文面。名前は架空の例。"""
import net_agent as agent
from netview import receiver as rx
from netview.present import check_rows, inventory_rows, is_component

NOW = 1_800_000_000.0


def _sw(name, vendor="Microsoft Corporation"):
    return {"name": name, "version": "1.0", "vendor": vendor}


def test_ms_components_are_folded_but_apps_and_old_runtimes_stay():
    d = {"services": [], "tasks": [], "containers": [], "versions": [], "notes": [], "software": [
        _sw("Microsoft .NET Framework 4.6 Targeting Pack"), _sw("Microsoft SQL Server 2014 T-SQL ScriptDom"),
        _sw("Microsoft Visual Studio Code"), _sw("Java 7 Update 25", "Acme Corp"),
        _sw("Acme Targeting Pack Tool", "Acme Corp")]}
    names = [r[3] for r in inventory_rows((NOW, d), NOW) if r[0] == "software"]
    assert "付属・部品（2件）" in names
    assert "Microsoft Visual Studio Code" in names and "Java 7 Update 25" in names and "Acme Targeting Pack Tool" in names
    assert not is_component(_sw("Microsoft Edge"))


def test_log_sample_is_first_nonempty_line_and_survives_the_receiver():
    assert agent.log_sample("\r\n  \nfirst line\nsecond") == "first line"
    assert len(agent.log_sample("x" * 999)) == agent.LOG_SAMPLE_LEN
    text = "1700000000.1 h svc[12]: old failure\n1700000100.2 h svc[12]: newest failure\n"
    assert agent.parse_journal_samples(text) == {"svc": "newest failure"}
    got = rx.sanitize({"v": 1, "host": "pc", "os": "linux", "collected": NOW,
                       "weekly": {"ts": NOW, "logs": [{"name": "svc", "count": 2, "prev": 0, "sample": "boom\x00"}]}})
    assert got["weekly"]["logs"][0]["sample"] == "boom"
    rows = check_rows({"weekly": got["weekly"], "clock_offset": None}, NOW)
    assert any("直近: boom" in r[2] for r in rows)
