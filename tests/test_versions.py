"""バージョンの記録と変更履歴。コマンドの出力は架空の例。"""
import json

import net_agent as agent
from netview.store import diff_versions, version_map
from netview.ui import format_changes, inventory_rows

from test_agent import _report
from test_engine import MACS, PC, cycle, env  # noqa: F401
from test_required import receiver_env  # noqa: F401


# ---- 取得 -------------------------------------------------------------------
def test_parse_version_from_typical_outputs():
    assert agent.parse_version("Python 3.12.3\n") == "3.12.3"
    assert agent.parse_version('openjdk version "17.0.9" 2023-10-17') == "17.0.9"
    assert agent.parse_version("nginx version: nginx/1.24.0 (Ubuntu)") == "1.24.0"
    assert agent.parse_version("git version 2.43.0.windows.1") == "2.43.0.windows.1"
    assert agent.parse_version("no digits here") == "" and agent.parse_version(None) == ""


def test_parse_os_release_and_windows_os():
    assert agent.parse_os_release('NAME="Ubuntu"\nPRETTY_NAME="Ubuntu 24.04.3 LTS"\nVERSION_ID="24.04"\n') == "Ubuntu 24.04.3 LTS"
    assert agent.parse_os_release("") == ""
    assert agent.parse_win_os(json.dumps({"Caption": "Microsoft Windows 11 Pro", "Version": "10.0.26200"})) == \
        "Microsoft Windows 11 Pro 10.0.26200"
    assert agent.parse_win_os("") == ""


def test_parse_dpkg_versions_drops_architecture_suffix():
    out = "nginx\t1.24.0-2ubuntu7\ncurl:amd64\t8.5.0-2\nbroken line\n"
    assert agent.parse_dpkg_versions(out) == {"nginx": "1.24.0-2ubuntu7", "curl": "8.5.0-2"}


def test_collect_versions_lists_os_runtimes_and_container_images(monkeypatch):
    monkeypatch.setattr(agent, "IS_WINDOWS", False)
    monkeypatch.setattr(agent, "_read_text", lambda *a, **k: 'PRETTY_NAME="Acme Linux 1"\n')
    monkeypatch.setattr(agent, "_which", lambda name: name in ("node", "java"))
    monkeypatch.setattr(agent, "run", lambda cmd, timeout=40, merge=False:
                        (0, 'openjdk version "17.0.9"' if cmd[0] == "java" else "v20.11.1"))
    report = {"containers": [{"name": "db", "image": "pg:16"}]}
    agent.collect_versions(report)
    got = {(v["kind"], v["name"]): v["version"] for v in report["versions"]}
    assert got[("runtime", "Node.js")] == "20.11.1" and got[("runtime", "Java")] == "17.0.9"
    assert got[("container", "db")] == "pg:16" and got[("os", "OS")].startswith("Acme Linux 1")


def test_apt_versions_are_filled_in(monkeypatch):
    monkeypatch.setattr(agent, "run", lambda cmd, timeout=40, merge=False: (0, "nginx\t1.24.0\n"))
    software = [{"name": "nginx", "version": "", "vendor": ""}, {"name": "git", "version": "", "vendor": ""}]
    agent.fill_apt_versions(software)
    assert software[0]["version"] == "1.24.0" and software[1]["version"] == ""


# ---- 差分と履歴 -------------------------------------------------------------
def _data(software=(), versions=()):
    return {"software": [{"name": n, "version": v, "vendor": ""} for n, v in software],
            "versions": [{"kind": k, "name": n, "version": v} for k, n, v in versions]}


def test_diff_reports_changed_added_and_removed():
    old = version_map(_data([("nginx", "1.24"), ("git", "2.0")], [("os", "OS", "A 1")]))
    new = version_map(_data([("nginx", "1.26"), ("curl", "8")], [("os", "OS", "A 1")]))
    assert diff_versions(old, new) == [("software", "curl", "", "8"), ("software", "git", "2.0", ""),
                                       ("software", "nginx", "1.24", "1.26")]


def test_adding_or_removing_an_item_without_a_version_is_still_an_add_or_remove():
    old = version_map(_data([("tool", "")]))
    assert diff_versions(old, version_map(_data([]))) == [("software", "tool", "（版不明）", "")]      # 削除
    assert diff_versions(version_map(_data([])), old) == [("software", "tool", "", "（版不明）")]      # 追加


def _put(store, mac, ts, data):
    store.save_inventory(mac, ts, json.dumps(data))


def test_first_report_is_a_baseline_and_later_changes_are_recorded(env):
    eng, _, clock = env
    cycle(eng, clock)
    mac = MACS[PC]
    _put(eng.store, mac, 100.0, _data([("nginx", "1.24")], [("os", "OS", "A 1")]))
    assert eng.changes(mac) == []
    _put(eng.store, mac, 200.0, _data([("nginx", "1.26")], [("os", "OS", "A 2")]))
    got = {(c["kind"], c["name"]): (c["old"], c["new"], c["ts"]) for c in eng.changes(mac)}
    assert got == {("software", "nginx"): ("1.24", "1.26", 200.0), ("os", "OS"): ("A 1", "A 2", 200.0)}
    _put(eng.store, mac, 300.0, _data([("nginx", "1.26")], [("os", "OS", "A 2")]))   # 変化なしなら増えない
    assert len(eng.changes(mac)) == 2


def test_an_emptied_list_is_treated_as_a_failed_collection_not_mass_removal(env):
    eng, _, clock = env
    cycle(eng, clock)
    mac = MACS[PC]
    _put(eng.store, mac, 100.0, _data([("nginx", "1.24"), ("git", "2")], [("os", "OS", "A 1")]))
    _put(eng.store, mac, 200.0, _data([], []))   # 取得に失敗して、一覧が空で届いた
    assert eng.changes(mac) == []
    _put(eng.store, mac, 300.0, _data([("nginx", "1.24"), ("git", "2")], [("os", "OS", "A 1")]))
    assert eng.changes(mac) == []   # 空の報告をはさんでも、元に戻れば差は出ない


def test_upgrading_from_an_old_agent_report_does_not_flood_the_history(env):
    eng, _, clock = env
    cycle(eng, clock)
    mac = MACS[PC]
    old = {"software": [{"name": "nginx", "version": "", "vendor": ""}, {"name": "git", "version": "", "vendor": ""}]}   # 旧版: versions も版も無い
    _put(eng.store, mac, 100.0, old)
    new = _data([("nginx", "1.24"), ("git", "2.0"), ("curl", "8")], [("os", "OS", "A 1"), ("runtime", "Node.js", "20")])
    _put(eng.store, mac, 200.0, new)
    # 初めて分かったバージョンは基準。本当に増えた curl だけが記録される
    assert [(c["name"], c["old"], c["new"]) for c in eng.changes(mac)] == [("curl", "", "8")]
    _put(eng.store, mac, 300.0, _data([("nginx", "1.26"), ("git", "2.0"), ("curl", "8")],
                                      [("os", "OS", "A 1"), ("runtime", "Node.js", "20")]))
    assert ("nginx", "1.24", "1.26") in [(c["name"], c["old"], c["new"]) for c in eng.changes(mac)]   # 以後は通常どおり


def test_changes_are_removed_with_their_device(env):
    eng, _, clock = env
    cycle(eng, clock)
    mac = MACS[PC]
    _put(eng.store, mac, 100.0, _data([("a", "1")]))
    _put(eng.store, mac, 200.0, _data([("a", "2")]))
    assert eng.changes(mac)
    eng.store.conn.execute("DELETE FROM devices WHERE mac=?", (mac,))
    eng.store.prune(0)
    assert eng.changes(mac) == []


def test_report_through_the_receiver_records_the_change(receiver_env):
    r, eng, clock = receiver_env
    mac = MACS[PC]
    assert r.accept_report(PC, _report(software=[{"name": "acme", "version": "1", "vendor": ""}])) == "OK"
    clock.advance(60)
    assert r.accept_report(PC, _report(software=[{"name": "acme", "version": "2", "vendor": ""}])) == "OK"
    assert [(c["name"], c["old"], c["new"]) for c in eng.changes(mac)] == [("acme", "1", "2")]


# ---- 表示 -------------------------------------------------------------------
def test_format_changes_lines():
    assert "記録された変更はまだありません" in format_changes([])
    text = format_changes([{"ts": 1000.0, "kind": "software", "name": "nginx", "old": "1.24", "new": "1.26"},
                           {"ts": 900.0, "kind": "software", "name": "curl", "old": "", "new": "8"},
                           {"ts": 800.0, "kind": "runtime", "name": "Node.js", "old": "18", "new": ""}])
    assert "nginx  1.24 → 1.26" in text and "追加   8" in text and "削除   18" in text and "ミドル" in text


def test_rows_show_versions_but_not_container_images_twice():
    inv = (1.0, {"versions": [{"kind": "os", "name": "OS", "version": "A 1"},
                              {"kind": "container", "name": "db", "version": "pg:16"}],
                 "services": [], "tasks": [], "containers": [], "software": []})
    rows = inventory_rows(inv, 2.0)
    assert [(k, n, s) for k, _, _, n, s in rows if k == "version"] == [("version", "OS", "A 1")]
