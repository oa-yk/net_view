"""ブラウザ版: 画面を持たない機器で動くこと、認証、書き込みの保護、画面と同じ内容が返ること。"""
import base64
import http.client
import json
import os
import subprocess
import sys
import threading
import time

import pytest

from netview.runtime import Scheduler, load_password
from netview.settings import Settings
from netview.sysinfo import monitorable, parse_ip_addr
from netview.web import Api, Throttle, check_auth, make_server
from netview.webpage import PAGE

from test_agent import _report
from test_engine import MACS, PC, env  # noqa: F401
from test_required import receiver_env  # noqa: F401

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class FakeScheduler:
    next_scan = 0.0
    _want = None

    def __init__(self):
        self.asked = []

    def request(self, kind):
        self.asked.append(kind)
        return True


@pytest.fixture
def web(receiver_env):
    r, eng, clock = receiver_env
    r.accept_report(PC, _report(services=[{"name": "ok-svc", "display": "", "state": "running", "path": ""},
                                          {"name": "bad-svc", "display": "", "state": "failed", "path": ""}]))
    sched = FakeScheduler()
    api = Api(eng, Settings(), sched, r, clock=clock)
    return api, eng, sched


def test_headless_modules_do_not_need_tkinter():
    code = ("import sys; sys.path.insert(0, 'web'); import net_view_web, netview.web, netview.runtime; "
            "assert 'tkinter' not in sys.modules")
    r = subprocess.run([sys.executable, "-c", code], cwd=ROOT, capture_output=True, text=True)
    assert r.returncode == 0, r.stderr


def test_windows_native_entry_is_independent_of_the_web_edition():
    code = "import sys, main; assert not any(m.startswith('netview.web') for m in sys.modules); print(main.BASE)"
    r = subprocess.run([sys.executable, "-c", code], cwd=ROOT, capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    assert os.path.exists(os.path.join(ROOT, "main.py")) and os.path.exists(os.path.join(ROOT, "web", "net_view_web.py"))


def test_page_never_puts_device_text_into_html():
    for bad in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write"):
        assert bad not in PAGE


def test_detail_tabs_cover_every_item_kind_and_keep_libraries_apart():
    from netview.present import ITEM_LABEL
    import re
    group_kinds = set(re.findall(r'\["(\w+)", "[^"]+"\]', PAGE.split("const GROUPS = ")[1].split("];")[0]))
    assert set(ITEM_LABEL) - {"software"} <= group_kinds    # 種別が増えても、行が見えなくなることはない（無いものは「その他」へ）
    assert "lib" in group_kinds and 'startsWith("lib|")' in PAGE


def test_page_script_is_valid_javascript():
    import re
    import shutil
    import tempfile
    node = shutil.which("node")
    if not node:
        pytest.skip("node が無い")
    js = re.search(r"<script>(.*)</script>", PAGE, re.S).group(1)
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "page.js")
        with open(path, "w", encoding="utf-8") as f:
            f.write(js)
        r = subprocess.run([node, "--check", path], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr


def test_linux_network_is_read_from_ip_command():
    addr = ("1: lo    inet 127.0.0.1/8 scope host lo\n"
            "2: eth0    inet 192.0.2.53/24 brd 192.0.2.255 scope global eth0\n"
            "3: docker0    inet 172.17.0.1/16 scope global docker0\n"
            "4: veth1@if5    inet 169.254.1.2/16 scope link veth1\n")
    route = "default via 192.0.2.1 dev eth0 proto dhcp metric 100\n"
    nets = monitorable(parse_ip_addr(addr, route))
    assert [(n.ip, str(n.network), n.gateway) for n in nets] == [("192.0.2.53", "192.0.2.0/24", "192.0.2.1")]


def test_a_second_address_on_the_same_segment_is_kept_as_the_machines_own():
    addr = ("2: eno1    inet 198.51.100.85/29 brd 198.51.100.87 scope global eno1\n"
            "2: eno1    inet 198.51.100.84/29 brd 198.51.100.87 scope global secondary eno1\n")
    nets = monitorable(parse_ip_addr(addr, "default via 198.51.100.81 dev eno1\n"))
    assert len(nets) == 1 and nets[0].aliases == ["198.51.100.84"]


def test_state_has_what_the_cards_need(web):
    api, _, _ = web
    st = api.state()
    card = next(d for d in st["devices"] if d["mac"] == MACS[PC])
    assert card["alerts"] >= 1 and card["title"] and "status" in card
    assert st["tiles"]["all"] == len(st["devices"]) and st["overall_text"]


def test_detail_lists_problem_rows_first_with_banner_text(web):
    api, _, _ = web
    d = api.detail(MACS[PC])
    assert any("bad-svc" in w for w in d["warns"])
    assert d["items"][0]["name"] == "bad-svc" and d["items"][0]["bad"]
    assert not next(i for i in d["items"] if i["name"] == "ok-svc")["bad"]
    assert api.detail("00:00:00:00:00:99") is None


def test_text_for_copy_matches_the_desktop_report(web):
    api, _, _ = web
    assert "bad-svc" in api.text_device(MACS[PC]) and "【要対応】" in api.text_status()


def test_required_toggle_and_its_limits(web):
    api, eng, _ = web
    assert api.set_required({"mac": MACS[PC], "kind": "service", "key": "ok-svc", "on": True})["ok"]
    assert ("service", "ok-svc") in eng.required(MACS[PC])
    assert not api.set_required({"mac": MACS[PC], "kind": "metric", "key": "cpu", "on": True})["ok"]
    assert not api.set_required({"mac": "00:00:00:00:00:99", "kind": "service", "key": "x", "on": True})["ok"]


def test_save_move_and_categories(web):
    api, eng, _ = web
    assert api.category({"op": "add", "name": "受付システム"})["ok"]
    new = next(c for c in api.detail(MACS[PC])["categories"] if c["name"] == "受付システム")
    assert api.move({"mac": MACS[PC], "category": new["id"]})["ok"]
    assert api.save_device({"mac": MACS[PC], "category": new["id"], "label": "受付", "note": "止まると困る"})["ok"]
    d = api.detail(MACS[PC])["device"]
    assert d["label"] == "受付" and d["note"] == "止まると困る" and d["category"] == new["id"]
    assert api.category({"op": "rename", "id": new["id"], "name": "窓口"})["ok"]
    assert api.category({"op": "delete", "id": new["id"]})["ok"]
    assert api.detail(MACS[PC])["device"]["category"] != new["id"]
    assert not api.save_device({"mac": MACS[PC], "category": 99999, "label": "", "note": ""})["ok"]
    with pytest.raises(ValueError):
        api.category({"op": "nope"})
    with pytest.raises(ValueError):
        api.scan({"kind": "other"})


def test_scan_request_goes_to_the_scheduler(web):
    api, _, sched = web
    assert api.scan({"kind": "survey"})["ok"] and sched.asked == ["survey"]


# ---- HTTP -------------------------------------------------------------------
@pytest.fixture
def server(web):
    api, _, sched = web
    srv = make_server(api, "127.0.0.1", 0, "admin", "s3cret", Throttle(limit=3, window=60))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv.server_address[1], sched
    srv.shutdown()
    srv.server_close()


def call(port, method, path, body=None, user="admin", pw="s3cret", headers=None):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    h = dict(headers or {})
    if user is not None:
        h["Authorization"] = "Basic " + base64.b64encode(("%s:%s" % (user, pw)).encode()).decode()
    if body is not None:
        h.setdefault("Content-Type", "application/json")
        body = json.dumps(body)
    c.request(method, path, body, h)
    r = c.getresponse()
    data = r.read()
    c.close()
    return r.status, r, data


def test_http_requires_login(server):
    port, _ = server
    assert call(port, "GET", "/", user=None)[0] == 401
    assert call(port, "GET", "/api/state", pw="wrong")[0] == 401
    status, r, data = call(port, "GET", "/")
    assert status == 200 and b"net_view" in data and "default-src 'none'" in r.getheader("Content-Security-Policy")
    status, _, data = call(port, "GET", "/api/state")
    assert status == 200 and json.loads(data)["devices"]
    assert call(port, "GET", "/api/device?mac=00:00:00:00:00:99")[0] == 404


def test_repeated_wrong_passwords_are_locked_out(server):
    port, _ = server
    for _ in range(3):
        assert call(port, "GET", "/api/state", pw="bad")[0] == 401
    assert call(port, "GET", "/api/state", pw="s3cret")[0] == 429


def test_posts_need_the_header_and_json(server):
    port, sched = server
    assert call(port, "POST", "/api/scan", {"kind": "manual"})[0] == 403   # 別サイトのフォームには付けられない
    assert call(port, "POST", "/api/scan", {"kind": "manual"}, headers={"X-NV": "1", "Content-Type": "text/plain"})[0] == 403
    status, _, data = call(port, "POST", "/api/scan", {"kind": "manual"}, headers={"X-NV": "1"})
    assert status == 200 and json.loads(data)["ok"] and sched.asked == ["manual"]
    assert call(port, "POST", "/api/scan", {"kind": "bad"}, headers={"X-NV": "1"})[0] == 400
    assert call(port, "POST", "/api/nothing", {}, headers={"X-NV": "1"})[0] == 404


def test_check_auth_rejects_garbage():
    assert not check_auth(None, "a", "b") and not check_auth("Basic ###", "a", "b") and not check_auth("Bearer x", "a", "b")
    assert check_auth("Basic " + base64.b64encode(b"a:b").decode(), "a", "b")


# ---- 実行部分 ---------------------------------------------------------------
def test_password_is_created_once_and_kept_private(tmp_path):
    s = Settings()
    first = load_password(s, str(tmp_path))
    assert len(first) >= 12 and load_password(s, str(tmp_path)) == first
    if os.name == "posix":
        assert os.stat(tmp_path / "web_password.txt").st_mode & 0o077 == 0
    s.web_password = "from-settings"
    assert load_password(s, str(tmp_path)) == "from-settings"


def test_scheduler_runs_on_start_on_request_and_never_overlaps(receiver_env):
    _, eng, _ = receiver_env
    runs = []
    gate = threading.Event()

    def fake_run(kind):
        runs.append(kind)
        gate.wait(2)
        return True
    eng.run = fake_run
    sch = Scheduler(eng, 10)
    sch.start()
    for _ in range(50):
        if runs:
            break
        time.sleep(0.05)
    assert runs == ["auto"]
    gate.set()
    for _ in range(100):
        sch.request("manual")
        if "manual" in runs:
            break
        time.sleep(0.05)
    sch.stop()
    assert runs[:2] == ["auto", "manual"]


# ---- レビューの指摘への回帰 ---------------------------------------------------
def test_scan_error_is_not_confused_with_a_failed_request(web):
    api, eng, _ = web
    eng.last_error = "OSError: boom"
    st = api.state()
    assert st["scan_error"] == "OSError: boom" and "error" not in st   # 画面は "error" を通信の失敗の印に使う
    assert "巡回エラー: OSError: boom" in api.text_status()


def test_broken_characters_in_a_report_do_not_break_the_json(receiver_env):
    r, eng, clock = receiver_env
    r.accept_report(PC, _report(services=[{"name": "bad\ud800x", "display": "", "state": "failed", "path": ""}]))
    api = Api(eng, Settings(), FakeScheduler(), r, clock=clock)
    srv = make_server(api, "127.0.0.1", 0, "admin", "pw", Throttle())
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        port = srv.server_address[1]
        for path in ("/api/device?mac=" + MACS[PC], "/api/text/device?mac=" + MACS[PC], "/api/text/status", "/api/state"):
            assert call(port, "GET", path, pw="pw")[0] == 200, path
    finally:
        srv.shutdown()
        srv.server_close()


def test_a_rejected_post_does_not_leak_its_body_into_the_next_request(server):
    port, _ = server
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    auth = {"Authorization": "Basic " + base64.b64encode(b"admin:s3cret").decode(), "Content-Type": "application/json"}
    for _ in range(2):   # 同じ接続で続けても、2回目が不正な要求として扱われない
        c.request("POST", "/api/scan", json.dumps({"kind": "manual"}), auth)
        r = c.getresponse()
        r.read()
        assert r.status == 403
    c.close()


def test_a_scan_is_not_requested_twice_while_one_is_running(receiver_env):
    _, eng, _ = receiver_env
    gate = threading.Event()
    eng.run = lambda kind: gate.wait(3)
    sch = Scheduler(eng, 10)
    sch.start()
    for _ in range(60):
        if sch._busy:
            break
        time.sleep(0.05)
    assert sch._busy and not sch.request("manual")
    gate.set()
    sch.stop()


def test_a_report_from_the_monitoring_machine_itself_is_accepted(receiver_env):
    r, eng, _ = receiver_env
    eng.run("routine")
    r._last.clear()
    assert r.accept_report("192.0.2.10", _report(host="monitor")) == "OK"
    assert eng.inventory("self-192.0.2.10")[1]["host"] == "monitor"
