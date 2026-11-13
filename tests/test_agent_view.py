"""agent_view（この機器だけの状態画面）。読むだけ・127.0.0.1 だけ・Access の JWT を検証する。"""
import base64
import hashlib
import json
import random
import threading
import time
import urllib.error
import urllib.request

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "agent_view_linux"))
import agent_view as agent  # noqa: E402

REPORT = {
    "v": 1, "agent": "abc123", "host": "host-a", "os": "linux", "collected": 1_800_000_000.0,
    "notes": ["Docker のコンテナ一覧を取得できませんでした"],
    "metrics": {"cpu": 12.5, "mem": 40.0, "disk": 55.0, "net_mbps": 0.5, "day_cpu": 10.0, "day_cpu_max": 90.0},
    "services": [{"name": "nginx", "display": "web", "state": "running"},
                 {"name": "<script>x</script>", "display": "", "state": "failed"}],
    "containers": [{"name": "app", "image": "img:1", "status": "Exited (1)", "ports": ""}],
    "tasks": [{"name": "backup", "source": "cron", "state": "", "result": "fail", "detail": "error",
               "last_run": 1_799_990_000, "next_run": 1_800_086_400}],
    "versions": [{"kind": "os", "name": "OS", "version": "Ubuntu"}],
    "software": [{"name": "curl", "version": "8.0"}],
    "weekly": {"ts": 1_799_000_000, "certs": [{"name": "example.test", "source": "ポート 443", "expires": 1_800_100_000}],
               "logs": [{"name": "sshd", "count": 3, "prev": None, "sample": "Failed password"}]},
}
NOW = 1_800_000_060.0


# ---- テスト用の RSA 鍵と JWT（本物の Access と同じ RS256） ----------------------------
def _prime(bits, rng):
    while True:
        c = rng.getrandbits(bits) | (1 << (bits - 1)) | 1
        if all(pow(a, c - 1, c) == 1 for a in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29)):
            return c


def _key(seed):
    rng = random.Random(seed)
    while True:
        p, q = _prime(512, rng), _prime(512, rng)
        n, e = p * q, 65537
        try:
            return n, e, pow(e, -1, (p - 1) * (q - 1))
        except ValueError:
            continue


def _b64e(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def _int_b64(i):
    return _b64e(i.to_bytes((i.bit_length() + 7) // 8, "big"))


N, E, D = _key(1)
OTHER = _key(2)
TEAM, AUD = "team.cloudflareaccess.com", "aud-tag"
JWKS = {"keys": [{"kty": "RSA", "kid": "k1", "n": _int_b64(N), "e": _int_b64(E)}]}


def make_token(key=(N, E, D), kid="k1", alg="RS256", exp=NOW + 600, aud=AUD, iss="https://" + TEAM, nbf=None):
    head = _b64e(json.dumps({"alg": alg, "kid": kid}).encode())
    claims = {"exp": exp, "aud": aud, "iss": iss}
    if nbf is not None:
        claims["nbf"] = nbf
    body = _b64e(json.dumps(claims).encode())
    n, _, d = key
    size = (n.bit_length() + 7) // 8
    tail = agent.SHA256_PREFIX + hashlib.sha256((head + "." + body).encode()).digest()
    em = b"\x00\x01" + b"\xff" * (size - len(tail) - 3) + b"\x00" + tail
    return "%s.%s.%s" % (head, body, _b64e(pow(int.from_bytes(em, "big"), d, n).to_bytes(size, "big")))


def verifier(fetch=None, clock=lambda: NOW):
    return agent.AccessVerifier(TEAM, AUD, fetch=fetch or (lambda: JWKS), clock=clock)


def _get(port, path="/", headers=None, method="GET"):
    req = urllib.request.Request("http://127.0.0.1:%d%s" % (port, path), headers=headers or {}, method=method)
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, r.read().decode("utf-8"), r.headers
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8"), e.headers


def access_header(**kw):
    return {agent.ACCESS_HEADER: make_token(**kw)}


class Web:
    def __init__(self, report=REPORT, access=True):
        self.latest = agent.LatestReport()
        if report:
            self.latest.set(report)
        self.server = agent.make_web(self.latest, 0, verifier() if access else None, clock=lambda: NOW)
        self.port = self.server.server_address[1]

    def __enter__(self):
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        return self

    def __exit__(self, *exc):
        self.server.shutdown()
        self.server.server_close()




def test_page_shows_this_machine_and_marks_problems():
    page = agent.render_page(REPORT, NOW)
    assert "host-a" in page and "nginx" in page and "backup" in page and "example.test" in page
    assert "Failed password" in page and "12.5%" in page
    assert page.count('class="bad"') >= 3          # failed のサービス・止まったコンテナ・失敗した定期処理


def test_values_from_the_report_are_escaped():
    page = agent.render_page(REPORT, NOW)
    assert "<script>x</script>" not in page and "&lt;script&gt;" in page


def test_stale_report_is_called_out():
    assert "更新されていません" in agent.render_page(REPORT, NOW + 3600)
    assert "更新されていません" not in agent.render_page(REPORT, NOW)


def test_a_report_missing_every_section_still_renders():
    page = agent.render_page({"host": "h", "collected": NOW}, NOW)
    assert "<h1>h</h1>" in page


def test_no_report_yet_is_503_not_a_crash():
    with Web(report=None) as w:
        code, body, _ = _get(w.port, headers=access_header())
    assert code == 503 and "準備中" in body


def test_request_without_a_valid_access_token_is_refused():
    with Web() as w:
        assert _get(w.port)[0] == 403
        assert _get(w.port, headers={agent.ACCESS_HEADER: "x"})[0] == 403          # 偽のヘッダ（Access を外したときの攻撃）
        assert _get(w.port, headers={agent.ACCESS_HEADER: "  "})[0] == 403
        code, body, headers = _get(w.port, headers=access_header())
    assert code == 200 and "host-a" in body
    assert headers["Cache-Control"] == "no-store" and "default-src 'none'" in headers["Content-Security-Policy"]


def test_token_checks_signature_expiry_issuer_audience_and_algorithm():
    v = verifier()
    assert v.verify(make_token())
    assert v.verify(make_token(aud=["other", AUD]))                              # aud は配列でもよい
    assert not v.verify(make_token(key=OTHER))                                   # 別の鍵で署名
    assert not v.verify(make_token(exp=NOW - 1))                                 # 期限切れ
    assert not v.verify(make_token(nbf=NOW + 100))                               # まだ有効でない
    assert not v.verify(make_token(aud="other"))                                 # 別の Access アプリ向け
    assert not v.verify(make_token(iss="https://evil.example"))
    assert not v.verify(make_token(alg="none"))
    assert not v.verify(make_token(kid="unknown"))
    tok = make_token()
    head, body, sig = tok.split(".")
    forged = _b64e(json.dumps({"exp": NOW + 999, "aud": AUD, "iss": "https://" + TEAM}).encode())
    assert not v.verify("%s.%s.%s" % (head, forged, sig))                        # 本文を書き換えると署名が合わない
    for junk in ("", "a.b", "a.b.c", "....", None):
        assert not v.verify(junk)


def test_public_keys_are_fetched_once_and_a_failure_denies_everything():
    calls = []
    v = verifier(fetch=lambda: calls.append(1) or JWKS)
    assert v.verify(make_token()) and v.verify(make_token())
    assert len(calls) == 1
    assert not v.verify(make_token(kid="unknown")) and len(calls) == 1           # 取り直しは最短間隔を空ける

    def down():
        raise OSError("offline")
    assert not verifier(fetch=down).verify(make_token())                         # 鍵を取れなければ、通さない


def test_team_name_forms():
    assert agent.AccessVerifier("team", "a").team == "team.cloudflareaccess.com"
    assert agent.AccessVerifier("https://t.example.com/", "a").team == "t.example.com"


def test_access_can_be_turned_off_for_local_checking():
    with Web(access=False) as w:
        assert _get(w.port)[0] == 200


def test_only_get_is_served():
    with Web() as w:
        for m in ("POST", "PUT", "DELETE", "PATCH"):
            assert _get(w.port, headers=access_header(), method=m)[0] == 405
        assert _get(w.port, "/other", headers=access_header())[0] == 404


def test_it_listens_on_loopback_only():
    with Web() as w:
        assert w.server.server_address[0] == "127.0.0.1"


def test_port_argument():
    assert agent.port_arg([]) == agent.WEB_PORT
    assert agent.port_arg(["--port", "50000"]) == 50000
    assert agent.port_arg(["--port", "--team"]) == agent.WEB_PORT      # 値が無い（次がフラグ）ときは既定
    assert agent.port_arg(["--port", "²"]) == 0                  # 上付き数字でも落ちない（0 は check_args が拒否する）


FULL = ["--port", "50000", "--team", "team", "--aud", "aud-tag"]


def test_installed_command_keeps_the_options_but_never_the_unchecked_mode():
    cmd = agent.self_command(["--install"] + FULL + ["--no-access-check"])
    assert cmd[cmd.index("--port") + 1] == "50000"
    assert cmd[cmd.index("--team") + 1] == "team" and cmd[cmd.index("--aud") + 1] == "aud-tag"
    assert "--no-access-check" not in cmd


def test_argument_combinations_that_make_an_open_or_useless_service_are_refused():
    assert agent.check_args(FULL) is None
    assert agent.check_args([])                                                  # Access の設定が無い
    assert agent.check_args(["--team", "t"])                                     # AUD が無い
    assert agent.check_args(["--no-access-check"]) is None                       # 動作確認の実行だけ
    assert agent.check_args(["--install", "--no-access-check"], installing=True)  # 登録には使えない
    assert agent.main(["--install"]) == 2                                        # 登録の前に止まる（何も書き込まない）


def test_unit_file_runs_this_app_and_restarts_it():
    text = agent.unit_text(["python3", "/opt/agent_view/agent_view.py", "--port", "47656", "--team", "t", "--aud", "a"])
    assert "ExecStart=python3 /opt/agent_view/agent_view.py --port 47656 --team t --aud a" in text
    assert "Restart=on-failure" in text and "no-access-check" not in text


def test_run_publishes_the_latest_report_and_does_not_report_elsewhere(monkeypatch):
    import net_agent
    sent = []
    for name in ("send_report", "find_monitor"):                                 # 報告も、報告先の探索もしない
        monkeypatch.setattr(net_agent, name, lambda *a, **k: sent.append(name))
    monkeypatch.setattr(net_agent, "build_report", lambda cache, sampler=None: dict(REPORT, collected=time.time()))
    monkeypatch.setattr(net_agent.SlowCache, "refresh", lambda self: None)
    monkeypatch.setattr(net_agent, "Sampler", lambda stop: type("S", (), {"start": lambda self: None})())
    monkeypatch.setattr(net_agent, "SAMPLE_EVERY", 0)
    box = {}
    stop = threading.Event()
    t = threading.Thread(target=lambda: agent.run(port=0, access=verifier(), every=1, stop=stop, lock_port=47997, vuln_db=False,
                                                  ready=lambda web: box.update(port=web.server_address[1])), daemon=True)
    t.start()
    for _ in range(100):
        if "port" in box:
            break
        time.sleep(0.05)
    for _ in range(100):
        code, body, _h = _get(box["port"], headers=access_header())
        if code == 200:
            break
        time.sleep(0.05)
    stop.set()
    t.join(5)
    assert code == 200 and "host-a" in body
    assert sent == []


def test_slow_key_fetch_does_not_block_requests_with_a_known_key():
    started, release = threading.Event(), threading.Event()
    state = {"n": 0}

    def fetch():
        state["n"] += 1
        if state["n"] == 1:
            return JWKS
        started.set()
        release.wait(5)
        return JWKS
    clock = {"t": NOW}
    v = verifier(fetch=fetch, clock=lambda: clock["t"])
    assert v.verify(make_token())
    clock["t"] += 100            # 知らない kid の取り直しが許される時間
    t = threading.Thread(target=lambda: v.verify(make_token(kid="unknown", exp=clock["t"] + 600)), daemon=True)
    t.start()
    assert started.wait(5)       # 取得中
    began = time.time()
    assert v.verify(make_token(exp=clock["t"] + 600))   # 既知の鍵の要求は待たされない
    assert time.time() - began < 1
    release.set()
    t.join(5)


def test_audience_of_an_unexpected_type_is_refused():
    assert not verifier().verify(make_token(aud={AUD: 1}))


def test_bad_arguments_are_refused_before_registering():
    assert agent.check_args(["--install", "--team", "--aud", "x"], installing=True)           # チーム名が欠けて --aud が入る
    assert agent.check_args(["--install", "--port", "99999", "--team", "t", "--aud", "x"], installing=True)
    assert agent.check_args(["--install", "--port", "0", "--team", "t", "--aud", "x"], installing=True)
    assert agent.check_args(["--install", "--team", "bad team!", "--aud", "x"], installing=True)


def test_a_report_with_unexpected_values_gives_500_not_a_dropped_connection():
    with Web(report={"host": "h", "collected": NOW, "services": ["not a dict"]}) as w:
        assert _get(w.port, headers=access_header())[0] == 500


def _row_class(task):
    page = agent.render_page(dict(REPORT, tasks=[task], services=[], containers=[], weekly={}), NOW)
    return 'class="bad"' in page


def test_task_is_marked_only_when_it_failed_or_is_overdue():
    assert _row_class({"name": "a", "result": "fail"})
    assert _row_class({"name": "a", "result": "ok", "overdue": "1"})
    assert not _row_class({"name": "a", "result": "ran"})                         # cron は、実行の記録があると "ran"
    assert not _row_class({"name": "a", "result": "ok"})
    assert not _row_class({"name": "a", "result": "never"})
    assert not _row_class({"name": "a", "result": "fail", "state": "Disabled"})   # 無効にしたものの古い失敗は、警告にしない


def test_unknown_certificate_expiry_is_a_dash_not_a_huge_negative_number():
    page = agent.render_page(dict(REPORT, weekly={"certs": [{"name": "c", "source": "s", "expires": 0}]}), NOW)
    assert "-2" not in page.split("証明書の期限")[1].split("</table>")[0]


def test_unit_text_escapes_what_systemd_would_expand():
    text = agent.unit_text(["python3", "a b$c%h"])
    assert "$$" in text and "%%" in text


def test_audience_with_odd_characters_is_refused_before_registering():
    assert agent.check_args(["--install", "--team", "t", "--aud", "a$b"], installing=True)


def test_not_ready_page_reloads_itself():
    assert "refresh" in agent.render_page(None, NOW)


# ---- セキュリティ（サポート終了・悪用された脆弱性との照合） -------------------------------
def _vuln_db(tmp_path):
    from netview import vuln
    today = time.strftime("%Y-%m-%d")

    def fetch(url):
        if url == vuln.KEV_URL:
            return {"vulnerabilities": [{"cveID": "CVE-0000-0001", "vendorProject": "Example", "product": "exampleapp",
                                         "dateAdded": today}]}
        if url.endswith("/ubuntu.json"):
            return [{"cycle": "18.04", "eol": "2023-05-31"}]
        return []
    db = vuln.VulnDb(str(tmp_path), fetch=fetch)
    assert db.refresh(force=True)
    return db


def _security_report():
    return dict(REPORT, os="linux", versions=[{"kind": "os", "name": "OS", "version": "Ubuntu 18.04.6 LTS"}],
                software=[{"name": "exampleapp", "version": "1.0"}])


def test_security_section_orders_findings_and_says_kev_is_not_a_verdict():
    found = [{"level": "info", "text": "KEV-TEXT"}, {"level": "ng", "text": "EOL-TEXT"}, {"level": "soon", "text": "SOON-TEXT"}]
    page = agent.render_page(dict(REPORT, security=found, security_updated=NOW - 3600), NOW)
    assert page.index("EOL-TEXT") < page.index("SOON-TEXT") < page.index("KEV-TEXT")
    assert "断定するものではありません" in page and "サポート終了" in page


def test_security_section_says_when_there_is_no_data_or_no_finding():
    no_data = agent.render_page(dict(REPORT, security=[], security_updated=None), NOW)
    assert "まだ取得できていません" in no_data and "問題は見つかっていません" not in no_data   # 空を「問題なし」と誤読させない
    assert "問題は見つかっていません" in agent.render_page(dict(REPORT, security=[], security_updated=NOW), NOW)
    assert "セキュリティ" not in agent.render_page(REPORT, NOW)                            # 照合を使わない報告には、欄を出さない


def test_real_vuln_data_produces_an_eol_and_a_kev_finding(tmp_path):
    db = _vuln_db(tmp_path)
    found = db.assess(_security_report())
    assert any(f["level"] == "ng" and "ubuntu" in f["text"].lower() for f in found)      # Ubuntu 18.04 はサポート終了
    assert any(f["level"] == "info" and "CVE-0000-0001" in f["text"] for f in found)
    page = agent.render_page(dict(_security_report(), security=found, security_updated=db.updated), time.time())
    assert "サポートが終了しています" in page and "CVE-0000-0001" in page


def test_run_attaches_the_security_result_and_stops_the_updater(monkeypatch, tmp_path):
    import net_agent
    db = _vuln_db(tmp_path)
    stopped = []
    db.stop = lambda: stopped.append(1)
    monkeypatch.setattr(net_agent, "build_report", lambda cache, sampler=None: dict(_security_report(), collected=time.time()))
    monkeypatch.setattr(net_agent.SlowCache, "refresh", lambda self: None)
    monkeypatch.setattr(net_agent, "Sampler", lambda stop: type("S", (), {"start": lambda self: None})())
    monkeypatch.setattr(net_agent, "SAMPLE_EVERY", 0)
    box, stop = {}, threading.Event()
    t = threading.Thread(target=lambda: agent.run(port=0, access=None, every=1, stop=stop, lock_port=47996, vuln_db=db,
                                                  ready=lambda web: box.update(port=web.server_address[1])), daemon=True)
    t.start()
    for _ in range(100):
        if "port" in box:
            break
        time.sleep(0.05)
    for _ in range(100):
        code, body, _h = _get(box["port"])
        if code == 200:
            break
        time.sleep(0.05)
    stop.set()
    t.join(5)
    assert code == 200 and "CVE-0000-0001" in body and "サポートが終了しています" in body
    assert stopped == [1]


def test_a_failing_vuln_check_does_not_stop_the_page(monkeypatch):
    import net_agent

    class Broken:
        updated = NOW

        def assess(self, report):
            raise RuntimeError("boom")
    monkeypatch.setattr(net_agent, "build_report", lambda cache, sampler=None: dict(REPORT, collected=time.time()))
    monkeypatch.setattr(net_agent.SlowCache, "refresh", lambda self: None)
    monkeypatch.setattr(net_agent, "Sampler", lambda stop: type("S", (), {"start": lambda self: None})())
    monkeypatch.setattr(net_agent, "SAMPLE_EVERY", 0)
    box, stop = {}, threading.Event()
    t = threading.Thread(target=lambda: agent.run(port=0, access=None, every=1, stop=stop, lock_port=47995, vuln_db=Broken(),
                                                  ready=lambda web: box.update(port=web.server_address[1])), daemon=True)
    t.start()
    for _ in range(100):
        if "port" in box:
            break
        time.sleep(0.05)
    for _ in range(100):
        code, body, _h = _get(box["port"])
        if code == 200:
            break
        time.sleep(0.05)
    stop.set()
    t.join(5)
    assert code == 200 and "host-a" in body


def test_tests_never_reach_the_network_or_leave_the_cache_in_the_repo():
    here = os.path.dirname(os.path.abspath(agent.__file__))
    assert not os.path.exists(os.path.join(here, "vuln_cache.json"))
