"""異常の通知: 異常の検出、続いた異常だけを知らせる、復旧、AI の代替、外部へ出す文面の伏せ字。"""
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from netview import notify
from netview.notify import Notifier, ask_ai, collect, unmask
from netview.settings import Settings

from test_agent import _report
from test_engine import PC
from test_engine import env  # noqa: F401
from test_required import receiver_env  # noqa: F401


def _svc(state):
    return [{"name": "bad-svc", "display": "", "state": state, "path": ""}]


@pytest.fixture
def nenv(receiver_env, tmp_path):
    r, eng, clock = receiver_env
    r.accept_report(PC, _report(services=_svc("failed")))
    sent, asked = [], []

    def asker(incidents):
        asked.append(list(incidents))
        return "原因の候補", "fake-model"
    s = Settings(notify_hold_minutes=3, notify_min_interval_minutes=5)
    n = Notifier(eng, s, str(tmp_path), clock=clock, sender=lambda subj, body: sent.append((subj, body)),
                 asker=asker, log=lambda *_: None, ready=lambda: True)
    return n, r, eng, clock, sent, asked


def test_failed_service_is_collected(nenv):
    n, r, eng, clock, *_ = nenv
    found = collect(eng, clock())
    assert any(k.startswith("svc|bad-svc|") for k in found)


def test_mail_only_after_the_problem_lasts(nenv):
    n, r, eng, clock, sent, asked = nenv
    n.tick()
    assert not sent                      # まだ起きたばかり
    clock.t += 4 * 60
    n.tick()
    assert len(sent) == 1 and "bad-svc" in sent[0][1] and "原因の候補" in sent[0][1]
    n.tick()
    assert len(sent) == 1                # 同じ異常は繰り返さない


def test_recovery_is_mailed_once(nenv):
    n, r, eng, clock, sent, asked = nenv
    n.tick()
    clock.t += 4 * 60
    n.tick()
    r.accept_report(PC, _report(services=_svc("running")))
    clock.t += 6 * 60
    n.tick()
    clock.t += 4 * 60
    n.tick()
    assert len(sent) == 2 and "復旧" in sent[1][0]
    clock.t += 6 * 60
    n.tick()
    assert len(sent) == 2


def test_send_failure_is_retried_and_state_survives_restart(nenv, tmp_path):
    n, r, eng, clock, sent, asked = nenv
    calls = []

    def flaky(subject, body):
        calls.append(1)
        if len(calls) == 1:
            raise OSError("down")
        sent.append((subject, body))
    n.sender = flaky
    n.tick()
    clock.t += 4 * 60
    n.tick()
    assert not sent
    clock.t += 6 * 60
    n.tick()
    assert len(sent) == 1
    m = Notifier(eng, n.s, str(tmp_path), clock=clock, sender=n.sender, asker=n.asker, log=lambda *_: None, ready=lambda: True)
    clock.t += 6 * 60
    m.tick()
    assert len(sent) == 1                # 再起動しても、知らせた異常を繰り返さない


def test_external_facts_hide_names_and_details_and_restore():
    inc = [{"label": "営業サーバ", "ip": "10.1.2.3", "text": "サービス secret-db が failed", "kind": "サービスの失敗"}]
    facts, back = notify.external_facts(inc)
    assert "営業サーバ" not in facts and "secret-db" not in facts and "10.1.2.3" not in facts
    assert unmask("D1 が原因。D10 は別", back) == "営業サーバ が原因。D10 は別"


def test_state_file_garbage_is_ignored(nenv, tmp_path):
    n, r, eng, clock, sent, asked = nenv
    for junk in ("[]", "null", '{"open": {"k": {"x": 1}}, "recovered": [5]}', "{broken"):
        (tmp_path / "notify_state.json").write_text(junk, encoding="utf-8")
        m = Notifier(eng, n.s, str(tmp_path), clock=clock, sender=n.sender, asker=n.asker, log=lambda *_: None, ready=lambda: True)
        assert m.open == {} and m.recovered == []
        m.tick()


def test_unready_mail_does_not_call_ai(nenv):
    n, r, eng, clock, sent, asked = nenv
    n.ready = lambda: False
    n.tick()
    clock.t += 4 * 60
    n.tick()
    assert not sent and not asked


def test_failed_send_waits_for_the_interval(nenv):
    n, r, eng, clock, sent, asked = nenv

    def down(subject, body):
        raise OSError("down")
    n.sender = down
    n.tick()
    clock.t += 4 * 60
    n.tick()
    clock.t += 60
    n.tick()
    assert len(asked) == 1   # 毎分 AI を呼び直さない


def test_brief_disappearance_is_not_a_recovery(nenv):
    n, r, eng, clock, sent, asked = nenv
    n.tick()
    clock.t += 4 * 60
    n.tick()
    r.accept_report(PC, _report(services=_svc("running")))
    clock.t += 60
    n.tick()
    r.accept_report(PC, _report(services=_svc("failed")))
    clock.t += 6 * 60
    n.tick()
    assert len(sent) == 1


class _LLM(BaseHTTPRequestHandler):
    seen = []

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        _LLM.seen.append(body)
        out = json.dumps({"choices": [{"message": {"content": "<think>x</think>見立て"}}]}).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)

    def log_message(self, *a):
        pass


def test_ai_falls_back_to_the_next_endpoint_and_strips_thinking(tmp_path):
    srv = HTTPServer(("127.0.0.1", 0), _LLM)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        s = Settings(ai_endpoints=[{"url": "http://127.0.0.1:1/v1/chat/completions", "model": "dead"},
                                   {"url": "http://127.0.0.1:%d/v1/chat/completions" % srv.server_port, "model": "ok"}])
        inc = [{"label": "機器甲", "ip": "10.0.0.1", "text": "停止"}]
        text, who = ask_ai(s, str(tmp_path), inc, log=lambda *_: None)
        assert text == "見立て" and who == "ok"
        assert "機器甲" in _LLM.seen[-1]["messages"][1]["content"]   # 社内の AI には伏せない
    finally:
        srv.shutdown()


def test_no_ai_means_facts_only_mail(nenv):
    n, r, eng, clock, sent, asked = nenv
    n.asker = lambda inc: (None, None)
    n.tick()
    clock.t += 4 * 60
    n.tick()
    assert "利用できませんでした" in sent[0][1] and "bad-svc" in sent[0][1]


def test_incident_carries_device_context(nenv):
    n, r, eng, clock, sent, asked = nenv
    found = collect(eng, clock())
    inc = next(i for k, i in found.items() if k.startswith("svc|"))
    assert inc["ctx"]["kind"] and inc["ctx"]["os"] in ("windows", "linux")


def test_internal_prompt_has_context_and_external_prompt_has_no_names_or_changes():
    ctx = {"kind": "PC", "os": "windows", "os_name": "Windows 11", "vendor": "ExampleVendor", "avail": 99,
           "load": {"cpu": "3", "day_cpu_max": "40"}, "changes": ["ソフト secret-app 追加"]}
    inc = [{"label": "営業サーバ", "ip": "10.1.2.3", "text": "サービス secret-db が failed",
            "kind": "サービスの失敗", "ctx": ctx}]
    inside = notify.context_text(inc)
    assert "windows" in inside and "Windows 11" in inside and "secret-app" in inside and "営業サーバ" in inside
    facts, back = notify.external_facts(inc)
    for hidden in ("営業サーバ", "10.1.2.3", "secret-db", "secret-app", "ExampleVendor", "Windows 11"):
        assert hidden not in facts
    assert "OS=windows" in facts and "D1" in facts
