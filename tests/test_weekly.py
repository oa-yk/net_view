"""週1回の点検（証明書の期限・ログのエラー）と、時刻のずれ。証明書は、このテストのために作った名前のないもの。"""
import json
import shutil
import socket
import ssl
import subprocess
import threading

import pytest

import net_agent as agent
from netview import receiver as rx
from netview.engine import (CERT_ALERT_DAYS, CLOCK_ALERT, cert_days, inventory_alert_count, log_surges)
from netview.ui import check_rows, check_warnings, inventory_summary

from test_agent import _report
from test_engine import MACS, PC, cycle, env  # noqa: F401
from test_required import receiver_env  # noqa: F401

# 有効期間が2126年まで（GeneralizedTime）の証明書
CERT_LONG = """-----BEGIN CERTIFICATE-----
MIIDITCCAgmgAwIBAgIUHC6yo7Sb++NFVsaFYOFq64MPKLgwDQYJKoZIhvcNAQEL
BQAwHzEdMBsGA1UEAwwUdGVzdC5leGFtcGxlLmludmFsaWQwIBcNMjYxMDMwMTEy
NDA2WhgPMjEyNjEwMDYxMTI0MDZaMB8xHTAbBgNVBAMMFHRlc3QuZXhhbXBsZS5p
bnZhbGlkMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAu4hlkLSgCCtP
ZN6Bl2Y0UXFkOuELzMiKuW84YKlfCPmXC12IlZY7/9WFitGv0GSRcZNlHyyrEcH0
WEzYus69JFngKCH6LumdedBwKC7RXR/+TM/d0GNHbI1WXFIlrkxyvfvHl5UxXwOA
pe58JqIZIz8+pvvAYNfapq8HWer4BpgOBJxczpfKCNsQ5egxZGSL5HAyrhWqQEsB
jWLp841wJd/TG1lwTdT+YNe3BpwjdVJ9WAOJZV0aBeD7uSR30Otkh3GWP8PirXAr
AN2pQVOliiY9c4WB/TkRugijMjP5DbGmCFNDPJvAGjSM2Vo7kx/20gIq98s+7jxr
vViynnjSSwIDAQABo1MwUTAdBgNVHQ4EFgQUwJdXOfcxFnkAsxbz/+fD8KoY5F4w
HwYDVR0jBBgwFoAUwJdXOfcxFnkAsxbz/+fD8KoY5F4wDwYDVR0TAQH/BAUwAwEB
/zANBgkqhkiG9w0BAQsFAAOCAQEAf5Lba/lV7gi54a2LBkwi/W2zllek3QKaEO8q
94hasJFhMJGj4kr/tsD/ouexU6jadQrnzcQGX0d4vUqNBmH2SdMqGOJ4ffNOGuLV
ydTLahGjrKmSN7OHjGSgPPWI3Mcan6O+5fcnpvQ2JZ781z+2XWmSaZ7S93u2Zemb
f76Ch3sFLOSLzNqdXpRVUizd9ga/6iGsQ5YUZuN7btrecAl4V++AyM+0WSyz8h8C
dyc9mD0C8xwW8uVPi68GIWJvEiDMLEQ+TtsziUqc57x6t3c3je1tIiGnMbWqmeml
3hZ0neEWcOHtw0eXDB/d+BTaL4bEYxB1AJnWlukfk5biMphS1Q==
-----END CERTIFICATE-----
"""
LONG_EXPIRES, LONG_CN = 4946959446, "test.example.invalid"

# 有効期間が2036年まで（UTCTime）の証明書
CERT_SHORT = """-----BEGIN CERTIFICATE-----
MIIDITCCAgmgAwIBAgIUB4FT825JGXi4koyV0c9CuliwKqEwDQYJKoZIhvcNAQEL
BQAwIDEeMBwGA1UEAwwVc2hvcnQuZXhhbXBsZS5pbnZhbGlkMB4XDTI2MTAzMDEx
MjQxNFoXDTM2MTAyNzExMjQxNFowIDEeMBwGA1UEAwwVc2hvcnQuZXhhbXBsZS5p
bnZhbGlkMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEArFp6g+iZzeBJ
MyGPU4SAL/EySGMh7oJJt1i12sbx/VB9IptmwMiLdQsEw+68lBEoa7EkUqiQDsts
IoeMCmcTXrRiCkArNIFaeyFpOjIPtaOePDT0vTt+akXzx+er4qn0aFgSnNNUBPm0
lQcOPEtHrSqHTHig7+jIX52MWBknH9/PMGs+Wk4/mBw5G2/mr717b39EO0i5Zr7p
joeacrAVLtEXPMUIIiahNSjyaOod2NaWC39NVDY7RX3BuyPMGqB1k8HkY8JbjYgd
F7UkggEvbbD10Fj+wQES1RAEiAN8DrXBjFnDz43zGf3MnEUGI958B8zLl9K9Rd61
Ywxyvua1XwIDAQABo1MwUTAdBgNVHQ4EFgQUDDOD+l6FoIKUR8eaiTEQKJmWmqMw
HwYDVR0jBBgwFoAUDDOD+l6FoIKUR8eaiTEQKJmWmqMwDwYDVR0TAQH/BAUwAwEB
/zANBgkqhkiG9w0BAQsFAAOCAQEAKgBDBNQRjr3fwAvKnD6rMjkUx/g1JWVHN5Fp
S/2tS5AX15ltXzTm9Lp93G0WzMuK77emgVCuX6RYjXRlE3GrAqg7MbC7lebuulh7
mOY/2hgx5KoCg7lcLxAxv96QH+ZeCkdUioB5PuxOfUSRWBwrGlzZz4enmnQhN/d+
U4qo4yQApxfShnESGyzWuN7xcJz6JTY9xUqSq0c8OkgLQYLG+etrl0BJWfBZBK1F
enUQG8bf+7yUNeIqpjjyvAWDLt1Jkb5N7XO5FwrL+NmkICFi1ZQZKdxONfhnJgR6
2fkKx0VBSJEVoXrwogOZzq+1wUmTLR94ddvaqqUP5Neu7mIKug==
-----END CERTIFICATE-----
"""
SHORT_EXPIRES, SHORT_CN = 2108719454, "short.example.invalid"

DAY = 86400.0
NOW = 1_800_000_000.0


# ---- 証明書 -----------------------------------------------------------------
def test_cert_parsing_both_time_formats():
    assert agent.parse_cert_der(ssl.PEM_cert_to_DER_cert(CERT_LONG)) == (LONG_EXPIRES, LONG_CN)
    assert agent.parse_cert_der(ssl.PEM_cert_to_DER_cert(CERT_SHORT)) == (SHORT_EXPIRES, SHORT_CN)


def test_cert_parsing_survives_garbage():
    for junk in (b"", b"\x30", b"\x30\x82\xff\xff", b"not a certificate", b"\x30\x03\x30\x01\x00"):
        assert agent.parse_cert_der(junk) is None


def test_listen_ports_from_proc_net_tcp():
    text = ("  sl  local_address rem_address   st tx_queue\n"
            "   0: 00000000:01BB 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0\n"
            "   1: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0\n"
            "   2: 0100007F:C000 0100007F:01BB 01 00000000:00000000 00:00000000 00000000     0\n"
            "   3: 3500A8C0:0050 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0\n")
    # 全部のアドレスで待ち受けていれば 127.0.0.1、特定のアドレスならそのアドレス。接続済み（01）は待ち受けではない
    assert agent.parse_listen_ports(text) == {("127.0.0.1", 443), ("127.0.0.1", 8080), ("192.168.0.53", 80)}
    assert agent._listen_host("::") == "127.0.0.1" and agent._listen_host("fe80::1") is None
    assert agent._listen_host("192.0.2.5") == "192.0.2.5"


@pytest.mark.skipif(shutil.which("openssl") is None, reason="openssl が無い環境では、実際の TLS 接続の検査を省く")
def test_probe_tls_reads_the_certificate_a_local_server_presents(tmp_path):
    key, crt = str(tmp_path / "k.pem"), str(tmp_path / "c.pem")
    made = subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", crt,
                           "-days", "30", "-subj", "/CN=probe.example.invalid"], stdout=subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL, env={"MSYS_NO_PATHCONV": "1", **__import__("os").environ})
    if made.returncode != 0:
        pytest.skip("openssl で証明書を作れない環境")
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(crt, key)
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(5)
    port = srv.getsockname()[1]

    def serve():
        for _ in range(2):
            try:
                c, _ = srv.accept()
                with ctx.wrap_socket(c, server_side=True) as t:
                    t.recv(1)
            except (OSError, ssl.SSLError):
                pass
    th = threading.Thread(target=serve, daemon=True)
    th.start()
    try:
        info = agent.parse_cert_der(agent.probe_tls(port))
        assert info is not None and info[1] == "probe.example.invalid"
        assert 29 * DAY < info[0] - __import__("time").time() < 31 * DAY
    finally:
        srv.close()
    assert agent.probe_tls(port) is None   # 閉じたポートでも落ちない


def test_probe_tls_on_a_plain_port_returns_none():
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]
    threading.Thread(target=lambda: srv.accept()[0].close(), daemon=True).start()
    try:
        assert agent.probe_tls(port, timeout=1.0) is None
    finally:
        srv.close()


def test_collect_certs_dedupes_by_certificate_and_skips_non_tls_ports(monkeypatch):
    monkeypatch.setattr(agent, "IS_WINDOWS", False)
    monkeypatch.setattr(agent, "listening_ports", lambda: {("127.0.0.1", 22), ("192.0.2.5", 443), ("127.0.0.1", 8443),
                                                          ("127.0.0.1", 9000)})
    der = ssl.PEM_cert_to_DER_cert(CERT_SHORT)
    seen = []
    monkeypatch.setattr(agent, "probe_tls", lambda port, timeout=2.0, host="127.0.0.1":
                        seen.append((host, port)) or (None if port == 9000 else der))
    got = agent.collect_certs()
    assert got == [{"name": SHORT_CN, "source": "ポート 443,8443", "expires": SHORT_EXPIRES}]   # 22 は調べない
    assert ("192.0.2.5", 443) in seen   # 特定のアドレスで待ち受けているものは、そのアドレスへ接続する


# ---- ログ -------------------------------------------------------------------
def test_journal_error_counts_by_source():
    text = ("1793259600.1 host nginx[123]: connect() failed\n1793259601.1 host nginx[124]: another\n"
            "1793259602.1 host kernel: Out of memory\n-- boot --\nshort line\n")
    assert agent.parse_journal_errors(text) == {"nginx": 2, "kernel": 1}


# ---- 週1回の実行 ------------------------------------------------------------
def test_weekly_runs_once_a_week_and_keeps_the_previous_counts(monkeypatch, tmp_path):
    calls = []
    monkeypatch.setattr(agent, "collect_certs", lambda: calls.append("c") or [])
    counts = {"nginx": 10}
    monkeypatch.setattr(agent, "collect_log_errors", lambda: calls.append("l") or dict(counts))
    path = str(tmp_path / "w.json")
    r1 = {"notes": []}
    agent.collect_weekly(r1, path, NOW)
    assert r1["weekly"]["logs"] == [{"name": "nginx", "count": 10, "prev": None, "sample": ""}]   # 初回は前の週が無い
    r2 = {"notes": []}
    agent.collect_weekly(r2, path, NOW + 3 * DAY)
    assert sorted(calls) == ["c", "l"] and r2["weekly"]["ts"] == NOW                       # 7日たつまで、同じ結果を載せ続ける
    counts["nginx"] = 40
    r3 = {"notes": []}
    agent.collect_weekly(r3, path, NOW + 8 * DAY)
    assert r3["weekly"]["logs"] == [{"name": "nginx", "count": 40, "prev": 10, "sample": ""}] and len(calls) == 4


def test_weekly_survives_a_broken_state_file_and_an_unwritable_folder(monkeypatch, tmp_path):
    monkeypatch.setattr(agent, "collect_certs", lambda: [])
    monkeypatch.setattr(agent, "collect_log_errors", lambda: {})
    (tmp_path / "w.json").write_text("[1, 2", encoding="utf-8")
    r = {"notes": []}
    agent.collect_weekly(r, str(tmp_path / "w.json"), NOW)
    assert r["weekly"]["ts"] == NOW
    r = {"notes": []}
    agent.collect_weekly(r, str(tmp_path / "no" / "such" / "w.json"), NOW)
    assert any("保存できません" in n for n in r["notes"])


# ---- 受信 -------------------------------------------------------------------
def test_receiver_accepts_only_well_formed_weekly_results():
    out = rx.sanitize({"v": 1, "sent": 5, "weekly": {
        "ts": 1.0, "certs": [{"name": "a", "source": "s", "expires": 10}, {"name": "bad", "expires": "x"}, "z"],
        "logs": [{"name": "n", "count": 3, "prev": None}, {"name": "m", "count": True}]}})
    assert out["weekly"]["certs"] == [{"name": "a", "source": "s", "expires": 10}]
    assert out["weekly"]["logs"] == [{"name": "n", "count": 3, "prev": None, "sample": ""}] and out["sent"] == 5
    assert rx.sanitize({"v": 1, "weekly": "x"})["weekly"] == {"ts": None, "certs": [], "logs": []}


def test_receiver_records_the_clock_difference(receiver_env):
    r, eng, clock = receiver_env
    body = json.loads(_report().decode())
    body["sent"] = clock() + 7.5
    assert r.accept_report(PC, json.dumps(body).encode()) == "OK"
    assert eng.inventory(MACS[PC])[1]["clock_offset"] == 7.5
    clock.advance(60)
    assert r.accept_report(PC, _report()) == "OK"   # 送信時刻の無い報告（古い agent）
    assert eng.inventory(MACS[PC])[1]["clock_offset"] is None


# ---- 判定と表示 -------------------------------------------------------------
def _d(**weekly):
    return {"weekly": weekly, "services": [], "tasks": [], "containers": [], "software": [], "notes": []}


def test_cert_days_sorted_and_expired_is_negative():
    d = _d(certs=[{"name": "b", "source": "s", "expires": NOW + 40 * DAY}, {"name": "a", "source": "s", "expires": NOW - 2 * DAY}])
    assert [(n, round(x)) for n, _, x in cert_days(d, NOW)] == [("a", -2), ("b", 40)]


def test_log_surge_needs_both_growth_and_volume():
    d = _d(logs=[{"name": "a", "count": 30, "prev": 10}, {"name": "b", "count": 9, "prev": 1},
                 {"name": "c", "count": 100, "prev": 90}, {"name": "d", "count": 50, "prev": None},
                 {"name": "e", "count": 25, "prev": 0}])
    assert [n for n, *_ in log_surges(d)] == ["a", "e"]


def test_card_alerts_count_near_certs_and_big_clock_difference():
    d = _d(certs=[{"name": "x", "source": "ポート 443", "expires": NOW + (CERT_ALERT_DAYS - 1) * DAY},
                  {"name": "y", "source": "ポート 8443", "expires": NOW + 60 * DAY},
                  {"name": "unused", "source": "証明書ストア", "expires": NOW - 900 * DAY}])   # ストアの古い証明書は数えない
    assert inventory_alert_count(d, (), NOW) == 1
    d["clock_offset"] = CLOCK_ALERT + 1
    assert inventory_alert_count(d, (), NOW) == 2
    d["clock_offset"] = 100                      # 警告にするほどではない
    assert inventory_alert_count(d, (), NOW) == 1


def test_summary_and_rows_for_weekly_results():
    d = _d(ts=NOW - 2 * DAY, certs=[{"name": "x", "source": "ポート 443", "expires": NOW + 10 * DAY},
                                    {"name": "gone", "source": "ポート 8443", "expires": NOW - 3 * DAY},
                                    {"name": "unused", "source": "証明書ストア", "expires": NOW - 900 * DAY}],
           logs=[{"name": "nginx", "count": 50, "prev": 5}, {"name": "kernel", "count": 2, "prev": None}])
    d["clock_offset"] = -200.0
    text = "\n".join(check_warnings(d, NOW))
    assert "「x」（ポート 443）は、あと 10 日" in text and "「gone」" in text and "期限が切れています" in text
    assert "unused" not in text
    assert "nginx（50 件、前の週は 5 件）" in text and "200 秒ずれています" in text
    rows = {k.split("|")[0] + ("|" + k.split("|")[1] if k.startswith("log") else ""): s for k, _, s in check_rows(d, NOW)}
    assert "⚠ 急増  nginx" in rows["log|nginx"] and "前の週は不明" in rows["log|kernel"]
    assert "遅れています" in rows["clock"] and "点検の実施" not in rows   # 行の名前は別の列
    inv = (NOW - 60, d)
    assert "期限が切れています" in "\n".join(inventory_summary(inv, NOW))


def test_old_reports_without_weekly_data_show_nothing_extra():
    d = {"services": [], "tasks": [], "containers": [], "software": [], "notes": []}
    assert [r[0] for r in check_rows(d, NOW)] == ["agent"] and check_warnings(d, NOW) == []   # 版の行だけ（古い版と分かる）
    assert inventory_alert_count(d, (), NOW) == 0


def test_a_weekly_result_without_log_text_is_collected_again_and_keeps_the_previous_week(monkeypatch, tmp_path):
    path = str(tmp_path / "w.json")
    old = {"ts": NOW - 86400, "certs": [], "notes": [],
           "logs": [{"name": "app", "count": 9, "prev": 4}, {"name": "x", "count": 1, "prev": None}]}   # 文面の欄が無い古い形式
    with open(path, "w", encoding="utf-8") as f:
        json.dump(old, f)
    monkeypatch.setattr(agent, "collect_certs", lambda: [])
    monkeypatch.setattr(agent, "collect_log_errors", lambda: {"app": (12, "boom"), "x": (2, "bang"), "new": (3, "n")})
    r = {"notes": []}
    agent.collect_weekly(r, path, NOW)
    got = {l["name"]: l for l in r["weekly"]["logs"]}
    assert got["app"]["sample"] == "boom" and got["app"]["prev"] == 4        # 前の週の件数を引き継ぐ
    assert got["x"]["prev"] is None and got["new"]["prev"] is None           # 不明は不明のまま
    calls = []
    monkeypatch.setattr(agent, "collect_log_errors", lambda: calls.append(1) or {})
    agent.collect_weekly({"notes": []}, path, NOW + 100)
    assert calls == []                                                       # 取り直したあとは、通常どおり週1回
