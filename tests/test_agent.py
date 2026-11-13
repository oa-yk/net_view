"""net_agent の解析・登録コマンド・受信側。コマンド出力は架空の例。"""
import json
import socket
import time

import pytest

import net_agent as agent
from netview import receiver as rx
from netview.engine import Engine
from netview.oui import OuiDb
from netview.settings import Settings
from netview.store import Store
from netview.ui import inventory_rows, inventory_summary

from test_engine import FakeProber, GW, MACS, PC, cycle, env  # noqa: F401


# ---- Windows ---------------------------------------------------------------
def test_windows_services_drop_os_services_and_keep_installed_ones():
    text = json.dumps([
        {"Name": "AcmeSvc", "DisplayName": "Acme Worker", "State": "Running", "StartMode": "Auto",
         "PathName": '"C:\\Program Files\\Acme\\worker.exe" -service'},
        {"Name": "Spooler", "DisplayName": "Print Spooler", "State": "Running", "StartMode": "Auto",
         "PathName": "C:\\WINDOWS\\System32\\spoolsv.exe"},
        {"Name": "WinDefend", "DisplayName": "Defender", "State": "Running", "StartMode": "Auto",
         "PathName": '"C:\\Program Files\\Windows Defender\\MsMpEng.exe"'},
        {"Name": "AcmeStopped", "DisplayName": "Acme Auto", "State": "Stopped", "StartMode": "Auto",
         "PathName": "C:\\Acme\\a.exe"},
        {"Name": "AcmeManual", "DisplayName": "Acme Manual", "State": "Stopped", "StartMode": "Manual",
         "PathName": "C:\\Acme\\m.exe"},
        {"Name": "Driver", "DisplayName": "Drv", "State": "Running", "StartMode": "Auto", "PathName": None},
    ])
    got = agent.parse_win_services(text, windir="C:\\Windows")
    assert [(s["name"], s["state"]) for s in got] == [("AcmeStopped", "stopped"), ("AcmeSvc", "running")]   # 名前順


def test_windows_single_object_json_is_accepted_and_garbage_is_ignored():
    one = json.dumps({"Name": "Solo", "DisplayName": "Solo", "State": "Running", "StartMode": "Auto",
                      "PathName": "D:\\solo.exe"})
    assert [s["name"] for s in agent.parse_win_services(one, windir="C:\\Windows")] == ["Solo"]
    assert agent.parse_win_services("not json") == []


def test_windows_tasks_skip_known_noise():
    text = json.dumps([{"Name": "NightlyBackup", "State": "Ready", "Sched": "Daily,Logon", "Cmd": "D:\\bk.bat /full"},
                       {"Name": "GoogleUpdateTaskMachineCore", "State": "Ready", "Cmd": "x"}])
    got = agent.parse_win_tasks(text)
    assert [t["name"] for t in got] == ["NightlyBackup"] and got[0]["command"] == "D:\\bk.bat /full"
    assert got[0]["schedule"] == "毎日・ログオン時"


def test_a_refused_second_start_of_the_resident_watcher_is_not_a_failure():
    # 常駐の見張りは5分ごとに起動を試み、動いている間は断られる（0x800710E0）。これを失敗にしない
    assert agent.win_result(0x800710E0) == ("running", "")
    assert agent.win_result(0x80070002)[0] == "fail" and agent.win_result(0x40010004) == ("fail", "0x40010004")
    from netview import receiver as rx
    task = {"name": "net_agent", "source": "x", "state": "Running", "result": "fail", "detail": "0x800710E0"}
    got = rx.sanitize({"v": 1, "host": "pc", "os": "windows", "collected": time.time(), "tasks": [task]})
    assert got["tasks"][0]["result"] == "running" and got["tasks"][0]["detail"] == ""   # 古い agent の報告でも直る
    other = dict(task, detail="0x80070002")
    got = rx.sanitize({"v": 1, "host": "pc", "os": "windows", "collected": time.time(), "tasks": [other]})
    assert got["tasks"][0]["result"] == "fail"


def test_windows_service_in_a_folder_named_windows_is_not_mistaken_for_os():
    text = json.dumps([{"Name": "Tool", "DisplayName": "Tool", "State": "Running", "StartMode": "Auto",
                        "PathName": "D:\\Tools\\Windows\\tool.exe"}])
    assert [s["name"] for s in agent.parse_win_services(text, windir="C:\\Windows")] == ["Tool"]


def test_agent_cleans_control_characters_and_bom():
    got = agent.clean_all({"a": ["\ufeff2.9.11", "x\n\n■ 偽の見出し\x1b[0m"], "n": 3})
    assert got == {"a": ["2.9.11", "x■ 偽の見出し[0m"], "n": 3}


def test_cron_duplicates_between_user_crontab_and_spool_are_merged(monkeypatch):
    text = "0 3 * * * /opt/acme/backup.sh\n"
    monkeypatch.setattr(agent, "run", lambda cmd, timeout=40: (0, text))
    monkeypatch.setattr(agent, "_read_text", lambda path, notes, label: text)

    def listdir(path):
        if path == "/var/spool/cron/crontabs":
            return ["root"]
        raise FileNotFoundError(path)
    monkeypatch.setattr(agent.os, "listdir", listdir)
    got = agent.collect_cron([])
    assert [(t["schedule"], t["command"]) for t in got] == [("0 3 * * *", "/opt/acme/backup.sh")]


# ---- Linux / Docker ----------------------------------------------------------
SYSTEMCTL = """\
acme-worker.service     loaded active running Acme Worker
cron.service            loaded active running Regular background program processing daemon
cron-sync.service       loaded active running Acme Cron Sync
nginx.service           loaded active running A high performance web server
systemd-journald.service loaded active running Journal Service
acme-old.service        loaded inactive dead  Acme Old
acme-bad.service        loaded failed failed  Acme Bad
acme-loop.service       loaded activating auto-restart Acme Loop
"""


def test_linux_services_drop_os_standard_and_keep_applications():
    got = agent.parse_systemctl_services(SYSTEMCTL)
    assert [(s["name"], s["state"]) for s in got] == [
        ("acme-bad", "failed"), ("acme-loop", "restarting"), ("acme-worker", "running"),
        ("cron-sync", "running"), ("nginx", "running")]   # cron は外れるが、cron-sync のような自作は残る
    assert next(s for s in got if s["name"] == "acme-worker")["display"] == "Acme Worker"


TIMERS = """\
Mon 2026-01-05 00:00:00 JST 5h left Sun 2026-01-04 00:00:00 JST 18h ago acme-batch.timer acme-batch.service
Mon 2026-01-05 06:00:00 JST 11h left Sun 2026-01-04 06:00:00 JST 12h ago apt-daily.timer apt-daily.service
n/a n/a n/a n/a broken.timer broken.service
"""


def test_linux_timers_drop_os_timers_and_name_the_service_they_start():
    got = agent.parse_systemctl_timers(TIMERS)
    assert [(t["name"], t["command"]) for t in got] == [
        ("acme-batch", "acme-batch.service"), ("broken", "broken.service")]
    assert [t["state"] for t in got] == ["", "Disabled"]   # 次の実行予定が無いものは、止まっている


def test_cron_parsing_user_crontab_and_etc_cron_d():
    user = "# m h dom mon dow command\nMAILTO=root\n*/5 * * * * /opt/acme/poll.sh --quiet\n@reboot /opt/acme/start.sh\n"
    got = agent.parse_cron(user, "crontab")
    assert [(t["schedule"], t["command"]) for t in got] == [
        ("*/5 * * * *", "/opt/acme/poll.sh --quiet"), ("@reboot", "/opt/acme/start.sh")]
    etc = "SHELL=/bin/sh\n0 3 * * * root /usr/local/bin/backup.sh /data\n"
    got = agent.parse_cron(etc, "acme", with_user=True)
    assert got[0]["name"] == "acme (root)" and got[0]["command"] == "/usr/local/bin/backup.sh /data"
    assert agent.parse_cron("1 2 3\n", "x") == []   # 欄が足りない行は読み飛ばす


def test_apt_manual_packages_exclude_those_installed_with_the_os():
    manual = "acme-agent\ntmux\nnginx\n"
    initial = "Package: tmux\nStatus: install ok installed\n\nPackage: coreutils\n"
    assert [p["name"] for p in agent.parse_apt_manual(manual, initial)] == ["acme-agent", "nginx"]
    assert len(agent.parse_apt_manual(manual)) == 3   # 導入記録が無ければ全部


def test_apt_manual_packages_leave_out_libraries_and_support_files():
    manual = "libfoo1\nlibbar-dev\npython3-netifaces\nfonts-acme\nacme-data\nlanguage-pack-xx\nlinux-generic\nnginx\ncertbot\ngrep\nubuntu-minimal\n"
    assert [p["name"] for p in agent.parse_apt_manual(manual)] == ["certbot", "nginx"]


def test_docker_ps_parsing_including_compose_project_and_stopped_containers():
    text = ("web|nginx:1.25|Up 3 hours|0.0.0.0:80->80/tcp|shop\n"
            "db|postgres:16|Exited (1) 2 days ago||shop\n"
            "solo|alpine|Up 1 minute||\n")
    got = agent.parse_docker_ps(text)
    assert [(c["name"], c["project"]) for c in got] == [("web", "shop"), ("db", "shop"), ("solo", "")]
    assert got[1]["status"].startswith("Exited")


# ---- 定期実行の登録（実際には登録しない。組み立てだけ確かめる） ----------------------
def test_install_commands_are_built_correctly():
    cmd = ["C:\\Program Files\\net_agent.exe"]
    args = agent.windows_install_command(cmd)
    assert args[:4] == ["schtasks", "/Create", "/TN", "net_agent"] and '"C:\\Program Files\\net_agent.exe"' in args
    assert "/RU" not in args and agent.windows_install_command(cmd, system=True)[-2:] == ["/RU", "SYSTEM"]
    unit = agent.linux_units(["/usr/bin/python3", "/opt/net agent/net_agent.py", "--serve", "--monitor", "192.0.2.10"])
    assert "ExecStart=/usr/bin/python3 '/opt/net agent/net_agent.py' --serve --monitor 192.0.2.10" in unit
    # 落ちたら立て直す。二重起動で正常終了したときは再起動しない（ログが増え続けない）
    assert "Restart=on-failure" in unit and "WantedBy=multi-user.target" in unit and "Wants=network-online.target" in unit
    assert "/MO" in args and args[args.index("/MO") + 1] == "5"   # Windows は、落ちていたら立て直す見張り


def test_install_keeps_monitor_and_port_for_the_scheduled_run():
    cmd = agent.self_command(["--install", "--monitor", "192.0.2.10", "--port", "48000"])
    assert cmd[-5:] == ["--serve", "--monitor", "192.0.2.10", "--port", "48000"]
    assert "--monitor" not in agent.self_command(["--install"]) and "--serve" in agent.self_command(["--install"])


def test_local_ipv4s_never_returns_loopback_or_autoconfig():
    assert all(not ip.startswith(("127.", "169.254.")) for ip in agent.local_ipv4s())


# ---- macOS（コマンド出力は架空の例） -----------------------------------------------
MAC_NETSTAT_IB = """Name       Mtu   Network       Address            Ipkts Ierrs     Ibytes    Opkts Oerrs     Obytes  Coll
lo0        16384 <Link#1>                          100     0      10000      100     0      10000     0
lo0        16384 127           127.0.0.1           100     -      10000      100     -      10000     -
en0        1500  <Link#6>    aa:bb:cc:00:11:22  5000     2    9000000     4000     1    3000000     0
en0        1500  192.0.2.0/24  192.0.2.20         5000     -    9000000     4000     -    3000000     -
en1        1500  <Link#7>                          10     0       2000       10     0       1000     0
utun0      1380  <Link#8>                         900     0     500000      900     0     500000     0
"""


def test_mac_versions_and_launchd_services():
    assert agent.parse_sw_vers("ProductName:\t\tmacOS\nProductVersion:\t\t14.5\nBuildVersion:\t\t23F79\n") == "macOS 14.5"
    assert agent.parse_sw_vers("ProductName:\tMac OS X\nProductVersion:\t10.15.7\n") == "macOS 10.15.7"
    assert agent.parse_sw_vers("") == ""
    text = ("PID\tStatus\tLabel\n"
            "412\t0\tcom.example.sync\n"
            "-\t0\tcom.example.idle\n"            # 動いていないが正常終了: 載せない
            "-\t78\tcom.example.broken\n"          # 動いておらず異常終了: 失敗
            "-\t-15\tcom.example.stopped\n"        # シグナルで止めた（負の値）: 失敗とは数えない
            "321\t0\tcom.apple.Finder\n"           # OS 付属: 載せない
            "-\t0\tapplication.com.example.x.1\n"  # 一時的なもの: 載せない
            "99\t0\tcom.openssh.sshd\n")
    got = {s["name"]: s["state"] for s in agent.parse_launchctl(text)}
    assert got == {"com.example.broken": "failed", "com.example.sync": "running"}


def test_mac_load_readings():
    top = ("Processes: 400 total\nCPU usage: 40.00% user, 10.00% sys, 50.00% idle\n"
           "Processes: 401 total\nCPU usage: 3.00% user, 2.00% sys, 95.00% idle\n")
    assert agent.parse_mac_top(top) == 5.0   # 2回目の測定を使う
    assert agent.parse_mac_top("") is None
    vm = ("Mach Virtual Memory Statistics: (page size of 16384 bytes)\n"
          "Pages free:                               100.\nPages active:                             500.\n"
          "Pages inactive:                           300.\nPages speculative:                         50.\n"
          "Pages purgeable:                           50.\n")
    # 使える分 = 100+300+50+50 = 500ページ。全体は 1000ページ分 → 使用 50%
    assert agent.parse_vm_stat(vm, 1000 * 16384) == 50.0
    # en0 と en1 だけ（lo0・utun は除く。アドレス欄の有無・同じ名前の2行目は数えない）
    nbytes, errs = agent.parse_netstat_ib(MAC_NETSTAT_IB)
    assert nbytes == 9000000 + 3000000 + 2000 + 1000 and errs == 2 + 1


def test_mac_listening_ports_and_inventory():
    text = ("Active Internet connections (including servers)\n"
            "Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)\n"
            "tcp4       0      0  *.8080                 *.*                    LISTEN\n"
            "tcp4       0      0  127.0.0.1.5432         *.*                    LISTEN\n"
            "tcp6       0      0  *.22                   *.*                    LISTEN\n"
            "tcp6       0      0  ::1.631                *.*                    LISTEN\n"
            "tcp4       0      0  192.0.2.20.50000       192.0.2.30.443         ESTABLISHED\n")
    assert agent.parse_listen_netstat(text) == {("127.0.0.1", 8080), ("127.0.0.1", 5432), ("127.0.0.1", 22)}
    assert agent.parse_brew_versions("git 2.43.0\nnode 20.1.0 21.0.0\n") == [
        {"name": "git", "version": "2.43.0", "vendor": "Homebrew"},
        {"name": "node", "version": "21.0.0", "vendor": "Homebrew"}]
    import plistlib
    app = plistlib.dumps({"CFBundleName": "Acme Notes", "CFBundleShortVersionString": "3.2.1",
                          "CFBundleIdentifier": "example.acme.notes"})
    assert agent.mac_app_info(app) == {"name": "Acme Notes", "version": "3.2.1", "vendor": "example.acme.notes"}
    assert agent.mac_app_info(plistlib.dumps({"CFBundleName": "Safari", "CFBundleIdentifier": "com.apple.Safari"})) is None
    assert agent.mac_app_info(b"not a plist") is None
    assert agent.mac_app_info(plistlib.dumps(["not", "a", "dict"])) is None   # 辞書でない plist で落ちない
    assert agent.mac_launchd_tasks([plistlib.dumps(["x"])]) == []
    jobs = agent.mac_launchd_tasks([
        plistlib.dumps({"Label": "example.backup", "StartInterval": 3600, "ProgramArguments": ["/usr/local/bin/b", "-x"]}),
        plistlib.dumps({"Label": "example.daily", "StartCalendarInterval": {"Hour": 3}, "Disabled": True, "Program": "/d"}),
        plistlib.dumps({"Label": "example.always", "RunAtLoad": True}),   # 時刻で動くものではない
        plistlib.dumps({"Label": "com.apple.thing", "StartInterval": 5}), b"junk"])
    assert [(j["name"], j["state"], j["schedule"]) for j in jobs] == [
        ("example.backup", "", "3600 秒ごと"), ("example.daily", "Disabled", "時刻指定")]


def test_mac_launchd_registration_and_root_check(monkeypatch, capsys):
    import plistlib
    p = plistlib.loads(agent.mac_plist(["/usr/bin/python3", "/usr/local/net_agent/net_agent.py", "--serve"]))
    assert p["Label"] == "net_agent" and p["RunAtLoad"] is True and p["KeepAlive"] == {"SuccessfulExit": False}
    assert p["ProgramArguments"][-1] == "--serve" and "/opt/homebrew/bin" in p["EnvironmentVariables"]["PATH"]
    monkeypatch.setattr(agent.os, "geteuid", lambda: 501, raising=False)
    assert agent.install_mac(["x"]) == 2 and "root" in capsys.readouterr().out   # 一般ユーザーでは何も書かない


def test_macos_support_end_is_checked_like_other_operating_systems():
    import datetime
    from netview.vuln import eol_findings, entries_of
    data = {"macos": [{"cycle": "14", "eol": "2026-09-01"}, {"cycle": "15", "eol": False}]}
    found = eol_findings(entries_of({"versions": [{"kind": "os", "name": "OS", "version": "macOS 14.5"}]}), data,
                         datetime.date(2026, 11, 6))
    assert [f["level"] for f in found] == ["ng"] and found[0]["name"] == "macos 14"
    # 名前に macOS を含むだけのソフトは、OS とは別
    assert eol_findings([("Acme Sync for macOS", "14.1")], data, datetime.date(2026, 11, 6)) == []


# ---- 受信側 ---------------------------------------------------------------
def _report(**kw):
    base = {"v": 1, "host": "pc1", "os": "windows", "collected": time.time(), "notes": [],
            "services": [{"name": "AcmeSvc", "display": "Acme", "state": "running", "path": "C:\\a.exe"}],
            "software": [], "tasks": [], "containers": []}
    base.update(kw)
    return json.dumps(base).encode("utf-8")


@pytest.fixture
def receiver(env):
    eng, p, clock = env
    cycle(eng, clock)
    return rx.Receiver(eng.store, eng.is_local, 0, clock=clock), eng, clock


def test_report_is_stored_against_the_device_found_by_source_ip(receiver):
    r, eng, _ = receiver
    assert r.accept_report(PC, _report()) == "OK"
    ts, data = eng.inventory(MACS[PC])
    assert data["services"][0]["name"] == "AcmeSvc"


def test_report_from_outside_the_monitored_segment_is_rejected(receiver):
    r, eng, _ = receiver
    assert r.accept_report("203.0.113.9", _report()) == "DENIED"
    assert eng.inventory(MACS[PC]) is None


def test_report_from_unseen_device_is_not_stored(receiver):
    r, eng, _ = receiver
    assert r.accept_report("192.0.2.200", _report()) == "UNKNOWN"


def test_rate_limit_and_replacement(receiver):
    r, eng, clock = receiver
    assert r.accept_report(PC, _report()) == "OK"
    assert r.accept_report(PC, _report()) == "BUSY"
    clock.advance(rx.MIN_INTERVAL + 1)
    assert r.accept_report(PC, _report(services=[])) == "OK"
    assert eng.inventory(MACS[PC])[1]["services"] == []   # 前回の分は残らず入れ替わる


def test_bad_and_oversized_reports_are_rejected(receiver):
    r, eng, clock = receiver
    assert r.accept_report(PC, b"{not json") == "BAD"
    clock.advance(40)
    assert r.accept_report(PC, json.dumps({"v": 2}).encode()) == "BAD"
    clock.advance(40)
    assert r.accept_report(PC, None) == "TOOBIG"
    assert eng.inventory(MACS[PC]) is None


def test_report_with_pathological_json_does_not_crash_the_receiver(receiver):
    r, eng, clock = receiver
    assert r.accept_report(PC, b"[" * 120000 + b"]" * 120000) == "BAD"   # 深すぎる入れ子
    surrogate = json.dumps({"v": 1, "host": "x", "services": [{"name": "\ud800bad"}]}).encode()
    assert r.accept_report(PC, surrogate) == "OK"                       # 片方だけのサロゲートでも保存できる
    assert eng.inventory(MACS[PC]) is not None


def test_bad_reports_do_not_consume_the_senders_interval(receiver):
    r, _, _ = receiver
    assert r.accept_report(PC, b"{bad") == "BAD"
    assert r.accept_report(PC, _report()) == "OK"   # 不正な送信で、本物の報告が BUSY にされない


def test_sanitize_strips_control_characters_and_huge_numbers():
    got = rx.sanitize(json.loads(_report(
        services=[{"name": "x\n\n■ 偽の見出し‮", "display": "d", "state": "running", "path": ""}],
        collected=10 ** 300)))
    assert got["services"][0]["name"] == "x■ 偽の見出し" and got["collected"] is None
    assert rx.sanitize(json.loads(_report(collected=True)))["collected"] is None


def test_read_gives_up_on_slow_trickle_within_the_total_deadline(monkeypatch):
    monkeypatch.setattr(rx, "READ_DEADLINE", 0.4)
    a, b = socket.socketpair()
    try:
        b.sendall(b"{")                    # 1バイトだけ送って、あとは黙る
        t0 = time.monotonic()
        assert rx.Receiver._read(a) == b"{"
        assert time.monotonic() - t0 < 2.0
    finally:
        a.close()
        b.close()


def test_connection_from_outside_segment_is_closed_without_using_a_slot(env):
    eng, _, clock = env
    for port in range(48300, 48400):
        r = rx.Receiver(eng.store, lambda ip: False, port, clock=clock)
        if r.start():
            break
    else:
        pytest.skip("空きポートがない")
    try:
        c = socket.create_connection(("127.0.0.1", port), timeout=3)
        c.settimeout(3)
        assert c.recv(16) == b""           # 返事もなく閉じられる
        c.close()
        assert r._slots._value == rx.MAX_CONNECTIONS
    finally:
        r.stop()


def test_invalid_port_setting_does_not_crash_start(env):
    eng, _, _ = env
    r = rx.Receiver(eng.store, lambda ip: True, "abc")
    assert r.start() is False and "ポート" in r.error


def test_old_inventory_rows_are_removed_with_their_device(env):
    eng, _, clock = env
    cycle(eng, clock)
    eng.store.save_inventory("a4:00:00:00:00:fe", clock(), "{}")   # 対応する機器の無い報告
    eng.store.save_inventory(MACS[PC], clock(), "{}")
    eng.store.prune(0)
    assert eng.store.inventory("a4:00:00:00:00:fe") is None and eng.store.inventory(MACS[PC]) is not None


def test_sanitize_drops_unknown_fields_and_truncates():
    got = rx.sanitize(json.loads(_report(
        services=[{"name": "x" * 1000, "display": "d", "state": "running", "path": "p", "evil": "y"}, "junk"],
        extra="ignored")))
    assert len(got["services"]) == 1 and len(got["services"][0]["name"]) == rx.MAX_TEXT
    assert "evil" not in got["services"][0] and "extra" not in got


def test_real_sockets_discovery_and_report_round_trip(env):
    eng, _, clock = env
    cycle(eng, clock)
    # TCP と UDP で同じ番号を使うので、空いている番号を探す
    for port in range(48200, 48300):
        r = rx.Receiver(eng.store, lambda ip: True, port, clock=clock)
        if r.start():
            break
    else:
        pytest.skip("空きポートがない")
    try:
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        u.settimeout(3)
        u.sendto(rx.DISCOVER, ("127.0.0.1", port))
        assert u.recvfrom(64)[0] == rx.REPLY
        u.close()
        # 本物の送信側（net_agent.send_report）で送る。送り元 127.0.0.1 に対応する機器を用意する
        eng.store.upsert_devices([("a4:00:00:00:00:77", "127.0.0.1")], clock())
        assert agent.send_report("127.0.0.1", json.loads(_report()), port) == "OK"
        assert eng.inventory("a4:00:00:00:00:77")[1]["host"] == "pc1"
    finally:
        r.stop()


# ---- 表示 -------------------------------------------------------------------
def format_inventory(inv, now):
    """見出しと一覧の行を、検査しやすい1つの文章にする。"""
    rows = ["%s | %s | %s" % (kind, name, state) for kind, _, _, name, state in inventory_rows(inv, now)]
    return "\n".join(inventory_summary(inv, now) + rows)


def test_format_inventory_none_stale_and_content():
    assert "報告はまだありません" in format_inventory(None, 1000.0)
    data = {"notes": ["権限不足"], "services": [{"name": "svc", "display": "Svc", "state": "stopped", "path": ""}],
            "containers": [{"name": "web", "image": "nginx", "status": "Up", "ports": "80/tcp", "project": "shop"}],
            "tasks": [{"name": "nightly", "source": "cron", "state": "", "schedule": "0 3 * * *", "command": "bk.sh"}],
            "software": [{"name": "Acme", "version": "1.0", "vendor": "Acme Inc"}]}
    text = format_inventory((1000.0, data), 1000.0 + 4 * 3600)
    for expected in ("報告が止まっています", "権限不足", "svc | ○ 停止中（Svc）", "web | nginx  Up  80/tcp  [shop]",
                     "nightly（cron） | 0 3 * * *  bk.sh", "Acme | 1.0  / Acme Inc"):
        assert expected in text
    data["services"] += [{"name": "bad", "display": "", "state": "failed", "path": ""},
                         {"name": "loop", "display": "", "state": "restarting", "path": ""}]
    data["tasks"] += [{"name": "old", "source": "タスクスケジューラ", "state": "Disabled", "schedule": "", "command": "x"}]
    text = format_inventory((1000.0, data), 1100.0)
    assert "bad | ✕ 失敗" in text and "loop | △ 再起動を繰り返し" in text and "【無効】" in text
    assert "報告が止まっています" not in format_inventory((1000.0, data), 1100.0)


def test_maintenance_tasks_unrelated_to_the_business_are_dropped_on_receipt():
    tasks = [{"name": "RunVendorHelper_Daily", "overdue": "1"}, {"name": "nightly-backup", "overdue": "1"},
             {"name": "PlatformExperienceHelper_Daily", "overdue": "1"}]
    got = rx.sanitize({"v": 1, "host": "pc", "os": "windows", "collected": time.time(), "tasks": tasks})
    assert [t["name"] for t in got["tasks"]] == ["RunVendorHelper_Daily", "nightly-backup"]


def test_the_agent_reports_its_version_and_the_screen_shows_it():
    assert agent.AGENT_VERSION and isinstance(agent.AGENT_VERSION, str)
    got = rx.sanitize({"v": 1, "host": "pc", "os": "windows", "collected": time.time(), "agent": "abc1234+dirty\x00"})
    assert got["agent"] == "abc1234+dirty"
    from netview.present import check_rows
    assert ("agent", "エージェントの版", "abc1234+dirty") in check_rows(got, time.time())
    old = rx.sanitize({"v": 1, "host": "pc", "os": "windows", "collected": time.time()})   # 版を報告しない古い agent
    assert old["agent"] == "" and "古い" in dict((r[0], r[2]) for r in check_rows(old, time.time()))["agent"]


def test_pip_and_npm_listings_are_parsed_and_broken_output_gives_nothing():
    assert agent.parse_pip_json('[{"name": "libx", "version": "1.2"}, {"name": "noversion"}, 5]') == [
        {"eco": "PyPI", "name": "libx", "version": "1.2"}]
    assert agent.parse_npm_json('{"dependencies": {"toolx": {"version": "3.0.1"}, "bad": {}}}') == [
        {"eco": "npm", "name": "toolx", "version": "3.0.1"}]
    for text in ("", "not json", "[]", "{}", '{"dependencies": []}', "null"):
        assert agent.parse_pip_json(text) == [] and agent.parse_npm_json(text) == []


def test_libraries_survive_the_receiver_and_show_as_rows():
    from netview.present import inventory_rows
    got = rx.sanitize({"v": 1, "host": "pc", "os": "linux", "collected": time.time(),
                       "libraries": [{"eco": "PyPI", "name": "libx", "version": "1.2", "extra": "x"}, "junk"]})
    assert got["libraries"] == [{"eco": "PyPI", "name": "libx", "version": "1.2"}]
    rows = inventory_rows((1.0, dict(got, services=[], tasks=[], containers=[], software=[], notes=[])), 2.0)
    assert ("software", "[PyPI] libx", "1.2") in [(r[0], r[3], r[4]) for r in rows]


def test_a_failing_library_listing_is_noted_not_silently_dropped(monkeypatch):
    monkeypatch.setattr("shutil.which", lambda n: "/usr/bin/" + n if n in ("python3", "npm") else None)
    out = {"python3": (0, '[{"name": "libx", "version": "1.0"}]'), "npm": (1, "boom")}
    monkeypatch.setattr(agent, "run", lambda cmd, timeout=40, merge=False: out[cmd[0].rsplit("/", 1)[1]])
    r = {"notes": []}
    agent.collect_libraries(r)
    assert r["libraries"] == [{"eco": "PyPI", "name": "libx", "version": "1.0"}]
    assert r["notes"] == ["ライブラリの一覧を取得できませんでした（npm）"]
