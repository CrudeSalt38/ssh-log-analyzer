import json
from datetime import datetime, timedelta

import pytest

import analyzer


def line(ts, msg):
    return f"{ts} srv sshd[1]: {msg}"


def fails(ip, n, start_minute=0, user="root", step=3):
    base = datetime(2026, 12, 7, 1, start_minute, 0)
    out = []
    for i in range(n):
        ts = (base + timedelta(seconds=i * step)).strftime("%b %e %H:%M:%S")
        out.append(line(ts, f"Failed password for {user} from {ip} port 4000 ssh2"))
    return out


def run(lines, **kw):
    events = list(analyzer.parse_events(lines, 2026))
    return analyzer.analyze(events, **kw)


def test_parse_syslog_timestamp():
    ts = analyzer.parse_timestamp("Dec  7 01:02:03 srv sshd[1]: x", 2026)
    assert ts == datetime(2026, 12, 7, 1, 2, 3)


def test_parse_iso_timestamp_with_timezone():
    ts = analyzer.parse_timestamp("2026-12-07T01:02:03.123456+05:30 srv sshd[1]: x", 2026)
    assert ts == datetime(2026, 12, 7, 1, 2, 3)


def test_unparseable_line_is_ignored():
    assert list(analyzer.parse_events(["garbage line", ""], 2026)) == []


def test_failed_invalid_user_and_accepted_are_parsed():
    lines = [
        line("Dec  7 01:00:00", "Failed password for invalid user admin from 1.2.3.4 port 22 ssh2"),
        line("Dec  7 01:00:05", "Accepted publickey for alice from 2001:db8::1 port 22 ssh2"),
    ]
    events = list(analyzer.parse_events(lines, 2026))
    assert [(e[1], e[2], e[3]) for e in events] == [
        ("failed", "admin", "1.2.3.4"), ("accepted", "alice", "2001:db8::1")]


def test_bad_ip_is_rejected():
    lines = [line("Dec  7 01:00:00", "Failed password for root from 999.1.1.1 port 22 ssh2")]
    assert list(analyzer.parse_events(lines, 2026)) == []


def test_brute_force_detected_at_threshold():
    found = run(fails("9.9.9.9", 5), threshold=5)
    assert [f["type"] for f in found] == ["brute_force"]
    assert found[0]["failures"] == 5


def test_below_threshold_not_flagged():
    assert run(fails("9.9.9.9", 4), threshold=5) == []


def test_failures_spread_outside_window_not_flagged():
    spread = fails("9.9.9.9", 5, step=180)  # 3 minutes apart, 12 minute span
    assert run(spread, threshold=5, window_minutes=5) == []
    assert run(spread, threshold=5, window_minutes=15) != []


def test_user_enumeration_detected():
    lines = []
    for i, name in enumerate(["a", "b", "c", "d"]):
        lines += fails("8.8.8.8", 1, start_minute=i, user=name)
    found = run(lines, threshold=99, users=4)
    assert found[0]["type"] == "user_enum"
    assert found[0]["users"] == ["a", "b", "c", "d"]


def test_success_after_failures_is_high_priority():
    lines = fails("7.7.7.7", 5) + [
        line("Dec  7 01:05:00", "Accepted password for bob from 7.7.7.7 port 22 ssh2")]
    found = run(lines, threshold=5)
    assert found[0]["type"] == "success_after_failures"
    assert found[0]["user"] == "bob"


def test_success_long_after_failures_not_flagged():
    lines = fails("7.7.7.7", 5) + [
        line("Dec  7 03:00:00", "Accepted password for bob from 7.7.7.7 port 22 ssh2")]
    types = [f["type"] for f in run(lines, threshold=5, window_minutes=10)]
    assert "success_after_failures" not in types


def test_different_ips_are_not_combined():
    lines = fails("1.1.1.1", 3) + fails("2.2.2.2", 3)
    assert run(lines, threshold=5) == []


def test_max_in_window():
    base = datetime(2026, 1, 1)
    times = [base + timedelta(minutes=m) for m in (0, 1, 2, 30, 31)]
    assert analyzer.max_in_window(times, timedelta(minutes=5)) == 3


def test_blocklist_uses_correct_tool_and_dedupes():
    findings = [
        {"type": "brute_force", "ip": "1.1.1.1"},
        {"type": "success_after_failures", "ip": "1.1.1.1"},
        {"type": "brute_force", "ip": "2001:db8::2"},
        {"type": "user_enum", "ip": "3.3.3.3"},
    ]
    cmds = analyzer.blocklist(findings)
    assert cmds == [
        "iptables -I INPUT -s 1.1.1.1 -p tcp --dport 22 -j DROP",
        "ip6tables -I INPUT -s 2001:db8::2 -p tcp --dport 22 -j DROP",
    ]


def test_cli_exit_codes_and_json(tmp_path, capsys):
    log = tmp_path / "auth.log"
    log.write_text("\n".join(fails("9.9.9.9", 6)) + "\n")
    assert analyzer.main([str(log), "--year", "2026", "--json"]) == 1
    data = json.loads(capsys.readouterr().out)
    assert data["findings"][0]["ip"] == "9.9.9.9"

    clean = tmp_path / "clean.log"
    clean.write_text(fails("9.9.9.9", 1)[0] + "\n")
    assert analyzer.main([str(clean), "--year", "2026"]) == 0


def test_cli_missing_file_and_bad_args(capsys):
    assert analyzer.main(["/no/such/file"]) == 2
    assert analyzer.main(["x", "--threshold", "0"]) == 2


def test_sample_log_end_to_end(capsys):
    assert analyzer.main(["sample_auth.log", "--year", "2026", "--json"]) == 1
    data = json.loads(capsys.readouterr().out)
    kinds = {(f["type"], f["ip"]) for f in data["findings"]}
    assert ("success_after_failures", "192.0.2.44") in kinds
    assert ("brute_force", "203.0.113.9") in kinds
    assert ("user_enum", "198.51.100.7") in kinds
    assert all(f["ip"] != "10.0.0.5" for f in data["findings"])


@pytest.mark.parametrize("args", [["--threshold", "-1"], ["--window", "0"]])
def test_cli_rejects_non_positive(args):
    assert analyzer.main(["sample_auth.log", *args]) == 2


FAILED_MSG = "Failed password for root from 203.0.113.9 port 40001 ssh2"


@pytest.mark.parametrize("prefix", [
    "Dec  7 01:02:03 srv sshd[123]:",                       # classic syslog
    "Dec  7 01:02:03 srv sshd-session[123]:",               # OpenSSH 9.8+ privilege-separated process
    "2026-12-07T01:02:03.123456+05:30 srv sshd[123]:",      # rsyslog ISO 8601
    "2026-12-07T01:02:03+0530 srv sshd[123]:",              # journalctl -o short-iso
    "2026-12-07T01:02:03+0000 srv sshd-session[123]:",      # journalctl, UTC, new sshd
    "2026-12-07T01:02:03Z srv sshd[123]:",                  # UTC with Z suffix
])
def test_all_real_world_log_formats_are_parsed(prefix):
    events = list(analyzer.parse_events([f"{prefix} {FAILED_MSG}"], 2026))
    assert len(events) == 1
    assert events[0][1:] == ("failed", "root", "203.0.113.9")


def test_journalctl_format_detects_brute_force_end_to_end(tmp_path, capsys):
    lines = [f"2026-12-07T01:02:{i * 3:02d}+0530 srv sshd-session[9]: {FAILED_MSG}" for i in range(6)]
    log = tmp_path / "journal.log"
    log.write_text("\n".join(lines) + "\n")
    assert analyzer.main([str(log), "--json"]) == 1
    data = json.loads(capsys.readouterr().out)
    assert data["findings"][0]["type"] == "brute_force"
    assert data["events"] == 6
