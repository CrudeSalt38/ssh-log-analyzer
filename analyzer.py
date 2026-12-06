"""ssh-log-analyzer: detect brute-force and suspicious logins in an sshd auth log.

Detections
  brute_force      >= --threshold failed logins from one IP inside --window minutes
  user_enum        one IP tried >= --users distinct usernames
  success_after_failures
                   a successful login from an IP that had >= --threshold failures
                   in the window before it (possible compromised account)

Supports classic syslog timestamps ("Dec  7 01:02:03") and ISO 8601 in both
forms ("2026-12-07T01:02:03.123456+05:30" from rsyslog and
"2026-12-07T01:02:03+0530" from `journalctl -o short-iso`), and both the
`sshd[pid]` and OpenSSH 9.8+ `sshd-session[pid]` process names.
Reads only; never changes the system.
"""
import argparse
import ipaddress
import json
import re
import sys
from collections import defaultdict
from datetime import datetime, timedelta

SYSLOG_TS = re.compile(r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s\d{2}:\d{2}:\d{2})\s")
ISO_TS = re.compile(r"^(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.\d+)?(?:[+-]\d{2}:?\d{2}|Z)?\s")

FAILED = re.compile(
    r"sshd(?:-session)?\[\d+\]: Failed (?:password|publickey) for (?:invalid user )?(?P<user>\S+) "
    r"from (?P<ip>[0-9a-fA-F:.]+) port \d+")
INVALID = re.compile(
    r"sshd(?:-session)?\[\d+\]: Invalid user (?P<user>\S*) from (?P<ip>[0-9a-fA-F:.]+)")
ACCEPTED = re.compile(
    r"sshd(?:-session)?\[\d+\]: Accepted (?P<method>\S+) for (?P<user>\S+) "
    r"from (?P<ip>[0-9a-fA-F:.]+) port \d+")


def parse_timestamp(line, year):
    """Return a datetime for the line, or None if no timestamp is found."""
    m = ISO_TS.match(line)
    if m:
        return datetime.strptime(m.group("ts"), "%Y-%m-%dT%H:%M:%S")
    m = SYSLOG_TS.match(line)
    if m:
        text = " ".join(m.group("ts").split())
        return datetime.strptime(f"{year} {text}", "%Y %b %d %H:%M:%S")
    return None


def valid_ip(text):
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return False


def parse_events(lines, year):
    """Yield (timestamp, kind, user, ip) for failed / accepted logins."""
    for line in lines:
        ts = parse_timestamp(line, year)
        if ts is None:
            continue
        for regex, kind in ((FAILED, "failed"), (ACCEPTED, "accepted")):
            m = regex.search(line)
            if m and valid_ip(m.group("ip")):
                yield ts, kind, m.group("user"), m.group("ip")
                break


def max_in_window(times, window):
    """Largest number of timestamps inside any sliding window (times sorted)."""
    best, start = 0, 0
    for end, t in enumerate(times):
        while t - times[start] > window:
            start += 1
        best = max(best, end - start + 1)
    return best


def analyze(events, threshold=5, window_minutes=10, users=4):
    window = timedelta(minutes=window_minutes)
    fails = defaultdict(list)
    fail_users = defaultdict(set)
    accepted = []
    for ts, kind, user, ip in sorted(events, key=lambda e: e[0]):
        if kind == "failed":
            fails[ip].append(ts)
            fail_users[ip].add(user)
        else:
            accepted.append((ts, user, ip))

    findings = []
    for ip, times in fails.items():
        peak = max_in_window(times, window)
        if peak >= threshold:
            findings.append({"type": "brute_force", "ip": ip, "failures": len(times),
                             "peak_in_window": peak, "first": times[0].isoformat(),
                             "last": times[-1].isoformat()})
        if len(fail_users[ip]) >= users:
            findings.append({"type": "user_enum", "ip": ip,
                             "distinct_users": len(fail_users[ip]),
                             "users": sorted(fail_users[ip])})
    for ts, user, ip in accepted:
        recent = [t for t in fails.get(ip, []) if timedelta(0) <= ts - t <= window]
        if len(recent) >= threshold:
            findings.append({"type": "success_after_failures", "ip": ip, "user": user,
                             "failures_before": len(recent), "login_at": ts.isoformat()})
    order = {"success_after_failures": 0, "brute_force": 1, "user_enum": 2}
    findings.sort(key=lambda f: (order[f["type"]], f["ip"]))
    return findings


def blocklist(findings):
    """iptables commands for offending IPs (printed only, never executed)."""
    ips = sorted({f["ip"] for f in findings if f["type"] in ("brute_force", "success_after_failures")})
    cmds = []
    for ip in ips:
        tool = "ip6tables" if ":" in ip else "iptables"
        cmds.append(f"{tool} -I INPUT -s {ip} -p tcp --dport 22 -j DROP")
    return cmds


def render_text(findings):
    if not findings:
        return "No suspicious activity found."
    out = []
    for f in findings:
        if f["type"] == "success_after_failures":
            out.append(f"[HIGH] {f['ip']} logged in as '{f['user']}' at {f['login_at']} "
                       f"after {f['failures_before']} failures - check this account")
        elif f["type"] == "brute_force":
            out.append(f"[MED ] {f['ip']} brute force: {f['failures']} failures "
                       f"({f['peak_in_window']} in one window), {f['first']} to {f['last']}")
        else:
            out.append(f"[MED ] {f['ip']} tried {f['distinct_users']} usernames: "
                       f"{', '.join(f['users'][:6])}")
    return "\n".join(out)


def build_parser():
    p = argparse.ArgumentParser(description="Detect SSH brute force from an auth log")
    p.add_argument("logfile", help="path to auth.log (or '-' for stdin)")
    p.add_argument("--threshold", type=int, default=5, help="failures that count as brute force")
    p.add_argument("--window", type=int, default=10, help="window in minutes")
    p.add_argument("--users", type=int, default=4, help="distinct usernames that count as enumeration")
    p.add_argument("--year", type=int, default=datetime.now().year, help="year for syslog timestamps")
    p.add_argument("--json", action="store_true", help="output JSON")
    p.add_argument("--blocklist", action="store_true", help="also print iptables commands")
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    if args.threshold < 1 or args.window < 1 or args.users < 1:
        print("error: --threshold, --window and --users must be >= 1", file=sys.stderr)
        return 2
    try:
        handle = sys.stdin if args.logfile == "-" else open(args.logfile, encoding="utf-8", errors="replace")
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    with handle:
        events = list(parse_events(handle, args.year))
    findings = analyze(events, args.threshold, args.window, args.users)
    if args.json:
        print(json.dumps({"events": len(events), "findings": findings}, indent=2))
    else:
        print(f"Parsed {len(events)} login events")
        print(render_text(findings))
    if args.blocklist:
        print("\n# review before running:")
        print("\n".join(blocklist(findings)) or "# nothing to block")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
