# ssh-log-analyzer

A small, read-only Python tool that scans an sshd `auth.log` and reports SSH attacks. It uses only the standard library.

## What it detects
| Finding | Rule | Priority |
|---|---|---|
| `success_after_failures` | A successful login from an IP that had at least `--threshold` failures in the previous `--window` minutes (possible compromised account) | HIGH |
| `brute_force` | At least `--threshold` failed logins from one IP inside any sliding `--window` minute window | MEDIUM |
| `user_enum` | One IP tried at least `--users` different usernames | MEDIUM |

Handles IPv4 and IPv6, `Failed password` / `Failed publickey` / `invalid user` lines, and both classic syslog and ISO 8601 timestamps.

## Use
```bash
python analyzer.py /var/log/auth.log                       # human readable
python analyzer.py /var/log/auth.log --json                # for scripts and SIEMs
python analyzer.py sample_auth.log --year 2026 --blocklist # also print iptables commands
zcat /var/log/auth.log.2.gz | python analyzer.py -         # read from stdin
```
Exit code: `0` nothing found, `1` findings, `2` bad arguments or unreadable file, so it can run from cron or a CI job and alert on non-zero.

`--blocklist` only **prints** `iptables`/`ip6tables` commands for you to review. The tool never changes the firewall.

## Example (sample_auth.log)
```
[HIGH] 192.0.2.44 logged in as 'bob' at 2026-12-07T01:08:00 after 5 failures - check this account
[MED ] 192.0.2.44 brute force: 5 failures (5 in one window) ...
[MED ] 203.0.113.9 brute force: 6 failures (6 in one window) ...
[MED ] 198.51.100.7 tried 4 usernames: admin, oracle, test, ubuntu
```
(The IPs are documentation ranges, and the log is hand-written test data, not real traffic.)

## Tests
```bash
pip install -r requirements-dev.txt
pytest -q      # 19 tests: parsing, thresholds, windows, IPv6, CLI, end to end
flake8 .
```
CI runs both on Python 3.10 and 3.12.

## Limitations
Works per log file (no state between runs). Looks at sshd only. Thresholds are simple counters; they are not a replacement for fail2ban or a SIEM.
