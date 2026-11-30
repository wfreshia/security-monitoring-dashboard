"""
Generate fictional SSH-style authentication logs.

Every IP address comes from the RFC 5737 documentation ranges
(192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24). These are reserved for
examples and never belong to real machines. All usernames are invented.

Run from the project root:
    python -m data.generate_samples
"""
import random
from datetime import datetime, timedelta
from pathlib import Path

from config.settings import SAMPLE_LOGS_DIR, ensure_directories

SEED = 42
BASE_DATE = datetime(2026, 3, 14)

# Internal employees and their (fictional) workstation addresses.
USER_IPS = {
    "alice": "192.0.2.10",
    "bob": "192.0.2.11",
    "carol": "192.0.2.12",
    "dave": "192.0.2.13",
    "erin": "192.0.2.14",
}

Entry = tuple[datetime, str]  # (timestamp, formatted log line)


def _event(ts, rng, outcome, user, ip, invalid=False) -> Entry:
    """Format one sshd-style log line."""
    pid = rng.randint(1000, 9999)
    port = rng.randint(30000, 65000)
    if outcome == "ok":
        msg = f"Accepted password for {user} from {ip} port {port} ssh2"
    else:
        who = f"invalid user {user}" if invalid else user
        msg = f"Failed password for {who} from {ip} port {port} ssh2"
    return ts, f"{ts:%Y-%m-%d %H:%M:%S} sshd[{pid}]: {msg}"


def normal_activity(rng) -> list[Entry]:
    """60 business-hour logins; 4 harmless typos. Should trigger NO rules."""
    users = list(USER_IPS)
    typo_positions = {7, 19, 33, 48}
    entries = []
    for i in range(60):
        user = rng.choice(users)
        ts = BASE_DATE + timedelta(
            hours=8, minutes=rng.randint(0, 600), seconds=rng.randint(0, 59)
        )
        outcome = "fail" if i in typo_positions else "ok"
        entries.append(_event(ts, rng, outcome, user, USER_IPS[user]))
    return entries


def brute_force_attack(rng) -> list[Entry]:
    """Rule 1: one IP, 14 failures in ~3 minutes, guessing common admin names."""
    start = BASE_DATE + timedelta(hours=3, minutes=12)
    targets = [("admin", False), ("root", False), ("admin", False),
               ("test", True), ("oracle", True)]  # True = nonexistent account
    entries = []
    for i in range(14):
        user, invalid = targets[i % len(targets)]
        ts = start + timedelta(seconds=i * 12)
        entries.append(_event(ts, rng, "fail", user, "203.0.113.45", invalid))
    return entries


def account_targeting(rng) -> list[Entry]:
    """Rule 2: one account, 10 failures spread across 5 IPs (2 each).
    No single IP is noisy enough for Rule 1, which is what makes it interesting."""
    start = BASE_DATE + timedelta(hours=14)
    ips = [f"198.51.100.{n}" for n in range(10, 15)]
    entries = []
    for i in range(10):
        ts = start + timedelta(minutes=i * 2)
        entries.append(_event(ts, rng, "fail", "dbadmin", ips[i % 5]))
    return entries


def success_after_failures(rng) -> list[Entry]:
    """Rule 3: 4 failures against jsmith, then a successful login (likely compromise)."""
    start = BASE_DATE + timedelta(hours=10, minutes=20)
    ip = "198.51.100.77"
    entries = [_event(start + timedelta(seconds=i * 20), rng, "fail", "jsmith", ip)
               for i in range(4)]
    entries.append(_event(start + timedelta(seconds=110), rng, "ok", "jsmith", ip))
    return entries


def multi_account_ip(rng) -> list[Entry]:
    """Rule 4a: password spraying. One IP tries 6 different accounts, once each."""
    start = BASE_DATE + timedelta(hours=16)
    users = ["alice", "bob", "carol", "dave", "erin", "svc_backup"]
    return [_event(start + timedelta(minutes=i * 3), rng, "fail", u, "203.0.113.99")
            for i, u in enumerate(users)]


def off_hours_logins(rng) -> list[Entry]:
    """Rule 4b: successful logins between 00:00 and 05:00."""
    schedule = [
        (timedelta(hours=2, minutes=14), "svc_backup", "192.0.2.200"),
        (timedelta(hours=2, minutes=47), "svc_backup", "192.0.2.200"),
        (timedelta(hours=3, minutes=31), "svc_backup", "192.0.2.200"),
        (timedelta(hours=4, minutes=5), "dave", "192.0.2.13"),
    ]
    return [_event(BASE_DATE + offset, rng, "ok", user, ip)
            for offset, user, ip in schedule]


SCENARIOS = {
    "normal_activity": normal_activity,
    "brute_force": brute_force_attack,
    "account_targeting": account_targeting,
    "success_after_failures": success_after_failures,
    "password_spraying": multi_account_ip,
    "off_hours_logins": off_hours_logins,
}

# Deliberately broken lines, used to prove the parser fails gracefully.
MALFORMED_SAMPLE = """\
2026-03-14 09:00:01 sshd[2001]: Accepted password for alice from 192.0.2.10 port 40001 ssh2
this line is complete garbage
2026-03-14 09:05:12 sshd[2002]: Failed password for bob from 999.999.1.1 port 40002 ssh2
2026-13-45 09:06:00 sshd[2003]: Failed password for carol from 192.0.2.11 port 40003 ssh2
2026-03-14 09:07:30 sshd[2004]: Failed password for dave from 192.0.2.12 port 99999 ssh2
2026-03-14 09:08:00 sshd[2005]: Failed password for
2026-03-14 09:09:15 sshd[2006]: Failed password for erin from 192.0.2.13 port 40006 ssh2
"""


MALFORMED_CSV_SAMPLE = """\
timestamp,ip_address,username,event_type
2026-03-14 09:00:01,192.0.2.10,alice,LOGIN_SUCCESS
2026-03-14 09:05:12,999.999.1.1,bob,LOGIN_FAILED
2026-13-45 09:06:00,192.0.2.11,carol,LOGIN_FAILED
2026-03-14 09:07:30,192.0.2.12,dave,LOGIN_LOCKED
2026-03-14 09:08:00,192.0.2.13,erin
2026-03-14 09:08:30,192.0.2.14,bad user!,LOGIN_FAILED
2026-03-14 09:09:15,192.0.2.13,erin,LOGIN_FAILED
"""


def _csv_rows(entries: list[Entry]) -> list[str]:
    """Convert sshd-style sample lines to the structured CSV format (same events)."""
    from parsing.log_parser import parse_line   # local import: only the CSV samples need it
    rows = ["timestamp,ip_address,username,event_type"]
    for _, line in entries:
        e = parse_line(line)
        kind = "LOGIN_SUCCESS" if e.status == "success" else "LOGIN_FAILED"
        rows.append(f"{e.timestamp:%Y-%m-%d %H:%M:%S},{e.source_ip},{e.username},{kind}")
    return rows


def _write(path: Path, lines: list[str]) -> None:
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> None:
    ensure_directories()
    rng = random.Random(SEED)  # own generator => reproducible output
    combined: list[Entry] = []

    for name, build in SCENARIOS.items():
        entries = sorted(build(rng))
        _write(SAMPLE_LOGS_DIR / f"{name}.log", [line for _, line in entries])
        combined.extend(entries)
        print(f"  {name}.log: {len(entries)} events")

    combined.sort()
    _write(SAMPLE_LOGS_DIR / "all_scenarios.log", [line for _, line in combined])
    print(f"  all_scenarios.log: {len(combined)} events")

    _write(SAMPLE_LOGS_DIR / "all_scenarios.csv", _csv_rows(combined))
    print(f"  all_scenarios.csv: {len(combined)} events (CSV format)")
    (SAMPLE_LOGS_DIR / "malformed_sample.csv").write_text(MALFORMED_CSV_SAMPLE, encoding="utf-8")
    print("  malformed_sample.csv: 7 rows (5 intentionally broken)")

    (SAMPLE_LOGS_DIR / "malformed_sample.log").write_text(MALFORMED_SAMPLE, encoding="utf-8")
    print("  malformed_sample.log: 7 lines (5 intentionally broken)")


if __name__ == "__main__":
    main()
