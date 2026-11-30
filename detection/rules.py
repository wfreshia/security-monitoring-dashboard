"""
Detection engine: turns a DataFrame of parsed events into a list of Alerts.

Every rule is a pure function: DataFrame in, list[Alert] out. No I/O, no
global state, so each rule is trivial to unit test and to tune via
config/detection_rules.py.

Rules
  R1  brute_force_ip         many failures from one IP in a short window
  R2  account_targeting      many failures against one account (any IPs)
  R3  success_after_failure  successful login right after repeated failures
  R4a multi_account_ip       one IP failing against many different accounts
  R4b off_hours_login        successful login during off-hours

Overlap is intentional: one brute-force run can legitimately raise R1 and
R4a together, because the rules answer different questions.
"""
from dataclasses import asdict, dataclass
from datetime import timedelta

import pandas as pd

from config import detection_rules as cfg
from config.settings import SEVERITY_ORDER

MAX_EVIDENCE_LINES = 10  # raw log lines attached to each alert

ALERT_COLUMNS = [
    "rule_id", "rule_name", "severity", "source_ip", "username",
    "first_seen", "last_seen", "event_count", "description",
    "recommendation", "evidence",
]


@dataclass(frozen=True)
class Alert:
    """One detection finding."""
    rule_id: str
    rule_name: str
    severity: str                 # Critical | High | Medium | Low
    source_ip: str | None
    username: str | None
    first_seen: pd.Timestamp
    last_seen: pd.Timestamp
    event_count: int
    description: str
    recommendation: str
    evidence: tuple[str, ...] = ()


# --- helpers ---------------------------------------------------------------

def _find_episodes(times: list, threshold: int, window: timedelta) -> list[tuple[int, int]]:
    """
    Sliding-window detector over a sorted list of timestamps.

    Returns (start, end) index ranges (inclusive). A range is an "episode":
    a run of events in which every window of length `window` ending at some
    event contains at least `threshold` events. Overlapping windows are merged,
    so a long attack produces ONE alert, not one per event.
    """
    episodes: list[tuple[int, int]] = []
    start = 0
    for end in range(len(times)):
        while times[end] - times[start] > window:
            start += 1
        if end - start + 1 >= threshold:
            if episodes and start <= episodes[-1][1]:
                episodes[-1] = (episodes[-1][0], end)   # extend current episode
            else:
                episodes.append((start, end))
    return episodes


def _evidence(rows: pd.DataFrame) -> tuple[str, ...]:
    return tuple(rows["raw_line"].head(MAX_EVIDENCE_LINES))


def _failures(events: pd.DataFrame) -> pd.DataFrame:
    return events[events["status"] == "failure"].sort_values("timestamp", kind="stable")


def _minutes(n: int) -> timedelta:
    return timedelta(minutes=n)


# --- rules -----------------------------------------------------------------

def detect_brute_force_ip(events: pd.DataFrame) -> list[Alert]:
    """R1: >= N failed logins from one IP inside the window."""
    alerts = []
    window = _minutes(cfg.BRUTE_FORCE_IP_WINDOW_MINUTES)
    for ip, group in _failures(events).groupby("source_ip"):
        group = group.reset_index(drop=True)
        for start, end in _find_episodes(list(group["timestamp"]), cfg.BRUTE_FORCE_IP_THRESHOLD, window):
            rows = group.iloc[start:end + 1]
            count = len(rows)
            users = rows["username"].nunique()
            severity = "Critical" if count >= cfg.BRUTE_FORCE_CRITICAL_COUNT else "High"
            alerts.append(Alert(
                rule_id="R1", rule_name="Brute-force login attempts", severity=severity,
                source_ip=ip, username=None,
                first_seen=rows["timestamp"].iloc[0], last_seen=rows["timestamp"].iloc[-1],
                event_count=count,
                description=(f"{count} failed logins from {ip} against {users} account(s) "
                             f"within a {cfg.BRUTE_FORCE_IP_WINDOW_MINUTES}-minute window."),
                recommendation="Block or rate-limit the source IP and review whether any login from it succeeded.",
                evidence=_evidence(rows),
            ))
    return alerts


def detect_account_targeting(events: pd.DataFrame) -> list[Alert]:
    """R2: >= N failed logins against one account inside the window, from any IPs."""
    alerts = []
    window = _minutes(cfg.ACCOUNT_ATTACK_WINDOW_MINUTES)
    for user, group in _failures(events).groupby("username"):
        group = group.reset_index(drop=True)
        for start, end in _find_episodes(list(group["timestamp"]), cfg.ACCOUNT_ATTACK_THRESHOLD, window):
            rows = group.iloc[start:end + 1]
            count, ips = len(rows), rows["source_ip"].nunique()
            severity = "High" if ips >= cfg.ACCOUNT_ATTACK_HIGH_DISTINCT_IPS else "Medium"
            alerts.append(Alert(
                rule_id="R2", rule_name="Account under attack", severity=severity,
                source_ip=None, username=user,
                first_seen=rows["timestamp"].iloc[0], last_seen=rows["timestamp"].iloc[-1],
                event_count=count,
                description=(f"{count} failed logins against '{user}' from {ips} distinct IP(s) "
                             f"within a {cfg.ACCOUNT_ATTACK_WINDOW_MINUTES}-minute window."),
                recommendation="Verify the account's recent activity, consider a lockout or forced password reset, and enable MFA.",
                evidence=_evidence(rows),
            ))
    return alerts


def detect_success_after_failures(events: pd.DataFrame) -> list[Alert]:
    """
    R3: a successful login preceded by >= N failures for the same account
    from the same IP within the window. Strongest sign of a guessed password,
    so it is Critical. Requiring the same IP avoids flagging a user who
    mistyped on one device and then logged in from another.
    """
    alerts = []
    window = _minutes(cfg.SUCCESS_AFTER_FAILURE_WINDOW_MINUTES)
    failures = _failures(events)
    successes = events[events["status"] == "success"].sort_values("timestamp", kind="stable")
    for _, success in successes.iterrows():
        prior = failures[
            (failures["username"] == success["username"])
            & (failures["source_ip"] == success["source_ip"])
            & (failures["timestamp"] <= success["timestamp"])
            & (failures["timestamp"] >= success["timestamp"] - window)
        ]
        if len(prior) >= cfg.SUCCESS_AFTER_FAILURE_THRESHOLD:
            alerts.append(Alert(
                rule_id="R3", rule_name="Success after repeated failures", severity="Critical",
                source_ip=success["source_ip"], username=success["username"],
                first_seen=prior["timestamp"].iloc[0], last_seen=success["timestamp"],
                event_count=len(prior) + 1,
                description=(f"'{success['username']}' logged in from {success['source_ip']} after "
                             f"{len(prior)} failed attempts within {cfg.SUCCESS_AFTER_FAILURE_WINDOW_MINUTES} minutes. "
                             "The account may be compromised."),
                recommendation="Treat as a likely compromise: reset credentials, terminate active sessions, and review post-login activity.",
                evidence=_evidence(pd.concat([prior, success.to_frame().T])),
            ))
    return alerts


def detect_multi_account_ip(events: pd.DataFrame) -> list[Alert]:
    """R4a: one IP failing against >= N distinct usernames inside the window (password spraying)."""
    alerts = []
    window = _minutes(cfg.MULTI_ACCOUNT_IP_WINDOW_MINUTES)
    for ip, group in _failures(events).groupby("source_ip"):
        group = group.reset_index(drop=True)
        times = list(group["timestamp"])
        flagged: list[tuple[int, int]] = []
        start = 0
        for end in range(len(times)):
            while times[end] - times[start] > window:
                start += 1
            if group["username"].iloc[start:end + 1].nunique() >= cfg.MULTI_ACCOUNT_IP_THRESHOLD:
                if flagged and start <= flagged[-1][1]:
                    flagged[-1] = (flagged[-1][0], end)
                else:
                    flagged.append((start, end))
        for s, e in flagged:
            rows = group.iloc[s:e + 1]
            users = rows["username"].nunique()
            alerts.append(Alert(
                rule_id="R4a", rule_name="Multiple accounts from one IP", severity="High",
                source_ip=ip, username=None,
                first_seen=rows["timestamp"].iloc[0], last_seen=rows["timestamp"].iloc[-1],
                event_count=len(rows),
                description=(f"{ip} failed to log in as {users} different accounts within "
                             f"{cfg.MULTI_ACCOUNT_IP_WINDOW_MINUTES} minutes (possible password spraying)."),
                recommendation="Block the IP and check whether any of the targeted accounts later logged in successfully.",
                evidence=_evidence(rows),
            ))
    return alerts


def detect_off_hours_logins(events: pd.DataFrame) -> list[Alert]:
    """R4b: successful logins in [OFF_HOURS_START, OFF_HOURS_END). Grouped per user/IP/day."""
    alerts = []
    ok = events[events["status"] == "success"].copy()
    hours = ok["timestamp"].dt.hour
    ok = ok[(hours >= cfg.OFF_HOURS_START) & (hours < cfg.OFF_HOURS_END)]
    if ok.empty:
        return alerts
    ok["day"] = ok["timestamp"].dt.date
    for (user, ip, _day), rows in ok.sort_values("timestamp", kind="stable").groupby(
        ["username", "source_ip", "day"]
    ):
        alerts.append(Alert(
            rule_id="R4b", rule_name="Off-hours login", severity="Medium",
            source_ip=ip, username=user,
            first_seen=rows["timestamp"].iloc[0], last_seen=rows["timestamp"].iloc[-1],
            event_count=len(rows),
            description=(f"{len(rows)} successful login(s) by '{user}' from {ip} between "
                         f"{cfg.OFF_HOURS_START:02d}:00 and {cfg.OFF_HOURS_END:02d}:00."),
            recommendation="Confirm with the account owner. Expected for scheduled jobs; suspicious for interactive users.",
            evidence=_evidence(rows),
        ))
    return alerts


ALL_RULES = [
    detect_brute_force_ip,
    detect_account_targeting,
    detect_success_after_failures,
    detect_multi_account_ip,
    detect_off_hours_logins,
]


def run_all_rules(events: pd.DataFrame) -> list[Alert]:
    """Run every rule and return alerts sorted by severity, then time."""
    if events.empty:
        return []
    alerts = [a for rule in ALL_RULES for a in rule(events)]
    return sorted(alerts, key=lambda a: (SEVERITY_ORDER.index(a.severity), a.first_seen))


def alerts_to_dataframe(alerts: list[Alert]) -> pd.DataFrame:
    """Alerts as a DataFrame (empty but well-formed when there are none)."""
    return pd.DataFrame([asdict(a) for a in alerts], columns=ALERT_COLUMNS)
