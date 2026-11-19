"""
Detection rules.

Each rule is a function:   events DataFrame  ->  list[Alert]

Rules never touch the database or the UI, so they can be tested with a tiny
hand-made DataFrame. Thresholds come from config/detection_rules.py but can
be overridden through keyword arguments (handy in tests).

Expected DataFrame columns: timestamp (datetime), source_ip, username,
event_type, status ("success" | "failure"), raw_line.
"""
from datetime import datetime, timedelta

import pandas as pd

from config import detection_rules as cfg
from detection.models import Alert, Category, Severity, create_alert


# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------
def find_bursts(timestamps: list, threshold: int, window: timedelta) -> list[tuple[int, int]]:
    """
    Sliding-window burst finder.

    `timestamps` must be sorted. Returns (start_index, end_index) pairs,
    inclusive, for every burst: a start event followed by at least
    `threshold` events (itself included) within `window`.

    Two pointers walk the list: `i` marks the window start, `j` the window end.
    Once a burst is found we extend it while the attack keeps going (each next
    event within `window` of the previous one), then resume after it. That way
    one sustained attack produces ONE alert, not hundreds.
    """
    bursts = []
    n = len(timestamps)
    i = 0
    while i < n:
        j = i
        while j + 1 < n and timestamps[j + 1] - timestamps[i] <= window:
            j += 1
        if j - i + 1 >= threshold:
            while j + 1 < n and timestamps[j + 1] - timestamps[j] <= window:
                j += 1
            bursts.append((i, j))
            i = j + 1
        else:
            i += 1
    return bursts


def _summarize(values) -> str:
    """The value itself if all identical, otherwise 'multiple (N)'."""
    unique = sorted({str(v) for v in values})
    return unique[0] if len(unique) == 1 else f"multiple ({len(unique)})"


def _preview(values, limit: int = 5) -> str:
    """Comma-separated unique values, truncated: 'a, b, c (+2 more)'."""
    unique = sorted({str(v) for v in values})
    text = ", ".join(unique[:limit])
    extra = len(unique) - limit
    return f"{text} (+{extra} more)" if extra > 0 else text


def _duration(delta: timedelta) -> str:
    seconds = int(delta.total_seconds())
    minutes, secs = divmod(seconds, 60)
    return f"{minutes}m {secs:02d}s" if minutes else f"{secs}s"


def _py(ts) -> datetime:
    """pandas Timestamp -> plain datetime."""
    return ts.to_pydatetime()


# --------------------------------------------------------------------------
# Rule 1: brute force from a single IP
# --------------------------------------------------------------------------
def detect_brute_force_by_ip(
    events: pd.DataFrame,
    threshold: int = cfg.BRUTE_FORCE_IP_THRESHOLD,
    window_minutes: int = cfg.BRUTE_FORCE_IP_WINDOW_MINUTES,
) -> list[Alert]:
    window = timedelta(minutes=window_minutes)
    failures = events[events["status"] == "failure"]
    alerts = []

    for ip, group in failures.groupby("source_ip"):
        group = group.sort_values("timestamp").reset_index(drop=True)
        for start, end in find_bursts(group["timestamp"].tolist(), threshold, window):
            burst = group.iloc[start:end + 1]
            count = len(burst)
            users = burst["username"].tolist()
            span = burst["timestamp"].iloc[-1] - burst["timestamp"].iloc[0]
            invalid = int((burst["event_type"] == "login_failed_invalid_user").sum())

            description = (
                f"{count} failed logins from {ip} within {_duration(span)}, "
                f"targeting {len(set(users))} account(s): {_preview(users)}."
            )
            if invalid:
                description += f" {invalid} attempt(s) used nonexistent usernames."

            alerts.append(create_alert(
                category=Category.BRUTE_FORCE_IP,
                source_ip=str(ip),
                username=_summarize(users),
                timestamp=_py(burst["timestamp"].iloc[0]),
                severity=(Severity.HIGH if count >= cfg.HIGH_SEVERITY_FAILURE_COUNT
                          else Severity.MEDIUM),
                description=description,
                recommended_action=(
                    "Block or rate-limit the source IP at the firewall, enable account "
                    "lockout, and check whether any login from this IP succeeded."
                ),
                event_count=count,
            ))
    return alerts


# --------------------------------------------------------------------------
# Rule 2: many failures against one account
# --------------------------------------------------------------------------
def detect_account_attack(
    events: pd.DataFrame,
    threshold: int = cfg.ACCOUNT_ATTACK_THRESHOLD,
    window_minutes: int = cfg.ACCOUNT_ATTACK_WINDOW_MINUTES,
) -> list[Alert]:
    window = timedelta(minutes=window_minutes)
    failures = events[events["status"] == "failure"]
    alerts = []

    for user, group in failures.groupby("username"):
        group = group.sort_values("timestamp").reset_index(drop=True)
        for start, end in find_bursts(group["timestamp"].tolist(), threshold, window):
            burst = group.iloc[start:end + 1]
            count = len(burst)
            ips = burst["source_ip"].tolist()
            n_ips = len(set(ips))
            span = burst["timestamp"].iloc[-1] - burst["timestamp"].iloc[0]

            description = (
                f"{count} failed logins against account '{user}' within "
                f"{_duration(span)}, from {n_ips} source IP(s): {_preview(ips)}."
            )
            if n_ips > 1:
                description += " Attempts spread across IPs can evade per-IP rules."

            alerts.append(create_alert(
                category=Category.ACCOUNT_ATTACK,
                source_ip=_summarize(ips),
                username=str(user),
                timestamp=_py(burst["timestamp"].iloc[0]),
                severity=(Severity.HIGH if count >= cfg.HIGH_SEVERITY_FAILURE_COUNT
                          else Severity.MEDIUM),
                description=description,
                recommended_action=(
                    "Lock or force a password reset on the account, require MFA, "
                    "and review the source IPs for further activity."
                ),
                event_count=count,
            ))
    return alerts


# --------------------------------------------------------------------------
# Rule 3: success after repeated failures
# --------------------------------------------------------------------------
def detect_success_after_failures(
    events: pd.DataFrame,
    threshold: int = cfg.SUCCESS_AFTER_FAILURE_THRESHOLD,
    window_minutes: int = cfg.SUCCESS_AFTER_FAILURE_WINDOW_MINUTES,
) -> list[Alert]:
    """
    For each successful login, look back `window_minutes` for failures from
    the same IP OR against the same account. Enough of them => the attacker
    probably guessed correctly. This is the highest-risk pattern.
    """
    window = timedelta(minutes=window_minutes)
    ordered = events.sort_values("timestamp").reset_index(drop=True)
    failures = ordered[ordered["status"] == "failure"].reset_index(drop=True)
    successes = ordered[ordered["status"] == "success"]
    alerts = []
    last_alert: dict[tuple[str, str], pd.Timestamp] = {}

    for row in successes.itertuples(index=False):
        t = row.timestamp
        # failures is sorted by time, so binary search finds the look-back
        # slice instantly instead of scanning every failure for every success.
        lo = failures["timestamp"].searchsorted(t - window, side="left")
        hi = failures["timestamp"].searchsorted(t, side="right")
        recent = failures.iloc[lo:hi]

        same_ip = recent["source_ip"] == row.source_ip
        same_user = recent["username"] == row.username
        related = recent[same_ip | same_user]
        if len(related) < threshold:
            continue

        # One alert per (ip, user) per window, not one per successful login.
        key = (row.source_ip, row.username)
        if key in last_alert and t - last_alert[key] <= window:
            continue
        last_alert[key] = t

        alerts.append(create_alert(
            category=Category.SUCCESS_AFTER_FAILURES,
            source_ip=row.source_ip,
            username=row.username,
            timestamp=_py(t),
            severity=Severity.CRITICAL,
            description=(
                f"Successful login for '{row.username}' from {row.source_ip} followed "
                f"{len(related)} failed attempts in the preceding {window_minutes} minutes "
                f"({int(same_ip.sum())} from the same IP, {int(same_user.sum())} against "
                f"the same account). The account may be compromised."
            ),
            recommended_action=(
                "Treat the account as compromised: terminate active sessions, force a "
                "password reset, enable MFA, and review all activity after this login."
            ),
            event_count=len(related) + 1,
        ))
    return alerts


# --------------------------------------------------------------------------
# Rule 4a: one IP touching many accounts (password spraying)
# --------------------------------------------------------------------------
def detect_multi_account_ip(
    events: pd.DataFrame,
    threshold: int = cfg.MULTI_ACCOUNT_IP_THRESHOLD,
    window_minutes: int = cfg.MULTI_ACCOUNT_IP_WINDOW_MINUTES,
) -> list[Alert]:
    """
    Password spraying: instead of many passwords against one account (which
    triggers lockouts), the attacker tries one or two common passwords against
    MANY accounts. Each account sees only one failure, so per-account rules
    stay silent; the pattern is only visible from the IP's point of view.
    """
    window = timedelta(minutes=window_minutes)
    alerts = []

    for ip, group in events.groupby("source_ip"):
        group = group.sort_values("timestamp").reset_index(drop=True)
        times = group["timestamp"].tolist()
        users = group["username"].tolist()
        n = len(times)
        i = 0
        while i < n:
            j = i
            while j + 1 < n and times[j + 1] - times[i] <= window:
                j += 1
            distinct = set(users[i:j + 1])
            if len(distinct) >= threshold:
                failed = int((group["status"].iloc[i:j + 1] == "failure").sum())
                alerts.append(create_alert(
                    category=Category.PASSWORD_SPRAYING,
                    source_ip=str(ip),
                    username=f"multiple ({len(distinct)})",
                    timestamp=_py(times[i]),
                    severity=(Severity.HIGH if len(distinct) >= cfg.HIGH_SEVERITY_ACCOUNT_COUNT
                              else Severity.MEDIUM),
                    description=(
                        f"{ip} attempted {len(distinct)} different accounts within "
                        f"{_duration(times[j] - times[i])} ({failed} failures): "
                        f"{_preview(distinct)}. Consistent with password spraying."
                    ),
                    recommended_action=(
                        "Block the source IP, enforce MFA, check for weak or shared "
                        "passwords, and review whether any of these accounts logged in "
                        "successfully."
                    ),
                    event_count=j - i + 1,
                ))
                i = j + 1
            else:
                i += 1
    return alerts


# --------------------------------------------------------------------------
# Rule 4b: off-hours logins
# --------------------------------------------------------------------------
def detect_off_hours_logins(
    events: pd.DataFrame,
    start_hour: int = cfg.OFF_HOURS_START,
    end_hour: int = cfg.OFF_HOURS_END,
) -> list[Alert]:
    """
    Successful logins between start_hour (inclusive) and end_hour (exclusive).
    Low severity on its own: it is context, not proof. A nightly backup
    service account will trip this legitimately (a false positive), which is
    where a real deployment would add an allow-list.
    """
    successes = events[events["status"] == "success"]
    hours = successes["timestamp"].dt.hour
    off = successes[(hours >= start_hour) & (hours < end_hour)]
    if off.empty:
        return []

    off = off.assign(day=off["timestamp"].dt.normalize())
    alerts = []
    for (user, ip, _day), group in off.groupby(["username", "source_ip", "day"]):
        group = group.sort_values("timestamp")
        count = len(group)
        times = ", ".join(t.strftime("%H:%M") for t in group["timestamp"])
        alerts.append(create_alert(
            category=Category.OFF_HOURS,
            source_ip=str(ip),
            username=str(user),
            timestamp=_py(group["timestamp"].iloc[0]),
            severity=Severity.LOW,
            description=(
                f"{count} successful login(s) for '{user}' from {ip} between "
                f"{start_hour:02d}:00 and {end_hour:02d}:00 (at {times}), outside "
                f"normal working hours."
            ),
            recommended_action=(
                "Confirm with the account owner that this was expected. If it is a "
                "scheduled service account, add it to an allow-list."
            ),
            event_count=count,
        ))
    return alerts
