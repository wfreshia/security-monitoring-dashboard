"""
Detection engine: runs every rule over a set of events and collects the alerts.

Run a demo from the project root:
    python -m detection.engine                                  (all scenarios)
    python -m detection.engine data/sample_logs/brute_force.log (one file)
"""
import sys
from dataclasses import dataclass, field
from pathlib import Path

import pandas as pd

from detection.models import Alert, Severity
from detection.rules import (
    detect_account_attack,
    detect_brute_force_by_ip,
    detect_multi_account_ip,
    detect_off_hours_logins,
    detect_success_after_failures,
)

# Registry of rules: adding a new rule means writing one function and one line here.
RULES = [
    ("brute_force_by_ip", detect_brute_force_by_ip),
    ("account_attack", detect_account_attack),
    ("success_after_failures", detect_success_after_failures),
    ("multi_account_ip", detect_multi_account_ip),
    ("off_hours_logins", detect_off_hours_logins),
]

REQUIRED_COLUMNS = {"timestamp", "source_ip", "username", "event_type", "status"}

ALERT_COLUMNS = [
    "alert_id", "category", "source_ip", "username", "timestamp", "severity",
    "description", "recommended_action", "event_count", "status", "analyst_notes",
]


@dataclass
class DetectionResult:
    alerts: list[Alert] = field(default_factory=list)
    rule_counts: dict[str, int] = field(default_factory=dict)  # alerts per rule
    events_analyzed: int = 0

    def severity_counts(self) -> dict[str, int]:
        counts = {s.value: 0 for s in Severity}
        for alert in self.alerts:
            counts[alert.severity.value] += 1
        return counts

    def to_dataframe(self) -> pd.DataFrame:
        return pd.DataFrame([a.to_dict() for a in self.alerts], columns=ALERT_COLUMNS)


def _prepare(events: pd.DataFrame) -> pd.DataFrame:
    """Validate columns, normalise timestamps, and sort chronologically."""
    missing = REQUIRED_COLUMNS - set(events.columns)
    if missing:
        raise ValueError(f"Events DataFrame is missing columns: {sorted(missing)}")
    df = events.copy()
    df["timestamp"] = pd.to_datetime(df["timestamp"], errors="coerce")
    df = df.dropna(subset=["timestamp"])
    return df.sort_values("timestamp").reset_index(drop=True)


def run_detection(events: pd.DataFrame) -> DetectionResult:
    """Run all rules. Alerts come back sorted most-severe first, then by time."""
    df = _prepare(events)
    if df.empty:
        return DetectionResult(rule_counts={name: 0 for name, _ in RULES})

    unique: dict[str, Alert] = {}   # keyed by alert_id => duplicates collapse
    rule_counts: dict[str, int] = {}
    for name, rule in RULES:
        found = rule(df)
        rule_counts[name] = len(found)
        for alert in found:
            unique.setdefault(alert.alert_id, alert)

    alerts = sorted(unique.values(), key=lambda a: (a.severity.rank, a.timestamp))
    return DetectionResult(alerts=alerts, rule_counts=rule_counts, events_analyzed=len(df))


def _demo(path: Path) -> None:
    from parsing.log_parser import parse_text

    parsed = parse_text(path.read_text(encoding="utf-8"))
    result = run_detection(parsed.to_dataframe())

    print(f"\nFile: {path.name}")
    print(f"Events analyzed: {result.events_analyzed}   Alerts: {len(result.alerts)}")
    print("Alerts per rule:", result.rule_counts)
    print("By severity:   ", result.severity_counts())
    for a in result.alerts:
        print(f"\n[{a.severity.value.upper():8}] {a.alert_id}  {a.category}")
        print(f"   ip={a.source_ip}  user={a.username}  at={a.timestamp:%Y-%m-%d %H:%M:%S}")
        print(f"   {a.description}")
        print(f"   Action: {a.recommended_action}")


if __name__ == "__main__":
    target = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("data/sample_logs/all_scenarios.log")
    _demo(target)
