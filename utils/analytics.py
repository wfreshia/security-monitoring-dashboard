"""
Pure (Streamlit-free) analytics used by the dashboard.

Keeping this logic out of the UI files means it can be unit tested without a
browser, and the pages stay short and declarative.
"""
import hashlib
import io
from dataclasses import dataclass, field
from datetime import timedelta

import pandas as pd

from config.settings import SEVERITY_ORDER
from detection.rules import Alert, alerts_to_dataframe, run_all_rules
from parsing.log_parser import ParseResult, parse_text

SEVERITY_MARKERS = {"Critical": "🔴", "High": "🟠", "Medium": "🟡", "Low": "🟢"}

# Candidate chart bucket sizes, smallest first. We pick the first one that
# keeps the chart under MAX_BUCKETS bars so it is readable at any time span.
_BUCKETS = [
    ("1min", timedelta(minutes=1)), ("5min", timedelta(minutes=5)),
    ("15min", timedelta(minutes=15)), ("30min", timedelta(minutes=30)),
    ("1h", timedelta(hours=1)), ("3h", timedelta(hours=3)),
    ("6h", timedelta(hours=6)), ("1D", timedelta(days=1)),
]
MAX_BUCKETS = 60


@dataclass
class AnalysisResult:
    """Everything the pages need, computed once per loaded log."""
    label: str
    parse: ParseResult
    events: pd.DataFrame
    alerts: list[Alert] = field(default_factory=list)
    content_hash: str = ""          # SHA-256 of the log text; identifies duplicates in the database
    source: str = ""                # "sample" | "upload" | "saved"
    saved_id: int | None = None     # database id, when loaded from storage


def analyze(text: str, label: str, source: str = "") -> AnalysisResult:
    """Parse a log and run every detection rule over it."""
    parse = parse_text(text)
    events = parse.to_dataframe()
    return AnalysisResult(
        label=label, parse=parse, events=events, alerts=run_all_rules(events),
        content_hash=hashlib.sha256(text.encode("utf-8")).hexdigest(), source=source,
    )


def summarize(events: pd.DataFrame, alerts: list[Alert]) -> dict:
    """Headline numbers for the KPI row."""
    total = len(events)
    failures = int((events["status"] == "failure").sum()) if total else 0
    return {
        "total_events": total,
        "failures": failures,
        "successes": total - failures,
        "failure_rate": failures / total if total else 0.0,
        "unique_ips": int(events["source_ip"].nunique()) if total else 0,
        "unique_users": int(events["username"].nunique()) if total else 0,
        "alert_count": len(alerts),
        "urgent_alerts": sum(a.severity in ("Critical", "High") for a in alerts),
    }


def severity_counts(alerts: list[Alert]) -> pd.DataFrame:
    """Alert count per severity, always listing every level (zeros included)."""
    counts = {s: 0 for s in SEVERITY_ORDER}
    for a in alerts:
        counts[a.severity] += 1
    return pd.DataFrame({"severity": SEVERITY_ORDER, "count": [counts[s] for s in SEVERITY_ORDER]})


def rule_counts(alerts: list[Alert]) -> pd.DataFrame:
    """Alert count per rule, most frequent first."""
    if not alerts:
        return pd.DataFrame(columns=["rule", "count"])
    labels = pd.Series([f"{a.rule_id} {a.rule_name}" for a in alerts])
    out = labels.value_counts().rename_axis("rule").reset_index(name="count")
    return out.sort_values(["count", "rule"], ascending=[False, True], kind="stable").reset_index(drop=True)


def top_failing_ips(events: pd.DataFrame, n: int = 10) -> pd.DataFrame:
    """IPs ranked by number of failed logins."""
    cols = ["source_ip", "failures", "distinct_users"]
    failed = events[events["status"] == "failure"]
    if failed.empty:
        return pd.DataFrame(columns=cols)
    grouped = failed.groupby("source_ip").agg(
        failures=("status", "size"), distinct_users=("username", "nunique")
    )
    return (grouped.reset_index()
            .sort_values(["failures", "source_ip"], ascending=[False, True], kind="stable")
            .head(n).reset_index(drop=True))


def events_over_time(events: pd.DataFrame) -> tuple[pd.DataFrame, str]:
    """Events per time bucket and status, plus the bucket label (e.g. '15min')."""
    if events.empty:
        return pd.DataFrame(columns=["time", "status", "count"]), "1min"
    span = events["timestamp"].max() - events["timestamp"].min()
    label, size = next(((l, s) for l, s in _BUCKETS if span / s <= MAX_BUCKETS), _BUCKETS[-1])
    bucketed = events.assign(time=events["timestamp"].dt.floor(label))
    out = bucketed.groupby(["time", "status"]).size().reset_index(name="count")
    return out, label


def filter_alerts(alerts: list[Alert], severities=None, rule_ids=None, query: str = "") -> list[Alert]:
    """Filter alerts by severity, rule, and a free-text match on IP / user / description."""
    q = (query or "").strip().lower()
    result = []
    for a in alerts:
        if severities is not None and a.severity not in severities:
            continue
        if rule_ids is not None and a.rule_id not in rule_ids:
            continue
        if q and q not in f"{a.source_ip or ''} {a.username or ''} {a.description}".lower():
            continue
        result.append(a)
    return result


def alerts_for_display(alerts: list[Alert]) -> pd.DataFrame:
    """Compact, human-readable alert table (no evidence column)."""
    rows = [{
        "Severity": f"{SEVERITY_MARKERS[a.severity]} {a.severity}",
        "Rule": f"{a.rule_id} {a.rule_name}",
        "Source IP": a.source_ip or "—",
        "Username": a.username or "—",
        "First seen": a.first_seen,
        "Last seen": a.last_seen,
        "Events": a.event_count,
    } for a in alerts]
    return pd.DataFrame(rows, columns=["Severity", "Rule", "Source IP", "Username",
                                       "First seen", "Last seen", "Events"])


def _csv_safe(value):
    """
    Neutralize spreadsheet formula injection: a cell starting with = + - @ (or
    tab / CR) can be executed as a formula when the CSV is opened in Excel.
    Log content is attacker-controlled, so we prefix such cells with an apostrophe.
    """
    if isinstance(value, str) and value[:1] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + value
    return value


def alerts_to_csv(alerts: list[Alert]) -> str:
    """Export alerts as CSV text, with formula-injection protection."""
    df = alerts_to_dataframe(alerts).drop(columns=["evidence"])
    df = df.apply(lambda col: col.map(_csv_safe))
    buffer = io.StringIO()
    df.to_csv(buffer, index=False)
    return buffer.getvalue()
