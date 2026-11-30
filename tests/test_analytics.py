from datetime import datetime, timedelta

import pandas as pd

from config.settings import SAMPLE_LOGS_DIR
from detection.rules import Alert
from parsing.log_parser import EVENT_COLUMNS
from utils.analytics import (
    _csv_safe, alerts_for_display, alerts_to_csv, analyze, events_over_time,
    filter_alerts, rule_counts, severity_counts, summarize, top_failing_ips,
)


def sample(name="all_scenarios"):
    return analyze((SAMPLE_LOGS_DIR / f"{name}.log").read_text(), f"{name}.log")


def make_alert(severity="High", rule_id="R1", user=None, ip="203.0.113.1", desc="d"):
    t = pd.Timestamp("2026-03-14 10:00")
    return Alert(rule_id, "Rule name", severity, ip, user, t, t, 5, desc, "rec", ("raw",))


def test_analyze_pipeline():
    r = sample()
    assert r.parse.parsed_count == 99 and len(r.alerts) == 8


def test_summarize():
    r = sample()
    s = summarize(r.events, r.alerts)
    assert s["total_events"] == 99
    assert s["failures"] + s["successes"] == 99
    assert 0 < s["failure_rate"] < 1
    assert s["alert_count"] == 8 and s["urgent_alerts"] == 5   # 1 Critical + 4 High


def test_summarize_empty():
    s = summarize(pd.DataFrame(columns=EVENT_COLUMNS), [])
    assert s["total_events"] == 0 and s["failure_rate"] == 0.0


def test_severity_counts_lists_every_level():
    df = severity_counts([make_alert("High"), make_alert("High")])
    assert list(df["severity"]) == ["Critical", "High", "Medium", "Low"]
    assert list(df["count"]) == [0, 2, 0, 0]


def test_rule_counts():
    df = rule_counts(sample().alerts)
    assert df["count"].sum() == 8 and df.iloc[0]["count"] >= df.iloc[-1]["count"]
    assert rule_counts([]).empty


def test_top_failing_ips():
    df = top_failing_ips(sample().events)
    assert df.iloc[0]["source_ip"] == "203.0.113.45" and df.iloc[0]["failures"] == 14
    assert top_failing_ips(sample("off_hours_logins").events).empty    # logins only, no failures


def test_events_over_time_picks_readable_bucket():
    r = sample()                                    # spans most of one day
    df, label = events_over_time(r.events)
    assert df["count"].sum() == 99 and df["time"].nunique() <= 60
    _, short_label = events_over_time(sample("brute_force").events)  # 3 minutes
    assert short_label == "1min"


def test_filter_alerts():
    alerts = [make_alert("High", "R1"), make_alert("Medium", "R2", user="dbadmin", ip=None)]
    assert len(filter_alerts(alerts)) == 2
    assert [a.rule_id for a in filter_alerts(alerts, severities=["Medium"])] == ["R2"]
    assert [a.rule_id for a in filter_alerts(alerts, rule_ids=["R1"])] == ["R1"]
    assert [a.rule_id for a in filter_alerts(alerts, query="DBADMIN")] == ["R2"]
    assert filter_alerts(alerts, severities=[]) == []


def test_alerts_for_display_columns():
    df = alerts_for_display([make_alert(user=None)])
    assert df.iloc[0]["Username"] == "—" and "High" in df.iloc[0]["Severity"]
    assert alerts_for_display([]).empty


def test_csv_formula_injection_neutralized():
    assert _csv_safe("=1+1") == "'=1+1" and _csv_safe("-1+1") == "'-1+1"
    assert _csv_safe("alice") == "alice" and _csv_safe(5) == 5
    csv = alerts_to_csv([make_alert(user="-cmd")])
    assert "'-cmd" in csv and "evidence" not in csv
