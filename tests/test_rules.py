from datetime import datetime, timedelta

import pandas as pd
import pytest

from config.settings import SAMPLE_LOGS_DIR
from detection.rules import _find_episodes, alerts_to_dataframe, run_all_rules
from parsing.log_parser import EVENT_COLUMNS, parse_text


def load(name: str) -> pd.DataFrame:
    return parse_text((SAMPLE_LOGS_DIR / f"{name}.log").read_text()).to_dataframe()


def rule_ids(name: str) -> list[str]:
    return [a.rule_id for a in run_all_rules(load(name))]


def make_events(rows):
    """rows: (timestamp, ip, user, status) tuples -> events DataFrame."""
    return pd.DataFrame(
        [(t, ip, u, "login_failed" if s == "failure" else "login_success", s, "raw")
         for t, ip, u, s in rows],
        columns=EVENT_COLUMNS,
    )


T0 = datetime(2026, 3, 14, 10, 0, 0)


# --- sample-log scenarios --------------------------------------------------

def test_normal_activity_raises_no_alerts():
    assert rule_ids("normal_activity") == []


def test_brute_force_scenario():
    assert sorted(rule_ids("brute_force")) == ["R1", "R2", "R4a"]
    r1 = next(a for a in run_all_rules(load("brute_force")) if a.rule_id == "R1")
    assert r1.source_ip == "203.0.113.45" and r1.event_count == 14 and r1.severity == "High"


def test_account_targeting_scenario():
    assert rule_ids("account_targeting") == ["R2"]   # no single IP is noisy enough for R1
    a = run_all_rules(load("account_targeting"))[0]
    assert a.username == "dbadmin" and a.severity == "High"  # 5 distinct IPs


def test_success_after_failures_scenario():
    a = run_all_rules(load("success_after_failures"))[0]
    assert (a.rule_id, a.severity, a.username) == ("R3", "Critical", "jsmith")


def test_password_spraying_scenario():
    assert rule_ids("password_spraying") == ["R4a"]


def test_off_hours_scenario():
    alerts = run_all_rules(load("off_hours_logins"))
    assert sorted((a.username, a.event_count) for a in alerts) == [("dave", 1), ("svc_backup", 3)]


def test_all_scenarios_combined():
    assert len(run_all_rules(load("all_scenarios"))) == 8


# --- edge cases ------------------------------------------------------------

def test_empty_input():
    assert run_all_rules(make_events([])) == []
    assert list(alerts_to_dataframe([]).columns)[0] == "rule_id"


def test_threshold_boundary_for_brute_force():
    four = [(T0 + timedelta(seconds=i), "203.0.113.1", f"u{i}", "failure") for i in range(4)]
    assert "R1" not in [a.rule_id for a in run_all_rules(make_events(four))]
    five = [(T0 + timedelta(seconds=i), "203.0.113.1", "u", "failure") for i in range(5)]
    assert "R1" in [a.rule_id for a in run_all_rules(make_events(five))]


def test_failures_outside_window_do_not_trigger():
    slow = [(T0 + timedelta(minutes=3 * i), "203.0.113.1", "u", "failure") for i in range(5)]  # 12 min span
    assert "R1" not in [a.rule_id for a in run_all_rules(make_events(slow))]


def test_success_from_different_ip_is_not_flagged():
    rows = [(T0 + timedelta(seconds=i), "203.0.113.1", "jsmith", "failure") for i in range(4)]
    rows.append((T0 + timedelta(minutes=2), "192.0.2.50", "jsmith", "success"))
    assert "R3" not in [a.rule_id for a in run_all_rules(make_events(rows))]


def test_off_hours_boundary():
    rows = [(datetime(2026, 3, 14, 4, 59), "192.0.2.1", "a", "success"),
            (datetime(2026, 3, 14, 5, 0), "192.0.2.2", "b", "success")]
    alerts = run_all_rules(make_events(rows))
    assert [a.username for a in alerts] == ["a"]       # 05:00 is outside the window


def test_long_attack_is_one_alert_and_escalates():
    rows = [(T0 + timedelta(seconds=10 * i), "203.0.113.9", "u", "failure") for i in range(30)]
    r1 = [a for a in run_all_rules(make_events(rows)) if a.rule_id == "R1"]
    assert len(r1) == 1 and r1[0].event_count == 30 and r1[0].severity == "Critical"


def test_separate_attacks_are_separate_alerts():
    first = [(T0 + timedelta(seconds=i), "203.0.113.9", "u", "failure") for i in range(5)]
    second = [(T0 + timedelta(hours=3, seconds=i), "203.0.113.9", "u", "failure") for i in range(5)]
    r1 = [a for a in run_all_rules(make_events(first + second)) if a.rule_id == "R1"]
    assert len(r1) == 2


def test_find_episodes_merges_overlaps():
    times = [T0 + timedelta(minutes=i) for i in range(8)]
    assert _find_episodes(times, 5, timedelta(minutes=10)) == [(0, 7)]


def test_alerts_sorted_by_severity():
    sev = [a.severity for a in run_all_rules(load("all_scenarios"))]
    order = ["Critical", "High", "Medium", "Low"]
    assert sev == sorted(sev, key=order.index)
