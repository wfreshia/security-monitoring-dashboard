"""The demo dataset must keep producing exactly the alerts that DEMO.md describes."""
from config.settings import SAMPLE_LOGS_DIR
from reports.pdf_report import build_report
from utils.analytics import analyze, summarize


def demo():
    return analyze((SAMPLE_LOGS_DIR / "demo_incident.csv").read_text(), "demo_incident.csv")


def test_demo_headline_numbers():
    r = demo()
    s = summarize(r.events, r.alerts)
    assert r.parse.malformed_count == 0
    assert (s["total_events"], s["failures"], s["successes"], s["unique_ips"]) == (39, 21, 18, 11)
    assert (s["alert_count"], s["urgent_alerts"]) == (6, 4)


def test_demo_raises_one_alert_per_story_and_none_for_innocent_activity():
    got = sorted((a.severity, a.rule_id, a.source_ip, a.username) for a in demo().alerts)
    assert got == sorted([
        ("Critical", "R3", "203.0.113.45", "john"),
        ("High", "R1", "203.0.113.45", None),
        ("High", "R4a", "203.0.113.45", None),
        ("High", "R2", None, "admin"),
        ("Medium", "R4b", "192.168.1.200", "svc_backup"),
        ("Medium", "R2", None, "wangari"),
    ])
    assert not any(a.username == "peter" for a in demo().alerts)      # 2 typos then success: below threshold


def test_demo_slow_attack_is_missed_by_r1_but_caught_by_r2():
    alerts = demo().alerts
    assert not any(a.rule_id == "R1" and a.source_ip == "198.51.100.77" for a in alerts)
    assert any(a.rule_id == "R2" and a.username == "wangari" for a in alerts)


def test_demo_report_builds():
    assert build_report(demo()).startswith(b"%PDF")
