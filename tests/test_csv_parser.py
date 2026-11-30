"""CSV authentication-log support: valid files, invalid files, and the full pipeline."""
from pathlib import Path

import pytest
from streamlit.testing.v1 import AppTest

from config.settings import SAMPLE_LOGS_DIR
from database import db
from parsing.log_parser import parse_text
from parsing.validators import UploadValidationError, validate_upload
from utils.analytics import analyze

HEADER = "timestamp,ip_address,username,event_type"
ROW_OK = "2026-03-14 09:12:03,203.0.113.45,admin,LOGIN_FAILED"
APP = str(Path(__file__).resolve().parent.parent / "app.py")


def csv_text(*rows, header=HEADER):
    return "\n".join([header, *rows]) + "\n"


def signature(alerts):
    return sorted((a.rule_id, a.severity, a.source_ip, a.username, a.event_count) for a in alerts)


# --- valid files ---------------------------------------------------------------
def test_valid_csv_parses_both_event_types():
    r = parse_text(csv_text(ROW_OK, "2026-03-14 09:15:40,198.51.100.7,jsmith,LOGIN_SUCCESS"))
    assert r.format == "csv"
    assert (r.total_lines, r.parsed_count, r.malformed_count) == (2, 2, 0)   # header is not an event
    failed, ok = r.events
    assert (failed.event_type, failed.status, failed.source_ip, failed.username) == (
        "login_failed", "failure", "203.0.113.45", "admin")
    assert (ok.event_type, ok.status) == ("login_success", "success")
    assert failed.timestamp.isoformat() == "2026-03-14T09:12:03"


def test_header_variants_are_handled():
    # reordered, mixed case, spaces, aliases
    text = " Event , USER ,Source_IP,Timestamp\nlogin_failed,admin,203.0.113.45,2026-03-14 09:12:03\n"
    r = parse_text(text)
    assert r.parsed_count == 1 and r.events[0].username == "admin" and r.events[0].status == "failure"


def test_bom_crlf_blank_lines_quotes_and_iso_timestamp():
    text = "\ufeff" + HEADER + "\r\n\r\n" + '"2026-03-14T09:12:03","203.0.113.45","admin","login_success"\r\n'
    r = parse_text(text)
    assert r.parsed_count == 1 and r.malformed_count == 0 and r.events[0].status == "success"


def test_ipv6_is_accepted_and_normalised():
    r = parse_text(csv_text("2026-03-14 09:12:03,2001:DB8::1,admin,LOGIN_FAILED"))
    assert r.events[0].source_ip == "2001:db8::1"


# --- invalid rows: each gets a specific message and the right line number ---------
@pytest.mark.parametrize("row, expected", [
    ("2026-03-14 09:12:03,999.999.1.1,admin,LOGIN_FAILED", "Invalid IP address '999.999.1.1'"),
    ("2026-03-14 09:12:03,not-an-ip,admin,LOGIN_FAILED", "Invalid IP address"),
    ("2026-13-45 09:12:03,203.0.113.45,admin,LOGIN_FAILED", "Invalid timestamp"),
    ("yesterday,203.0.113.45,admin,LOGIN_FAILED", "Invalid timestamp"),
    ("2026-03-14 09:12:03+02:00,203.0.113.45,admin,LOGIN_FAILED", "Invalid timestamp"),   # time zones rejected
    ("2026-03-14 09:12:03,203.0.113.45,admin,LOGIN_LOCKED", "Unknown event_type 'LOGIN_LOCKED'"),
    ("2026-03-14 09:12:03,203.0.113.45,admin,", "Unknown event_type ''"),
    ("2026-03-14 09:12:03,203.0.113.45,,LOGIN_FAILED", "Invalid username"),
    ("2026-03-14 09:12:03,203.0.113.45,<script>,LOGIN_FAILED", "Invalid username"),
    ("2026-03-14 09:12:03,203.0.113.45,admin", "Expected 4 fields but found 3"),
    ("2026-03-14 09:12:03,203.0.113.45,admin,LOGIN_FAILED,extra", "Expected 4 fields but found 5"),
    ('2026-03-14 09:12:03,203.0.113.45,"admin,LOGIN_FAILED', "Malformed CSV row"),
])
def test_invalid_rows_are_rejected_with_specific_reason(row, expected):
    r = parse_text(csv_text(ROW_OK, row))
    assert (r.parsed_count, r.malformed_count) == (1, 1)
    (line_number, reason), = r.errors
    assert line_number == 3 and expected in reason


def test_overlong_row_rejected_and_error_text_is_truncated():
    r = parse_text(csv_text("x" * 2000))
    assert "maximum length" in r.errors[0][1]
    r = parse_text(csv_text("2026-03-14 09:12:03,203.0.113.45,admin," + "Z" * 500))
    assert len(r.errors[0][1]) < 150            # attacker text is not echoed back in full


def test_one_bad_row_does_not_stop_the_file():
    r = parse_text(csv_text(ROW_OK, "garbage,garbage,garbage,garbage", ROW_OK))
    assert (r.total_lines, r.parsed_count, r.malformed_count) == (3, 2, 1)


# --- invalid files: rejected as a whole, with ONE clear reason ----------------------
def test_missing_required_column_rejects_whole_file():
    r = parse_text("timestamp,username,event_type\n2026-03-14 09:12:03,admin,LOGIN_FAILED\n")
    assert r.parsed_count == 0 and r.malformed_count == r.total_lines == 1
    assert "missing required column(s): ip_address" in r.errors[0][1]


def test_duplicate_column_rejected():
    r = parse_text("timestamp,ip_address,source_ip,username,event_type\n")
    assert r.parsed_count == 0 and "Duplicate CSV column" in r.errors[0][1]


def test_header_only_file_has_no_events_and_no_crash():
    r = parse_text(HEADER + "\n")
    assert (r.format, r.total_lines, r.parsed_count) == ("csv", 0, 0)


USER_FILE = """\
2026-11-24 08:10:12,192.168.1.10,freshiah,LOGIN_SUCCESS
2026-11-24 08:15:20,192.168.1.15,wangari,LOGIN_SUCCESS

2026-11-24 08:20:10,203.0.113.45,vincent,LOGIN_FAILED
2026-11-24 08:20:15,203.0.113.45,musyoki,LOGIN_FAILED
2026-11-24 08:20:20,203.0.113.45,john,LOGIN_FAILED
2026-11-24 08:20:25,203.0.113.45,john,LOGIN_FAILED
2026-11-24 08:21:00,203.0.113.45,john,LOGIN_SUCCESS
2026-11-24 09:00:10,192.168.1.20,peter,LOGIN_SUCCESS
2026-11-24 09:15:30,198.51.100.20,admin,LOGIN_FAILED
"""


def test_headerless_csv_in_default_order_is_parsed():
    r = analyze(USER_FILE, "mine.csv")
    assert (r.parse.format, r.parse.total_lines, r.parse.parsed_count, r.parse.malformed_count) == ("csv", 9, 9, 0)
    assert r.events["status"].value_counts().to_dict() == {"failure": 5, "success": 4}


def test_headerless_rows_are_still_fully_validated():
    bad = USER_FILE.replace("2026-11-24 08:15:20", "026-11-24 08:15:20", 1)       # the typo from the real file
    r = parse_text(bad)
    assert (r.parsed_count, r.malformed_count) == (8, 1)
    assert "Invalid timestamp '026-11-24 08:15:20'" in r.errors[0][1]


def test_headerless_csv_in_unknown_order_gets_a_clear_reason():
    r = parse_text("admin,203.0.113.45,LOGIN_FAILED,2026-03-14 09:12:03\nbob,203.0.113.46,LOGIN_FAILED,2026-03-14 09:12:04\n")
    assert r.parsed_count == 0 and "No header row found" in r.errors[0][1]


@pytest.mark.parametrize("sep, word", [(";", "semicolons"), ("\t", "tabs"), ("|", "pipes")])
def test_wrong_delimiter_is_explained(sep, word):
    text = sep.join(["timestamp", "ip_address", "username", "event_type"]) + "\n" \
        + sep.join(["2026-03-14 09:12:03", "203.0.113.45", "admin", "LOGIN_FAILED"]) + "\n"
    r = parse_text(text)
    assert r.parsed_count == 0 and r.total_lines == 1
    assert word in r.errors[0][1] and "use commas" in r.errors[0][1]


def test_unrelated_text_still_gets_the_generic_sshd_error():
    r = parse_text("hello world\nsecond line\n")
    assert r.format == "sshd" and r.malformed_count == 2 and "expected authentication log format" in r.errors[0][1]


def test_sample_malformed_csv():
    r = parse_text((SAMPLE_LOGS_DIR / "malformed_sample.csv").read_text())
    assert (r.total_lines, r.parsed_count, r.malformed_count) == (7, 2, 5)


# --- existing format is preserved ----------------------------------------------------
def test_sshd_logs_still_parse_and_are_not_mistaken_for_csv():
    r = parse_text((SAMPLE_LOGS_DIR / "all_scenarios.log").read_text())
    assert (r.format, r.parsed_count, r.malformed_count) == ("sshd", 99, 0)
    r = parse_text((SAMPLE_LOGS_DIR / "malformed_sample.log").read_text())
    assert (r.format, r.total_lines, r.parsed_count, r.malformed_count) == ("sshd", 7, 2, 5)


def test_csv_and_sshd_versions_of_same_events_give_identical_alerts():
    log = analyze((SAMPLE_LOGS_DIR / "all_scenarios.log").read_text(), "a.log")
    csv_ = analyze((SAMPLE_LOGS_DIR / "all_scenarios.csv").read_text(), "a.csv")
    assert len(log.events) == len(csv_.events) == 99
    assert len(log.alerts) == 8 and signature(log.alerts) == signature(csv_.alerts)


# --- whole pipeline: upload validation -> parse -> detect -> database -----------------
def test_csv_upload_pipeline_through_detection_and_database(tmp_path):
    rows = [f"2026-03-14 09:12:{s:02d},203.0.113.45,admin,LOGIN_FAILED" for s in range(0, 40, 5)]
    rows.append("2026-03-14 09:13:30,203.0.113.45,admin,LOGIN_SUCCESS")
    text = validate_upload("auth.csv", csv_text(*rows).encode())
    result = analyze(text, "auth.csv", "upload")
    assert result.parse.parsed_count == 9
    rule_ids = {a.rule_id for a in result.alerts}
    assert {"R1", "R2", "R3"} <= rule_ids                       # parsed events reach the detection engine

    path = tmp_path / "t.db"
    db.init_db(path)
    upload_id, created = db.save_analysis(result, path)
    assert created
    loaded = db.load_analysis(upload_id, path)
    assert len(loaded.events) == 9 and signature(loaded.alerts) == signature(result.alerts)
    assert set(loaded.events["status"]) == {"failure", "success"}
    assert loaded.parse.malformed_count == 0


def test_invalid_csv_uploads_are_rejected_by_validator():
    for name, data in [("a.csv", b""), ("a.csv", HEADER.encode() + b"\n\x00\x01"),
                       ("a.csv", b"\xff\xfe\xfa"), ("a.xlsx", HEADER.encode())]:
        with pytest.raises(UploadValidationError):
            validate_upload(name, data)


def test_csv_sample_works_in_the_dashboard():
    at = AppTest.from_file(APP, default_timeout=30).run()
    at.selectbox(key="sample_choice").select("all_scenarios.csv").run()
    assert not at.exception
    assert len(at.session_state["analysis"].alerts) == 8
