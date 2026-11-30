from pathlib import Path

import pytest

from config.settings import SAMPLE_LOGS_DIR
from parsing.log_parser import LogParseError, parse_line, parse_text
from parsing.validators import UploadValidationError, sanitize_filename, validate_upload

GOOD = "2026-03-14 09:12:03 sshd[1234]: Failed password for admin from 203.0.113.45 port 52114 ssh2"


def test_parse_failed_login():
    e = parse_line(GOOD)
    assert (e.username, e.source_ip, e.status, e.event_type) == (
        "admin", "203.0.113.45", "failure", "login_failed")


def test_parse_invalid_user_and_success():
    bad = parse_line(GOOD.replace("for admin", "for invalid user test"))
    assert bad.event_type == "login_failed_invalid_user" and bad.username == "test"
    ok = parse_line(GOOD.replace("Failed", "Accepted"))
    assert ok.status == "success"


@pytest.mark.parametrize("line", [
    "garbage",
    GOOD.replace("203.0.113.45", "999.999.1.1"),
    GOOD.replace("2026-03-14", "2026-13-45"),
    GOOD.replace("52114", "99999"),
    "x" * 2000,
])
def test_malformed_lines_rejected(line):
    with pytest.raises(LogParseError):
        parse_line(line)


def test_malformed_sample_counts():
    r = parse_text((SAMPLE_LOGS_DIR / "malformed_sample.log").read_text())
    assert (r.total_lines, r.parsed_count, r.malformed_count) == (7, 2, 5)


def test_empty_result_dataframe_has_columns():
    assert list(parse_text("").to_dataframe().columns)[0] == "timestamp"


def test_validators():
    assert sanitize_filename("../../etc/passwd") == "passwd"
    assert validate_upload("a.log", GOOD.encode()) == GOOD
    for name, data in [("a.exe", b"x"), ("a.log", b""), ("a.log", b"\x00\x01"), ("a.log", b"\xff\xfe\xfa")]:
        with pytest.raises(UploadValidationError):
            validate_upload(name, data)
