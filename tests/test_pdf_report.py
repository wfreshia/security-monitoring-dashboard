import io
from dataclasses import replace

import pandas as pd

import pytest

from config.settings import SAMPLE_LOGS_DIR
from parsing.log_parser import EVENT_COLUMNS, ParseResult
from reports.pdf_report import MAX_ALERT_ROWS, _safe, build_report, generate_report
from utils.analytics import AnalysisResult, analyze

# pypdf is only needed to read the generated PDFs back; skip (with a reason) if missing.
PdfReader = pytest.importorskip("pypdf", reason="pip install pypdf").PdfReader


def sample(name="all_scenarios"):
    return analyze((SAMPLE_LOGS_DIR / f"{name}.log").read_text(), f"{name}.log")


def text_of(pdf_bytes: bytes) -> str:
    return "\n".join(p.extract_text() for p in PdfReader(io.BytesIO(pdf_bytes)).pages)


def test_report_is_a_pdf_with_all_sections():
    pdf = build_report(sample())
    assert pdf.startswith(b"%PDF")
    t = text_of(pdf)
    for heading in ("Executive summary", "Alerts by severity", "Alert details",
                    "Top sources and targets", "Failed logins over time"):
        assert heading in t


def test_every_alert_appears_and_critical_comes_first():
    r = sample()
    t = text_of(build_report(r))
    assert t.count("Recommended") >= 1
    first_critical = t.index("Critical")
    assert all(first_critical < t.index(sev) for sev in ("High",) if sev in t)
    assert str(len(r.alerts)) in t


def test_clean_log_and_empty_log_do_not_crash():
    assert "No detection rules fired" in text_of(build_report(sample("normal_activity")))
    empty = AnalysisResult("empty.log", ParseResult(), pd.DataFrame(columns=EVENT_COLUMNS))
    assert build_report(empty).startswith(b"%PDF")


def test_malformed_log_reports_parse_quality():
    t = text_of(build_report(sample("malformed_sample")))
    assert "malformed" in t


def test_hostile_text_is_escaped_not_parsed_as_markup():
    r = sample()
    evil = "<b>unclosed <font color=red> & <img src='x'/> \u202e \u4e2d\u6587"
    alerts = [replace(a, description=evil, recommendation=evil, evidence=(evil,)) for a in r.alerts]
    pdf = build_report(replace(r, label=evil, alerts=alerts))     # would raise if parsed as markup
    assert "<b>unclosed" in text_of(pdf)


def test_alert_table_is_capped():
    r = sample()
    many = replace(r, alerts=r.alerts * 10)
    assert f"of {len(many.alerts)}" in text_of(build_report(many))
    assert len(many.alerts) > MAX_ALERT_ROWS


def test_safe_helper():
    assert _safe("<&>") == "&lt;&amp;&gt;"
    assert _safe("a" * 500, 10).endswith("...") and len(_safe("a" * 500, 10)) == 10
    assert "\x00" not in _safe("a\x00b") and _safe("\u4e2d") == "?"


def test_generate_report_writes_a_generated_name(tmp_path):
    out = generate_report(sample(), tmp_path / "r.pdf")
    assert out.read_bytes().startswith(b"%PDF")
    r = sample()
    evil_label = replace(r, label="../../etc/passwd")
    assert generate_report(evil_label, tmp_path / "x.pdf").parent == tmp_path
