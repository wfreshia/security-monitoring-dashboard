"""
Stage 6: PDF incident report (reportlab).

Public API
    build_report(result)            -> bytes   (used by the Streamlit download button)
    generate_report(result, path)   -> Path    (writes to disk; default: reports/generated/)

Security notes
    Usernames, IPs, filenames and raw log lines are attacker-controlled. reportlab's
    Paragraph parses an XML-like markup language, so every such value goes through
    `_safe()` first: it XML-escapes, strips control characters, replaces characters
    the built-in PDF fonts cannot draw (they would show as black boxes) and truncates.
    The report file name is generated here and never derived from the log's name.
"""
from __future__ import annotations

import io
from datetime import datetime
from pathlib import Path
from xml.sax.saxutils import escape

import pandas as pd
from reportlab.graphics.charts.barcharts import VerticalBarChart
from reportlab.graphics.shapes import Drawing
from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (
    KeepTogether, PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle,
)

from config.settings import (
    APP_DISCLAIMER, APP_NAME, APP_VERSION, REPORTS_DIR, SEVERITY_COLORS, SEVERITY_ORDER,
)
from detection.rules import Alert
from utils.analytics import (
    AnalysisResult, events_over_time, rule_counts, severity_counts, summarize, top_failing_ips,
)

MAX_ALERT_ROWS = 40          # alerts listed in the details table
MAX_EVIDENCE_ALERTS = 10     # alerts that also get log-line evidence
MAX_EVIDENCE_LINES = 3       # lines of evidence per alert
MAX_TOP_ROWS = 10
MAX_TEXT_LEN = 160
CONTENT_WIDTH = 180 * mm     # A4 width minus 15 mm margins

_CONTROL = dict.fromkeys(range(32))   # translation table: drop control characters


# --- helpers ----------------------------------------------------------------
def _safe(value, limit: int = MAX_TEXT_LEN) -> str:
    """Make untrusted text safe for a Paragraph (see module docstring)."""
    text = "" if value is None or (isinstance(value, float) and pd.isna(value)) else str(value)
    text = text.translate(_CONTROL)
    if len(text) > limit:
        text = text[: limit - 3] + "..."
    text = text.encode("latin-1", "replace").decode("latin-1")   # built-in fonts are Latin-1
    return escape(text)


def _styles() -> dict[str, ParagraphStyle]:
    base = getSampleStyleSheet()
    return {
        "title": ParagraphStyle("T", parent=base["Title"], fontSize=22, spaceAfter=4),
        "sub": ParagraphStyle("S", parent=base["Normal"], textColor=colors.grey, alignment=TA_CENTER),
        "h1": ParagraphStyle("H1", parent=base["Heading1"], fontSize=14, spaceBefore=14, spaceAfter=6,
                             textColor=colors.HexColor("#1f2937")),
        "h2": ParagraphStyle("H2", parent=base["Heading3"], fontSize=10, spaceBefore=8, spaceAfter=3),
        "body": ParagraphStyle("B", parent=base["Normal"], fontSize=9.5, leading=13),
        "cell": ParagraphStyle("C", parent=base["Normal"], fontSize=8, leading=10),
        "mono": ParagraphStyle("M", parent=base["Code"], fontName="Courier", fontSize=7, leading=8.5),
        "note": ParagraphStyle("N", parent=base["Italic"], fontSize=8, textColor=colors.grey),
    }


def _table(data, col_widths, extra=None) -> Table:
    table = Table(data, colWidths=col_widths, repeatRows=1)
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1f2937")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 8),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#d1d5db")),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f3f4f6")]),
        ("TOPPADDING", (0, 0), (-1, -1), 3),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
    ] + (extra or [])))
    return table


def _bar_chart(labels, values, bar_colors=None, height=55 * mm) -> Drawing:
    width = 170 * mm
    drawing = Drawing(width, height)
    chart = VerticalBarChart()
    chart.x, chart.y = 30, 22
    chart.width, chart.height = width - 45, height - 35
    chart.data = [list(values)]
    chart.categoryAxis.categoryNames = list(labels)
    chart.categoryAxis.labels.fontSize = 7
    chart.valueAxis.labels.fontSize = 7
    chart.valueAxis.valueMin = 0
    top = max(values) if len(values) else 1
    chart.valueAxis.valueMax = max(top + max(1, top * 0.1), 1)
    chart.valueAxis.valueStep = max(1, round(chart.valueAxis.valueMax / 5))
    chart.bars[0].fillColor = colors.HexColor("#3b82f6")
    chart.bars[0].strokeColor = None
    for i, c in enumerate(bar_colors or []):
        chart.bars[(0, i)].fillColor = colors.HexColor(c)
    drawing.add(chart)
    return drawing


def _footer(canvas, doc) -> None:
    canvas.saveState()
    canvas.setFont("Helvetica", 7.5)
    canvas.setFillColor(colors.grey)
    canvas.drawString(15 * mm, 10 * mm, f"{APP_NAME} v{APP_VERSION} - {APP_DISCLAIMER}")
    canvas.drawRightString(A4[0] - 15 * mm, 10 * mm, f"Page {doc.page}")
    canvas.restoreState()


def _who(alert: Alert) -> str:
    return alert.source_ip or alert.username or "-"


# --- sections ----------------------------------------------------------------
def _summary(result: AnalysisResult, stats: dict, st) -> list:
    ev = result.events
    span = (f"{ev['timestamp'].min():%Y-%m-%d %H:%M} to {ev['timestamp'].max():%Y-%m-%d %H:%M}"
            if len(ev) else "n/a")
    p = result.parse
    rows = [
        ["Metric", "Value"],
        ["Time range", span],
        ["Lines read / parsed / malformed", f"{p.total_lines:,} / {p.parsed_count:,} / {p.malformed_count:,}"],
        ["Successful logins", f"{stats['successes']:,}"],
        ["Failed logins", f"{stats['failures']:,} ({stats['failure_rate']:.1%} of events)"],
        ["Unique source IPs / usernames", f"{stats['unique_ips']:,} / {stats['unique_users']:,}"],
        ["Alerts (Critical + High)", f"{stats['alert_count']:,} ({stats['urgent_alerts']:,})"],
    ]
    return [Paragraph("1. Executive summary", st["h1"]), _table(rows, [65 * mm, 115 * mm])]


def _severity(result: AnalysisResult, st) -> list:
    out = [Paragraph("2. Alerts by severity and rule", st["h1"])]
    if not result.alerts:
        return out + [Paragraph("No detection rules fired for this log.", st["body"])]
    sev = severity_counts(result.alerts)
    out.append(_bar_chart(sev["severity"], sev["count"], [SEVERITY_COLORS[s] for s in sev["severity"]]))
    rows = [["Rule", "Alerts"]]
    rows += [[Paragraph(_safe(r.rule), st["cell"]), str(r.count)] for r in rule_counts(result.alerts).itertuples()]
    return out + [Spacer(1, 6), _table(rows, [140 * mm, 40 * mm])]


def _details(result: AnalysisResult, st) -> list:
    out = [Paragraph("3. Alert details", st["h1"])]
    if not result.alerts:
        return out + [Paragraph("Nothing to report.", st["body"])]
    alerts = sorted(result.alerts, key=lambda a: (SEVERITY_ORDER.index(a.severity), a.first_seen))
    rows = [["Severity", "Rule", "Source", "First seen", "Events", "Description"]]
    extra = []
    for i, a in enumerate(alerts[:MAX_ALERT_ROWS], start=1):
        rows.append([a.severity, Paragraph(_safe(f"{a.rule_id} {a.rule_name}"), st["cell"]),
                     Paragraph(_safe(_who(a), 64), st["cell"]), f"{a.first_seen:%Y-%m-%d %H:%M}",
                     str(a.event_count), Paragraph(_safe(a.description, 220), st["cell"])])
        extra += [("TEXTCOLOR", (0, i), (0, i), colors.HexColor(SEVERITY_COLORS[a.severity])),
                  ("FONTNAME", (0, i), (0, i), "Helvetica-Bold")]
    out.append(_table(rows, [17 * mm, 32 * mm, 26 * mm, 28 * mm, 12 * mm, 65 * mm], extra))
    if len(alerts) > MAX_ALERT_ROWS:
        out.append(Paragraph(f"Showing the {MAX_ALERT_ROWS} highest-severity alerts of {len(alerts):,}.", st["note"]))

    out.append(Paragraph("Recommended actions and evidence", st["h1"]))
    for a in alerts[:MAX_EVIDENCE_ALERTS]:
        block = [
            Paragraph(f"<b>{_safe(a.severity)}</b> - {_safe(a.rule_name)} - {_safe(_who(a), 64)}", st["h2"]),
            Paragraph(f"<b>Action:</b> {_safe(a.recommendation, 300)}", st["body"]),
        ]
        for line in a.evidence[:MAX_EVIDENCE_LINES]:
            block.append(Paragraph(_safe(line, 140), st["mono"]))
        if len(a.evidence) > MAX_EVIDENCE_LINES:
            block.append(Paragraph(f"... {a.event_count - MAX_EVIDENCE_LINES} more related events", st["note"]))
        out.append(KeepTogether(block))
    if len(alerts) > MAX_EVIDENCE_ALERTS:
        out.append(Paragraph(f"Evidence is shown for the top {MAX_EVIDENCE_ALERTS} alerts. "
                             "Use the Alerts page for the rest.", st["note"]))
    return out


def _top_tables(result: AnalysisResult, st) -> list:
    out = [Paragraph("4. Top sources and targets", st["h1"])]
    failed = result.events[result.events["status"] == "failure"] if len(result.events) else result.events
    if failed.empty:
        return out + [Paragraph("No failed logins recorded.", st["body"])]
    ips = top_failing_ips(result.events, MAX_TOP_ROWS)
    rows = [["Source IP", "Failed logins", "Distinct usernames"]]
    rows += [[Paragraph(_safe(r.source_ip, 45), st["cell"]), str(r.failures), str(r.distinct_users)]
             for r in ips.itertuples()]
    users = (failed.groupby("username").agg(failures=("status", "size"), ips=("source_ip", "nunique"))
             .reset_index().sort_values(["failures", "username"], ascending=[False, True]).head(MAX_TOP_ROWS))
    urows = [["Username", "Failed logins", "Distinct IPs"]]
    urows += [[Paragraph(_safe(r.username, 64), st["cell"]), str(r.failures), str(r.ips)]
              for r in users.itertuples()]
    return out + [Paragraph("Top source IPs", st["h2"]), _table(rows, [70 * mm, 55 * mm, 55 * mm]),
                  Paragraph("Most targeted accounts", st["h2"]), _table(urows, [70 * mm, 55 * mm, 55 * mm])]


def _timeline(result: AnalysisResult, st) -> list:
    out = [Paragraph("5. Failed logins over time", st["h1"])]
    failed = result.events[result.events["status"] == "failure"] if len(result.events) else result.events
    if failed.empty:
        return out + [Paragraph("No failed logins recorded.", st["body"])]
    bucketed, bucket = events_over_time(result.events)
    series = (bucketed[bucketed["status"] == "failure"].set_index("time")["count"]
              .reindex(pd.date_range(bucketed["time"].min(), bucketed["time"].max(), freq=bucket), fill_value=0))
    multi_day = series.index[-1].date() != series.index[0].date()
    fmt = "%m-%d %H:%M" if multi_day else "%H:%M"
    step = max(1, len(series) // 12)       # label only every nth bar so labels stay readable
    labels = [t.strftime(fmt) if i % step == 0 else "" for i, t in enumerate(series.index)]
    return out + [_bar_chart(labels, [int(v) for v in series]),
                  Paragraph(f"Each bar is one {bucket} bucket.", st["note"])]


# --- public API ----------------------------------------------------------------
def build_report(result: AnalysisResult) -> bytes:
    """Render the report for an analysis and return the PDF bytes."""
    st = _styles()
    stats = summarize(result.events, result.alerts)
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer, pagesize=A4, leftMargin=15 * mm, rightMargin=15 * mm,
        topMargin=15 * mm, bottomMargin=18 * mm,
        title=f"{APP_NAME} Security Report", author=APP_NAME,
    )
    story = [
        Paragraph(f"{_safe(APP_NAME)} - Security Report", st["title"]),
        Paragraph(f"Source: {_safe(result.label, 100)} &nbsp;|&nbsp; Generated {datetime.now():%Y-%m-%d %H:%M}",
                  st["sub"]),
        Spacer(1, 4),
        Paragraph(escape(APP_DISCLAIMER), st["note"]),
    ]
    story += _summary(result, stats, st)
    story += _severity(result, st)
    story += _details(result, st)
    story.append(PageBreak())
    story += _top_tables(result, st)
    story.append(KeepTogether(_timeline(result, st)))
    doc.build(story, onFirstPage=_footer, onLaterPages=_footer)
    return buffer.getvalue()


def generate_report(result: AnalysisResult, output_path: str | Path | None = None) -> Path:
    """Write the report to disk. The default name is generated, never taken from the log."""
    if output_path is None:
        REPORTS_DIR.mkdir(parents=True, exist_ok=True)
        output_path = REPORTS_DIR / f"security_report_{datetime.now():%Y%m%d_%H%M%S}.pdf"
    output_path = Path(output_path)
    output_path.write_bytes(build_report(result))
    return output_path
