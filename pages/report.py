"""Report page: build a PDF incident report for the loaded analysis and download it."""
import streamlit as st

from reports.pdf_report import build_report
from utils.analytics import summarize
from utils.ui import parse_quality_panel, require_analysis

result = require_analysis(need_events=False)

st.title("📄 PDF report")
st.caption(f"Source: **{result.label}**")

if result.events.empty:
    st.error("No valid events could be parsed from this file, so there is nothing to report.")
    parse_quality_panel(result, expanded=True)     # show WHY, with line numbers
    st.stop()

stats = summarize(result.events, result.alerts)
st.write(
    f"The report covers **{stats['total_events']:,}** events and **{stats['alert_count']}** alerts: "
    "summary, severity charts, alert details with recommended actions and evidence, "
    "top IPs and accounts, and a failed-login timeline."
)

# Keep the built PDF per log, so reruns (and switching pages) do not rebuild it.
key = f"report_{result.content_hash}"
if st.button("Build PDF report"):
    with st.spinner("Building report…"):
        st.session_state[key] = build_report(result)

if key in st.session_state:
    st.download_button(
        "⬇️ Download PDF", data=st.session_state[key],
        file_name="security_report.pdf", mime="application/pdf",
    )
