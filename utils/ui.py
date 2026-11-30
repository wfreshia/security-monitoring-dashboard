"""Small Streamlit helpers shared by the pages."""
import streamlit as st

from utils.analytics import AnalysisResult


def require_analysis(need_events: bool = True) -> AnalysisResult:
    """Return the loaded analysis, or show a friendly message and stop the page."""
    result = st.session_state.get("analysis")
    if result is None:
        st.info("👈 Choose a sample log or upload a file in the sidebar to begin.")
        st.stop()
    if need_events and result.events.empty:
        st.error("No valid events could be parsed from this file.")
        parse_quality_panel(result, expanded=True)
        st.stop()
    return result


def parse_quality_panel(result: AnalysisResult, expanded: bool = False) -> None:
    """Report how many lines parsed, and show a sample of the rejected ones."""
    p = result.parse
    if p.malformed_count == 0:
        return
    with st.expander(
        f"⚠️ {p.malformed_count} of {p.total_lines} lines could not be parsed", expanded=expanded
    ):
        st.caption("Malformed lines are skipped, never fatal. First few reasons:")
        st.caption("Accepted formats: sshd-style log lines, or comma-separated CSV with the header "
                   "`timestamp,ip_address,username,event_type` (event types LOGIN_SUCCESS / LOGIN_FAILED).")
        for line_number, reason in p.errors:
            st.text(f"Line {line_number}: {reason}")
        if p.malformed_count > len(p.errors):
            st.caption(f"…and {p.malformed_count - len(p.errors)} more.")
