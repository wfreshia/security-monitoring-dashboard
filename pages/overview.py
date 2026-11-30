"""Overview page: headline numbers, top alerts, and summary charts."""
import streamlit as st

from config.settings import APP_NAME
from utils import charts
from utils.analytics import (
    SEVERITY_MARKERS, rule_counts, severity_counts, summarize, top_failing_ips,
)
from utils.ui import parse_quality_panel, require_analysis

result = require_analysis()
stats = summarize(result.events, result.alerts)

st.title(f"🛡️ {APP_NAME}")
st.caption(f"Analyzing **{result.label}**")
parse_quality_panel(result)

cols = st.columns(5)
cols[0].metric("Events parsed", f"{stats['total_events']:,}")
cols[1].metric("Failed logins", f"{stats['failures']:,}")
cols[1].caption(f"{stats['failure_rate']:.0%} of events")
cols[2].metric("Unique source IPs", stats["unique_ips"])
cols[3].metric("Alerts", stats["alert_count"])
cols[4].metric("Critical / High", stats["urgent_alerts"])

st.subheader("Highest-priority alerts")
if not result.alerts:
    st.success("No detection rules fired for this log.")
else:
    for alert in result.alerts[:3]:          # already sorted by severity, then time
        with st.container(border=True):
            st.markdown(f"{SEVERITY_MARKERS[alert.severity]} **{alert.severity}** · {alert.rule_name}")
            st.text(alert.description)       # st.text: log-derived content is never rendered as markup
    if len(result.alerts) > 3:
        st.caption("See the **Alerts** page for the full list, evidence, and recommended actions.")

left, right = st.columns(2)
with left:
    st.plotly_chart(charts.severity_donut(severity_counts(result.alerts)))
with right:
    if result.alerts:
        st.plotly_chart(charts.rule_bar(rule_counts(result.alerts)))
    else:
        st.info("No alerts to chart.")

ips = top_failing_ips(result.events)
if not ips.empty:
    st.plotly_chart(charts.top_ips_bar(ips))
