"""Alerts page: filterable table, per-alert evidence, and CSV export."""
import streamlit as st

from config.settings import SEVERITY_ORDER
from utils.analytics import SEVERITY_MARKERS, alerts_for_display, alerts_to_csv, filter_alerts
from utils.ui import require_analysis

MAX_DETAIL_PANELS = 25

result = require_analysis()

st.title("🚨 Alerts")
st.caption(f"Source: **{result.label}**")

if not result.alerts:
    st.success("No detection rules fired for this log.")
    st.stop()

rules = sorted({(a.rule_id, a.rule_name) for a in result.alerts})
rule_labels = {f"{rid} {name}": rid for rid, name in rules}

f1, f2, f3 = st.columns([2, 3, 3])
severities = f1.multiselect("Severity", SEVERITY_ORDER, default=SEVERITY_ORDER)
chosen_rules = f2.multiselect("Rule", list(rule_labels), default=list(rule_labels))
query = f3.text_input("Search IP, username or text", max_chars=100)

shown = filter_alerts(
    result.alerts,
    severities=severities,
    rule_ids=[rule_labels[r] for r in chosen_rules],
    query=query,
)

st.write(f"Showing **{len(shown)}** of {len(result.alerts)} alerts")
if not shown:
    st.warning("No alerts match the current filters.")
    st.stop()

st.dataframe(alerts_for_display(shown), hide_index=True)

st.download_button(
    "⬇️ Download as CSV",
    data=alerts_to_csv(shown),
    file_name="alerts.csv",
    mime="text/csv",
)

st.subheader("Details")
for alert in shown[:MAX_DETAIL_PANELS]:
    target = alert.source_ip or alert.username
    title = f"{SEVERITY_MARKERS[alert.severity]} {alert.severity} · {alert.rule_name} · {target}"
    with st.expander(title):
        st.text(alert.description)
        st.caption(f"{alert.first_seen:%Y-%m-%d %H:%M:%S} → {alert.last_seen:%Y-%m-%d %H:%M:%S} "
                   f"· {alert.event_count} events")
        st.markdown("**Recommended action**")
        st.text(alert.recommendation)
        st.markdown(f"**Evidence** (first {len(alert.evidence)} log lines)")
        st.code("\n".join(alert.evidence), language=None)
if len(shown) > MAX_DETAIL_PANELS:
    st.caption(f"Detail panels are limited to the first {MAX_DETAIL_PANELS}; use the filters to narrow the list.")
