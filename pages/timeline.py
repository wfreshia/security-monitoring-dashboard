"""Timeline page: events and alerts over time, plus a raw event explorer."""
import streamlit as st

from utils import charts
from utils.analytics import events_over_time
from utils.ui import require_analysis

MAX_EVENT_ROWS = 1000

result = require_analysis()

st.title("🕒 Timeline & events")
st.caption(f"Source: **{result.label}**")

bucketed, bucket_label = events_over_time(result.events)
st.plotly_chart(charts.events_bar(bucketed, bucket_label))
if result.alerts:
    st.plotly_chart(charts.alert_scatter(result.alerts))

st.subheader("Event explorer")
events = result.events

c1, c2, c3 = st.columns(3)
statuses = c1.multiselect("Status", ["failure", "success"], default=["failure", "success"])
ip = c2.selectbox("Source IP", ["All"] + sorted(events["source_ip"].unique()))
user = c3.selectbox("Username", ["All"] + sorted(events["username"].unique()))

mask = events["status"].isin(statuses)
if ip != "All":
    mask &= events["source_ip"] == ip
if user != "All":
    mask &= events["username"] == user
filtered = events[mask].sort_values("timestamp")

st.write(f"**{len(filtered):,}** matching events")
columns = ["timestamp", "source_ip", "username", "event_type", "status", "raw_line"]
st.dataframe(filtered[columns].head(MAX_EVENT_ROWS), hide_index=True)
if len(filtered) > MAX_EVENT_ROWS:
    st.caption(f"Showing the first {MAX_EVENT_ROWS:,} rows. Narrow the filters to see others.")
