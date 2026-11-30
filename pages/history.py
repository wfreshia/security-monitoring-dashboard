"""History page: everything saved in the database, with open / delete."""
import sqlite3

import streamlit as st

from database import db
from utils import charts
from utils.data_source import SAVED_MODE


def _open_in_dashboard(upload_id: int) -> None:
    # Callbacks run before the next script run, which is the one moment it is
    # allowed to change the sidebar widgets' state.
    st.session_state["source_mode"] = SAVED_MODE
    st.session_state["saved_choice"] = upload_id
    st.session_state["_goto_overview"] = True


def _delete(upload_id: int) -> None:
    db.delete_upload(upload_id)
    st.session_state.pop("saved_choice", None)
    st.session_state.pop("history_choice", None)
    st.session_state["confirm_delete"] = False
    st.session_state["_flash"] = f"Deleted saved analysis #{upload_id}."


if st.session_state.pop("_goto_overview", False):
    st.switch_page("pages/overview.py")

st.title("🗄️ History")

flash = st.session_state.pop("_flash", None)
if flash:
    st.success(flash)

try:
    uploads = db.list_uploads()
except sqlite3.Error:
    st.error("The database could not be read.")
    st.stop()

if uploads.empty:
    st.info("Nothing saved yet. Load a sample or upload a log, then click **Save to database** in the sidebar.")
    st.stop()

st.caption(f"{len(uploads)} saved analyses")
st.dataframe(
    uploads.rename(columns={
        "id": "ID", "label": "Log", "source": "Source", "saved_at": "Saved at",
        "total_lines": "Lines", "malformed_count": "Unparsed", "events": "Events",
        "alerts": "Alerts", "urgent": "Critical / High",
    }),
    hide_index=True,
)

severity = db.severity_by_upload()
if not severity.empty:
    st.plotly_chart(charts.alerts_by_log_bar(severity))

st.subheader("Repeat offenders")
st.caption("Source IPs that raised alerts in more than one saved log.")
repeat = db.repeat_offenders()
if repeat.empty:
    st.write("None yet.")
else:
    st.dataframe(repeat.rename(columns={
        "source_ip": "Source IP", "logs_seen": "Logs seen in", "alerts": "Alerts", "rules": "Rules"}),
        hide_index=True)

st.subheader("Manage")
labels = {int(r.id): f"#{r.id} {r.label} · {r.saved_at}" for r in uploads.itertuples()}
if st.session_state.get("history_choice") not in labels:
    st.session_state.pop("history_choice", None)
chosen = st.selectbox("Saved analysis", list(labels), format_func=labels.__getitem__, key="history_choice")

open_col, delete_col = st.columns(2)
open_col.button("📂 Open in dashboard", on_click=_open_in_dashboard, args=(int(chosen),))
confirmed = delete_col.checkbox("Yes, delete this analysis permanently", key="confirm_delete")
delete_col.button("🗑️ Delete", on_click=_delete, args=(int(chosen),), disabled=not confirmed)
