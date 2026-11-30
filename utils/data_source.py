"""Sidebar: choose a sample log, upload one, or reopen a saved analysis.

Stores the result in st.session_state['analysis'].
"""
import sqlite3

import streamlit as st

from config.settings import (
    ALLOWED_EXTENSIONS, APP_DISCLAIMER, APP_VERSION, MAX_UPLOAD_SIZE_MB, SAMPLE_LOGS_DIR,
)
from config import settings as app_settings
from database import db
from parsing.validators import UploadValidationError, sanitize_filename, validate_upload
from utils.analytics import AnalysisResult, analyze

SAMPLE_MODE, UPLOAD_MODE, SAVED_MODE = "Sample logs", "Upload a log file", "Saved analyses"
DEFAULT_SAMPLE = "all_scenarios.log"


@st.cache_data(show_spinner="Analyzing…", max_entries=8)
def _cached_analyze(text: str, label: str, source: str) -> AnalysisResult:
    return analyze(text, label, source)


@st.cache_data(show_spinner=False, max_entries=8)
def _cached_load(upload_id: int) -> AnalysisResult | None:
    # Ids are never reused (AUTOINCREMENT), so a cached entry can never go stale.
    return db.load_analysis(upload_id)


def _sample_input() -> tuple[str | None, str]:
    # Build the choices from a directory listing; a name is only ever looked up
    # in this dict, never joined into a path.
    samples = {p.name: p for p in sorted([*SAMPLE_LOGS_DIR.glob("*.log"), *SAMPLE_LOGS_DIR.glob("*.csv")])}
    if not samples:
        st.warning("No sample logs found. Run `python -m data.generate_samples`.")
        return None, ""
    names = list(samples)
    default = names.index(DEFAULT_SAMPLE) if DEFAULT_SAMPLE in names else 0
    choice = st.selectbox("Sample log", names, index=default, key="sample_choice")
    return samples[choice].read_text(encoding="utf-8"), choice


def _upload_input() -> tuple[str | None, str]:
    extensions = [e.lstrip(".") for e in sorted(ALLOWED_EXTENSIONS)]
    upload = st.file_uploader(
        "Log file", type=extensions, key="uploader",
        help=f"Up to {MAX_UPLOAD_SIZE_MB} MB. sshd-style log lines, or CSV with columns "
             "timestamp, ip_address, username, event_type.",
    )
    if upload is None:
        st.info("Upload a .log, .txt or .csv file.")
        return None, ""
    try:
        text = validate_upload(upload.name, upload.getvalue())
    except UploadValidationError as exc:
        st.error(str(exc))
        return None, ""
    return text, sanitize_filename(upload.name)


def _saved_input() -> AnalysisResult | None:
    try:
        uploads = db.list_uploads()
    except sqlite3.Error:
        st.error("The database could not be read.")
        return None
    if uploads.empty:
        st.info("Nothing saved yet. Analyze a log, then click **Save to database**.")
        return None
    labels = {int(r.id): f"#{r.id} {r.label} · {r.saved_at}" for r in uploads.itertuples()}
    if st.session_state.get("saved_choice") not in labels:     # e.g. that analysis was just deleted
        st.session_state.pop("saved_choice", None)
    choice = st.selectbox("Saved analysis", list(labels), format_func=labels.__getitem__, key="saved_choice")
    return _cached_load(int(choice))


def _save_control(result: AnalysisResult) -> None:
    """Show 'already saved' or a Save button for a freshly analyzed log."""
    if app_settings.PUBLIC_DEMO:
        st.caption("🔒 Public demo: analyses are not stored.")
        return
    try:
        if db.find_by_hash(result.content_hash) is not None:
            st.caption("✅ This log is saved in the database.")
            return
        if st.button("💾 Save to database", key="save_btn"):
            db.save_analysis(result)
            st.rerun()
    except db.StorageLimitError as exc:
        st.error(str(exc))
    except sqlite3.Error:
        st.error("Could not read or write the database.")


def render_sidebar() -> None:
    """Draw the data-source controls and (re)compute the analysis for the current selection."""
    with st.sidebar:
        st.header("Data source")
        mode = st.radio("Source", [SAMPLE_MODE, UPLOAD_MODE, SAVED_MODE], key="source_mode",
                        label_visibility="collapsed")
        result = None
        if mode == SAVED_MODE:
            result = _saved_input()
        else:
            text, label = _sample_input() if mode == SAMPLE_MODE else _upload_input()
            if text is not None:
                source = "sample" if mode == SAMPLE_MODE else "upload"
                result = _cached_analyze(text, label, source)
        st.session_state["analysis"] = result
        if result is not None and mode != SAVED_MODE:
            _save_control(result)
        st.divider()
        st.caption(f"{APP_DISCLAIMER}  \nVersion {APP_VERSION}")
