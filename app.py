"""Entry point for the SOC Monitor dashboard (Stage 1 placeholder)."""
import streamlit as st

from config.settings import APP_DISCLAIMER, APP_NAME, APP_VERSION, ensure_directories

ensure_directories()

st.set_page_config(
    page_title=APP_NAME,
    page_icon="🛡️",
    layout="wide",
)

st.title(f"🛡️ {APP_NAME}")
st.caption(f"Version {APP_VERSION}")
st.info(APP_DISCLAIMER)
st.success("Stage 1 complete: environment and project structure are working.")
