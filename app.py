"""
SOC Monitor entry point and router.

The sidebar (data source) is drawn once here, then the selected page runs.
Pages read the analysis from st.session_state['analysis'].
"""
import streamlit as st

from config.settings import APP_NAME, ensure_directories
from utils.data_source import render_sidebar

ensure_directories()

st.set_page_config(page_title=APP_NAME, page_icon="🛡️", layout="wide")

render_sidebar()

navigation = st.navigation([
    st.Page("pages/overview.py", title="Overview", icon="📊", default=True),
    st.Page("pages/alerts.py", title="Alerts", icon="🚨"),
    st.Page("pages/timeline.py", title="Timeline & events", icon="🕒"),
    st.Page("pages/history.py", title="History", icon="🗄️"),
    st.Page("pages/report.py", title="PDF report", icon="📄"),
])
navigation.run()
