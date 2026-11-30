"""
Central application settings.

Keeping paths, limits, and theme colors in one place means:
  - no "magic numbers" scattered across the codebase
  - one file to review when checking security-relevant limits
"""
import os
from pathlib import Path

# --- Paths -----------------------------------------------------------------
BASE_DIR = Path(__file__).resolve().parent.parent

DATA_DIR = BASE_DIR / "data"
SAMPLE_LOGS_DIR = DATA_DIR / "sample_logs"
UPLOAD_DIR = DATA_DIR / "uploads"
DATABASE_PATH = DATA_DIR / "security_events.db"
REPORTS_DIR = BASE_DIR / "reports" / "generated"

# --- Upload safety limits --------------------------------------------------
ALLOWED_EXTENSIONS = {".log", ".txt", ".csv"}
MAX_UPLOAD_SIZE_MB = 5
MAX_UPLOAD_SIZE_BYTES = MAX_UPLOAD_SIZE_MB * 1024 * 1024
MAX_LINES_PER_FILE = 100_000
MAX_SAVED_ANALYSES = 50      # refuse to save beyond this, so the database cannot grow without bound

# --- Public demo mode ------------------------------------------------------
# Set the environment variable SOC_PUBLIC_DEMO=1 on a public deployment. Saving is then disabled,
# so one visitor's uploaded log can never be listed, opened or deleted by another visitor.
PUBLIC_DEMO = os.environ.get("SOC_PUBLIC_DEMO", "").strip().lower() in {"1", "true", "yes"}

# --- Application metadata --------------------------------------------------
APP_NAME = "SOC Monitor"
APP_VERSION = "0.1.0"
APP_DISCLAIMER = (
    "Simulated educational project. Not a production SIEM. "
    "All data is fictional."
)

# --- Severity levels and colors (used by charts and UI badges) -------------
SEVERITY_ORDER = ["Critical", "High", "Medium", "Low"]
SEVERITY_COLORS = {
    "Critical": "#ff4b4b",
    "High": "#ff8c42",
    "Medium": "#f5c518",
    "Low": "#3fb950",
}


def ensure_directories() -> None:
    """Create runtime folders if they don't exist yet."""
    for directory in (DATA_DIR, SAMPLE_LOGS_DIR, UPLOAD_DIR, REPORTS_DIR):
        directory.mkdir(parents=True, exist_ok=True)
