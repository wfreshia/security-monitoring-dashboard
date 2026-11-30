"""Smoke test: the Report page builds a PDF and offers it for download."""
from pathlib import Path

from streamlit.testing.v1 import AppTest

APP = str(Path(__file__).resolve().parent.parent / "app.py")


def test_report_page_builds_pdf():
    at = AppTest.from_file(APP, default_timeout=30).run()
    assert not at.exception
    at.switch_page("pages/report.py").run()
    assert not at.exception
    build = next(b for b in at.button if "Build PDF" in b.label)
    build.click().run()
    assert not at.exception
    assert at.session_state[f"report_{at.session_state['analysis'].content_hash}"].startswith(b"%PDF")


def test_public_demo_mode_disables_saving(monkeypatch):
    from config import settings
    monkeypatch.setattr(settings, "PUBLIC_DEMO", True)
    at = AppTest.from_file(APP, default_timeout=30).run()
    assert not at.exception
    assert not any("Save to database" in b.label for b in at.button)
    assert any("not stored" in c.value for c in at.caption)


def test_saving_is_available_by_default():
    at = AppTest.from_file(APP, default_timeout=30).run()
    assert any("Save to database" in b.label for b in at.button)
