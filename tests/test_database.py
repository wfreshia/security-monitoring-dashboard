import sqlite3

import pytest

from config.settings import SAMPLE_LOGS_DIR
from database import db
from utils.analytics import analyze


def sample(name, source="sample"):
    return analyze((SAMPLE_LOGS_DIR / f"{name}.log").read_text(), f"{name}.log", source)


def test_roundtrip_preserves_everything(tmp_path):
    path = tmp_path / "t.db"
    original = sample("all_scenarios")
    upload_id, created = db.save_analysis(original, db_path=path)
    assert created
    loaded = db.load_analysis(upload_id, db_path=path)
    assert loaded.alerts == original.alerts                       # frozen dataclasses compare by value
    assert loaded.events.drop(columns="timestamp").equals(original.events.drop(columns="timestamp"))
    assert (loaded.events["timestamp"].values == original.events["timestamp"].values).all()
    assert (loaded.label, loaded.content_hash, loaded.saved_id) == (original.label, original.content_hash, upload_id)
    assert loaded.parse.parsed_count == 99 and loaded.source == "saved"


def test_malformed_counts_and_errors_roundtrip(tmp_path):
    path = tmp_path / "t.db"
    original = sample("malformed_sample")
    loaded = db.load_analysis(db.save_analysis(original, db_path=path)[0], db_path=path)
    assert loaded.parse.malformed_count == 5 and loaded.parse.total_lines == 7
    assert loaded.parse.errors == original.parse.errors


def test_same_content_is_stored_once(tmp_path):
    path = tmp_path / "t.db"
    first = db.save_analysis(sample("brute_force"), db_path=path)
    second = db.save_analysis(sample("brute_force"), db_path=path)
    assert first[1] is True and second == (first[0], False)
    assert len(db.list_uploads(db_path=path)) == 1
    assert db.find_by_hash(sample("brute_force").content_hash, db_path=path) == first[0]
    assert db.find_by_hash("0" * 64, db_path=path) is None


def test_storage_limit(tmp_path):
    path = tmp_path / "t.db"
    db.save_analysis(sample("brute_force"), db_path=path, max_saved=1)
    with pytest.raises(db.StorageLimitError):
        db.save_analysis(sample("password_spraying"), db_path=path, max_saved=1)
    assert len(db.list_uploads(db_path=path)) == 1               # the refused save left nothing behind


def test_delete_cascades_to_events_and_alerts(tmp_path):
    path = tmp_path / "t.db"
    keep = db.save_analysis(sample("brute_force"), db_path=path)[0]
    gone = db.save_analysis(sample("all_scenarios"), db_path=path)[0]
    assert db.delete_upload(gone, db_path=path) is True
    assert db.delete_upload(gone, db_path=path) is False
    assert db.load_analysis(gone, db_path=path) is None
    conn = sqlite3.connect(path)
    assert conn.execute("SELECT COUNT(*) FROM events WHERE upload_id = ?", (gone,)).fetchone()[0] == 0
    assert conn.execute("SELECT COUNT(*) FROM alerts WHERE upload_id = ?", (gone,)).fetchone()[0] == 0
    assert conn.execute("SELECT COUNT(*) FROM events WHERE upload_id = ?", (keep,)).fetchone()[0] == 14


def test_list_uploads_counts(tmp_path):
    path = tmp_path / "t.db"
    db.save_analysis(sample("all_scenarios"), db_path=path)
    row = db.list_uploads(db_path=path).iloc[0]
    assert (row["events"], row["alerts"], row["urgent"]) == (99, 8, 5)


def test_severity_and_repeat_offenders(tmp_path):
    path = tmp_path / "t.db"
    db.save_analysis(sample("all_scenarios"), db_path=path)
    db.save_analysis(sample("brute_force"), db_path=path)
    sev = db.severity_by_upload(db_path=path)
    assert sev["count"].sum() == 8 + 3
    rep = db.repeat_offenders(db_path=path)
    assert rep.iloc[0]["source_ip"] == "203.0.113.45" and rep.iloc[0]["logs_seen"] == 2


def test_hostile_text_is_stored_as_data_not_sql(tmp_path):
    path = tmp_path / "t.db"
    evil = analyze((SAMPLE_LOGS_DIR / "brute_force.log").read_text(), "x'); DROP TABLE uploads;--.log", "upload")
    upload_id, _ = db.save_analysis(evil, db_path=path)
    assert db.load_analysis(upload_id, db_path=path).label == "x'); DROP TABLE uploads;--.log"
    assert len(db.list_uploads(db_path=path)) == 1               # table still exists


def test_requires_hash_and_missing_id(tmp_path):
    path = tmp_path / "t.db"
    r = sample("brute_force")
    r.content_hash = ""
    with pytest.raises(ValueError):
        db.save_analysis(r, db_path=path)
    assert db.load_analysis(999, db_path=path) is None


def test_foreign_keys_and_checks_enforced(tmp_path):
    path = tmp_path / "t.db"
    db.init_db(path)
    conn = db._connect(path)
    with pytest.raises(sqlite3.IntegrityError):                   # events must belong to a real upload
        conn.execute("INSERT INTO events (upload_id, timestamp, source_ip, username, event_type, status, raw_line) "
                     "VALUES (99, 't', 'i', 'u', 'e', 'success', 'r')")
    conn.close()


def test_schema_version_and_empty_db(tmp_path):
    path = tmp_path / "sub" / "t.db"                              # parent folder is created on demand
    assert db.list_uploads(db_path=path).empty and db.repeat_offenders(db_path=path).empty
    assert sqlite3.connect(path).execute("PRAGMA user_version").fetchone()[0] == db.SCHEMA_VERSION
