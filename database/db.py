"""
SQLite persistence for analyzed logs.

Design notes
  - Standard-library sqlite3 only; no ORM needed for three small tables.
  - EVERY query is parameterized (?). Log content is attacker-controlled, so it
    is never formatted into SQL text.
  - A short-lived connection per call keeps this safe under Streamlit, which
    runs scripts on worker threads.
  - Foreign keys are switched on per connection, so deleting an upload also
    deletes its events and alerts (ON DELETE CASCADE).
  - Identical files are detected by SHA-256 and stored once.
"""
import json
import sqlite3
from contextlib import closing
from datetime import datetime
from pathlib import Path

import pandas as pd

from config import settings
from detection.rules import Alert
from parsing.log_parser import EVENT_COLUMNS, Event, ParseResult
from utils.analytics import AnalysisResult

SCHEMA_VERSION = 1
TS_FORMAT = "%Y-%m-%d %H:%M:%S"


class StorageLimitError(RuntimeError):
    """Raised when saving would exceed the configured number of stored analyses."""


_SCHEMA = """
CREATE TABLE IF NOT EXISTS uploads (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    label           TEXT    NOT NULL,
    source          TEXT    NOT NULL,
    content_hash    TEXT    NOT NULL UNIQUE,
    saved_at        TEXT    NOT NULL,
    total_lines     INTEGER NOT NULL,
    malformed_count INTEGER NOT NULL,
    parse_errors    TEXT    NOT NULL DEFAULT '[]'
);
CREATE TABLE IF NOT EXISTS events (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    upload_id  INTEGER NOT NULL REFERENCES uploads(id) ON DELETE CASCADE,
    timestamp  TEXT    NOT NULL,
    source_ip  TEXT    NOT NULL,
    username   TEXT    NOT NULL,
    event_type TEXT    NOT NULL,
    status     TEXT    NOT NULL CHECK (status IN ('success', 'failure')),
    raw_line   TEXT    NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_events_upload ON events(upload_id);
CREATE TABLE IF NOT EXISTS alerts (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    upload_id      INTEGER NOT NULL REFERENCES uploads(id) ON DELETE CASCADE,
    rule_id        TEXT    NOT NULL,
    rule_name      TEXT    NOT NULL,
    severity       TEXT    NOT NULL CHECK (severity IN ('Critical', 'High', 'Medium', 'Low')),
    source_ip      TEXT,
    username       TEXT,
    first_seen     TEXT    NOT NULL,
    last_seen      TEXT    NOT NULL,
    event_count    INTEGER NOT NULL,
    description    TEXT    NOT NULL,
    recommendation TEXT    NOT NULL,
    evidence       TEXT    NOT NULL DEFAULT '[]'
);
CREATE INDEX IF NOT EXISTS idx_alerts_upload ON alerts(upload_id);
CREATE INDEX IF NOT EXISTS idx_alerts_ip ON alerts(source_ip);
"""


def _connect(db_path=None) -> sqlite3.Connection:
    path = Path(db_path) if db_path is not None else Path(settings.DATABASE_PATH)
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path)
    conn.execute("PRAGMA foreign_keys = ON")
    conn.executescript(_SCHEMA)                       # idempotent: creates tables on first use
    conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")   # constant int, not user input
    return conn


def init_db(db_path=None) -> None:
    """Create the database file and tables if they do not exist."""
    _connect(db_path).close()


# --- writing ---------------------------------------------------------------

def find_by_hash(content_hash: str, db_path=None) -> int | None:
    """Id of the stored analysis with this content hash, if any."""
    with closing(_connect(db_path)) as conn:
        row = conn.execute("SELECT id FROM uploads WHERE content_hash = ?", (content_hash,)).fetchone()
    return row[0] if row else None


def save_analysis(result: AnalysisResult, db_path=None, max_saved: int | None = None) -> tuple[int, bool]:
    """
    Store an analysis (upload record, events and alerts) in ONE transaction.

    Returns (upload_id, created). If the same content is already stored,
    nothing is written and created is False.
    """
    if not result.content_hash:
        raise ValueError("AnalysisResult has no content_hash; build it with analyze().")
    limit = settings.MAX_SAVED_ANALYSES if max_saved is None else max_saved

    with closing(_connect(db_path)) as conn, conn:     # 'with conn' = commit, or roll back on error
        row = conn.execute("SELECT id FROM uploads WHERE content_hash = ?", (result.content_hash,)).fetchone()
        if row:
            return row[0], False
        (count,) = conn.execute("SELECT COUNT(*) FROM uploads").fetchone()
        if count >= limit:
            raise StorageLimitError(
                f"Storage limit reached ({limit} saved analyses). Delete one on the History page first."
            )

        cur = conn.execute(
            "INSERT INTO uploads (label, source, content_hash, saved_at, total_lines, malformed_count, parse_errors) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (result.label, result.source or "unknown", result.content_hash,
             datetime.now().strftime(TS_FORMAT), result.parse.total_lines,
             result.parse.malformed_count, json.dumps(result.parse.errors)),
        )
        upload_id = cur.lastrowid

        ev = result.events
        if not ev.empty:
            conn.executemany(
                "INSERT INTO events (upload_id, timestamp, source_ip, username, event_type, status, raw_line) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                zip([upload_id] * len(ev), ev["timestamp"].dt.strftime(TS_FORMAT).tolist(),
                    ev["source_ip"].tolist(), ev["username"].tolist(), ev["event_type"].tolist(),
                    ev["status"].tolist(), ev["raw_line"].tolist()),
            )
        conn.executemany(
            "INSERT INTO alerts (upload_id, rule_id, rule_name, severity, source_ip, username, first_seen, "
            "last_seen, event_count, description, recommendation, evidence) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            [(upload_id, a.rule_id, a.rule_name, a.severity, a.source_ip, a.username,
              a.first_seen.strftime(TS_FORMAT), a.last_seen.strftime(TS_FORMAT), a.event_count,
              a.description, a.recommendation, json.dumps(list(a.evidence)))
             for a in result.alerts],
        )
    return upload_id, True


def delete_upload(upload_id: int, db_path=None) -> bool:
    """Delete a stored analysis and (via cascade) its events and alerts."""
    with closing(_connect(db_path)) as conn, conn:
        cur = conn.execute("DELETE FROM uploads WHERE id = ?", (upload_id,))
    return cur.rowcount > 0


# --- reading ---------------------------------------------------------------

def load_analysis(upload_id: int, db_path=None) -> AnalysisResult | None:
    """Rebuild a full AnalysisResult from storage (None if the id does not exist)."""
    with closing(_connect(db_path)) as conn:
        up = conn.execute(
            "SELECT label, content_hash, total_lines, malformed_count, parse_errors FROM uploads WHERE id = ?",
            (upload_id,),
        ).fetchone()
        if up is None:
            return None
        event_rows = conn.execute(
            "SELECT timestamp, source_ip, username, event_type, status, raw_line "
            "FROM events WHERE upload_id = ? ORDER BY id", (upload_id,)).fetchall()
        alert_rows = conn.execute(
            "SELECT rule_id, rule_name, severity, source_ip, username, first_seen, last_seen, event_count, "
            "description, recommendation, evidence FROM alerts WHERE upload_id = ? ORDER BY id",
            (upload_id,)).fetchall()

    label, content_hash, total_lines, malformed, errors_json = up
    df = pd.DataFrame(event_rows, columns=EVENT_COLUMNS)
    df["timestamp"] = pd.to_datetime(df["timestamp"], format=TS_FORMAT)
    parse = ParseResult(
        events=[Event(ts.to_pydatetime(), ip, user, etype, status, raw)
                for ts, ip, user, etype, status, raw in df.itertuples(index=False)],
        total_lines=total_lines,
        malformed_count=malformed,
        errors=[(int(line), reason) for line, reason in json.loads(errors_json)],
    )
    alerts = [
        Alert(rid, rname, sev, ip, user, pd.Timestamp(first), pd.Timestamp(last), count, desc, rec,
              tuple(json.loads(evidence)))
        for rid, rname, sev, ip, user, first, last, count, desc, rec, evidence in alert_rows
    ]
    return AnalysisResult(label=label, parse=parse, events=df, alerts=alerts,
                          content_hash=content_hash, source="saved", saved_id=upload_id)


def list_uploads(db_path=None) -> pd.DataFrame:
    """One row per stored analysis, newest first, with event and alert counts."""
    cols = ["id", "label", "source", "saved_at", "total_lines", "malformed_count", "events", "alerts", "urgent"]
    with closing(_connect(db_path)) as conn:
        rows = conn.execute(
            "SELECT u.id, u.label, u.source, u.saved_at, u.total_lines, u.malformed_count, "
            "(SELECT COUNT(*) FROM events e WHERE e.upload_id = u.id), "
            "(SELECT COUNT(*) FROM alerts a WHERE a.upload_id = u.id), "
            "(SELECT COUNT(*) FROM alerts a WHERE a.upload_id = u.id AND a.severity IN ('Critical', 'High')) "
            "FROM uploads u ORDER BY u.id DESC").fetchall()
    return pd.DataFrame(rows, columns=cols)


def severity_by_upload(db_path=None) -> pd.DataFrame:
    """Alert counts per stored analysis and severity (for the history chart)."""
    with closing(_connect(db_path)) as conn:
        rows = conn.execute(
            "SELECT u.id, u.label, a.severity, COUNT(*) FROM alerts a JOIN uploads u ON u.id = a.upload_id "
            "GROUP BY u.id, a.severity ORDER BY u.id").fetchall()
    df = pd.DataFrame(rows, columns=["upload_id", "label", "severity", "count"])
    df["log"] = "#" + df["upload_id"].astype(str) + " " + df["label"]
    return df


def repeat_offenders(min_logs: int = 2, db_path=None) -> pd.DataFrame:
    """Source IPs that raised alerts in at least `min_logs` different stored analyses."""
    with closing(_connect(db_path)) as conn:
        rows = conn.execute(
            "SELECT source_ip, COUNT(DISTINCT upload_id) AS logs_seen, COUNT(*) AS alerts, "
            "GROUP_CONCAT(DISTINCT rule_id) AS rules FROM alerts WHERE source_ip IS NOT NULL "
            "GROUP BY source_ip HAVING COUNT(DISTINCT upload_id) >= ? "
            "ORDER BY logs_seen DESC, alerts DESC, source_ip", (min_logs,)).fetchall()
    return pd.DataFrame(rows, columns=["source_ip", "logs_seen", "alerts", "rules"])
