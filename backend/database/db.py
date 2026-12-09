"""SQLite persistence for users, prediction batches and detection records.

One small module keeps the schema and every query in one place. Each request
opens a short-lived connection; SQLite is fast enough for a single-dashboard
demonstration and avoids connection-pool complexity.
"""

import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS batches (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id),
    mode TEXT NOT NULL CHECK (mode IN ('csv', 'live')),
    filename TEXT,
    rows INTEGER NOT NULL DEFAULT 0,
    duration_ms REAL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS detections (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    batch_id INTEGER NOT NULL REFERENCES batches(id) ON DELETE CASCADE,
    traffic_status TEXT NOT NULL,
    predicted_category TEXT NOT NULL,
    detection_status TEXT NOT NULL,
    reconstruction_error REAL NOT NULL,
    threshold REAL NOT NULL,
    confidence REAL,
    source_ip TEXT,
    destination_ip TEXT,
    protocol TEXT,
    inference_ms REAL,
    detected_at TEXT NOT NULL,
    detail_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_detections_batch ON detections(batch_id);
CREATE INDEX IF NOT EXISTS idx_detections_time ON detections(detected_at);
CREATE INDEX IF NOT EXISTS idx_detections_category ON detections(predicted_category);
"""


def utc_now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@contextmanager
def connection(path):
    """Yield a row-based connection and always close it."""
    con = sqlite3.connect(Path(path))
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys = ON")
    try:
        yield con
        con.commit()
    finally:
        con.close()


def init_db(path):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    with connection(path) as con:
        con.executescript(SCHEMA)


def create_user(path, username, password_hash):
    with connection(path) as con:
        try:
            cursor = con.execute(
                "INSERT INTO users (username, password_hash, created_at) VALUES (?, ?, ?)",
                (username, password_hash, utc_now()),
            )
        except sqlite3.IntegrityError as error:
            raise ValueError("That username is already registered.") from error
        return cursor.lastrowid


def find_user(path, username):
    with connection(path) as con:
        row = con.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
    return dict(row) if row else None


def create_batch(path, user_id, mode, filename=None, rows=0, duration_ms=None):
    with connection(path) as con:
        cursor = con.execute(
            "INSERT INTO batches (user_id, mode, filename, rows, duration_ms, created_at)"
            " VALUES (?, ?, ?, ?, ?, ?)",
            (user_id, mode, filename, rows, duration_ms, utc_now()),
        )
        return cursor.lastrowid


def insert_detections(path, batch_id, results):
    """Store prediction results. `detail_json` keeps the full API payload."""
    rows = [
        (
            batch_id,
            item["traffic_status"],
            item["predicted_category"],
            item["detection_status"],
            item["reconstruction_error"],
            item["detection_threshold"],
            item.get("confidence"),
            item.get("source_ip"),
            item.get("destination_ip"),
            item.get("protocol"),
            item.get("inference_time_ms"),
            item.get("timestamp") or utc_now(),
            json.dumps(item, default=str),
        )
        for item in results
    ]
    with connection(path) as con:
        con.executemany(
            "INSERT INTO detections (batch_id, traffic_status, predicted_category,"
            " detection_status, reconstruction_error, threshold, confidence, source_ip,"
            " destination_ip, protocol, inference_ms, detected_at, detail_json)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            rows,
        )


def update_batch(path, batch_id, rows, duration_ms):
    with connection(path) as con:
        con.execute("UPDATE batches SET rows = ?, duration_ms = ? WHERE id = ?",
                    (rows, duration_ms, batch_id))


def summary(path):
    """Dashboard counters. Attacks require an anomaly that the ANN labelled."""
    with connection(path) as con:
        row = con.execute(
            """
            SELECT COUNT(*) AS total,
                   COALESCE(SUM(traffic_status = 'NORMAL'), 0) AS normal,
                   COALESCE(SUM(traffic_status = 'ANOMALY'), 0) AS anomalous,
                   COALESCE(SUM(traffic_status = 'ANOMALY'
                                AND predicted_category <> 'BENIGN'), 0) AS attacks,
                   COALESCE(SUM(traffic_status = 'ANOMALY'
                                AND predicted_category = 'BENIGN'), 0) AS unclassified
            FROM detections
            """
        ).fetchone()
        batches = con.execute("SELECT COUNT(*) FROM batches").fetchone()[0]
        latest = con.execute("SELECT MAX(detected_at) FROM detections").fetchone()[0]
    result = dict(row)
    result["batches"] = batches
    result["last_detection"] = latest
    result["anomaly_rate"] = result["anomalous"] / result["total"] if result["total"] else None
    return result


def category_distribution(path, *, attacks_only=False):
    where = "WHERE traffic_status = 'ANOMALY' AND predicted_category <> 'BENIGN'" if attacks_only else ""
    with connection(path) as con:
        rows = con.execute(f"""
            SELECT predicted_category AS category, COUNT(*) AS count FROM detections
            {where} GROUP BY predicted_category ORDER BY count DESC, category
        """).fetchall()
    return [dict(row) for row in rows]


def processing_activity(path):
    """Count outcomes in the 24 UTC hours ending with the latest prediction hour."""
    with connection(path) as con:
        con.execute("BEGIN")
        latest = con.execute("SELECT MAX(detected_at) FROM detections").fetchone()[0]
        if latest is None:
            return []
        last_hour = datetime.fromisoformat(latest).astimezone(timezone.utc).replace(
            minute=0, second=0, microsecond=0)
        first_hour = last_hour - timedelta(hours=23)
        last_exclusive = last_hour + timedelta(hours=1)
        rows = con.execute("""
            SELECT SUBSTR(detected_at, 1, 13) || ':00:00Z' AS hour,
                   SUM(traffic_status = 'NORMAL') AS normal,
                   SUM(traffic_status = 'ANOMALY' AND predicted_category = 'BENIGN') AS unclassified,
                   SUM(traffic_status = 'ANOMALY' AND predicted_category <> 'BENIGN') AS attacks
            FROM detections
            WHERE detected_at >= ? AND detected_at < ?
            GROUP BY hour
        """, (first_hour.isoformat(timespec="minutes"),
              last_exclusive.isoformat(timespec="minutes"))).fetchall()
    counts = {row["hour"]: dict(row) for row in rows}
    activity = []
    for offset in range(24):
        hour = (first_hour + timedelta(hours=offset)).strftime("%Y-%m-%dT%H:00:00Z")
        activity.append(counts.get(hour, {"hour": hour, "normal": 0, "unclassified": 0, "attacks": 0}))
    return activity


def batch_detections(path, batch_id):
    with connection(path) as con:
        rows = con.execute(
            "SELECT * FROM detections WHERE batch_id = ? ORDER BY id", (batch_id,)
        ).fetchall()
    return [dict(row) for row in rows]


def recent(path, limit=20):
    with connection(path) as con:
        rows = con.execute(
            "SELECT * FROM detections ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
    return [dict(row) for row in rows]


def recent_suspicious(path, limit=10):
    """Get recent AE-flagged records with their recorded ingestion source."""
    with connection(path) as con:
        rows = con.execute("""
            SELECT d.id, d.batch_id, b.mode AS source_mode, d.detected_at,
                   d.predicted_category, d.reconstruction_error, d.threshold, d.confidence,
                   d.source_ip, d.destination_ip, d.protocol
            FROM detections AS d
            JOIN batches AS b ON b.id = d.batch_id
            WHERE d.traffic_status = 'ANOMALY'
            ORDER BY d.detected_at DESC, d.id DESC
            LIMIT ?
        """, (limit,)).fetchall()
    return [dict(row) for row in rows]


def query(path, category=None, status=None, limit=100, offset=0):
    clauses, params = [], []
    if category:
        clauses.append("predicted_category = ?")
        params.append(category)
    if status:
        clauses.append("traffic_status = ?")
        params.append(status)
    where = " WHERE " + " AND ".join(clauses) if clauses else ""
    with connection(path) as con:
        total = con.execute(f"SELECT COUNT(*) FROM detections{where}", params).fetchone()[0]
        rows = con.execute(
            f"SELECT * FROM detections{where} ORDER BY id DESC LIMIT ? OFFSET ?",
            [*params, limit, offset],
        ).fetchall()
    return {"total": total, "items": [dict(row) for row in rows]}


def all_matching(path, category=None, status=None):
    clauses, params = [], []
    if category:
        clauses.append("predicted_category = ?")
        params.append(category)
    if status:
        clauses.append("traffic_status = ?")
        params.append(status)
    where = " WHERE " + " AND ".join(clauses) if clauses else ""
    with connection(path) as con:
        rows = con.execute(f"SELECT * FROM detections{where} ORDER BY id", params).fetchall()
    return [dict(row) for row in rows]


def timeline(path, limit=60):
    """Most recent detections of any source, oldest first, for the dashboard chart."""
    with connection(path) as con:
        rows = con.execute(
            "SELECT id, traffic_status, predicted_category, reconstruction_error,"
            " threshold, detected_at FROM detections ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
    return [dict(row) for row in reversed(rows)]


def live_timeline(path, limit=60):
    """Most recent captured windows, oldest first, for the monitoring charts.

    Only rows whose batch was recorded in `live` mode are returned: uploaded CSV
    batches are offline predictions and must never be shown as captured traffic.
    """
    with connection(path) as con:
        rows = con.execute(
            "SELECT d.id, d.traffic_status, d.predicted_category, d.reconstruction_error,"
            " d.threshold, d.confidence, d.detected_at, d.source_ip, d.destination_ip,"
            " d.protocol FROM detections AS d"
            " JOIN batches AS b ON b.id = d.batch_id"
            " WHERE b.mode = 'live' ORDER BY d.id DESC LIMIT ?", (limit,)
        ).fetchall()
    return [dict(row) for row in reversed(rows)]


def live_monitor_stats(path, window=60):
    """Counts over the most recent captured windows, used for the monitoring header."""
    with connection(path) as con:
        rows = con.execute(
            "SELECT d.traffic_status, d.predicted_category FROM detections AS d"
            " JOIN batches AS b ON b.id = d.batch_id"
            " WHERE b.mode = 'live' ORDER BY d.id DESC LIMIT ?", (window,),
        ).fetchall()
    anomalies = sum(row["traffic_status"] == "ANOMALY" for row in rows)
    attacks = sum(row["traffic_status"] == "ANOMALY" and row["predicted_category"] != "BENIGN"
                  for row in rows)
    return {"window": len(rows), "anomalies": anomalies, "attacks": attacks}
