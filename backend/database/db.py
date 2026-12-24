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

from backend.config import DISPLAY_TIMEZONE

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
    created_at TEXT NOT NULL,
    -- Where a live batch came from: 'network' for a real interface, 'simulated'
    -- for the loopback test environment. NULL for CSV uploads and older rows.
    origin TEXT,
    -- Judged while normal traffic was being learned (no verdict): 0 no, 1 recorded
    -- when the batch was analysed, 2 inferred afterwards (mark_learning_periods).
    learning INTEGER NOT NULL DEFAULT 0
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
-- Covering indexes for the dashboard counters and hourly activity: the
-- aggregates read these small indexes instead of the wide detection rows
-- (each row also stores its full JSON payload).
DROP INDEX IF EXISTS idx_detections_outcome;
CREATE INDEX IF NOT EXISTS idx_detections_summary
    ON detections(traffic_status, predicted_category, reconstruction_error, threshold);
CREATE INDEX IF NOT EXISTS idx_detections_time_outcome
    ON detections(detected_at, traffic_status, predicted_category);
-- Dashboard overview: holds every column the source- and time-scoped counters, the
-- device count and the attack-event grouping read, so they are answered from this
-- index (by time range) without touching the wide detection rows.
CREATE INDEX IF NOT EXISTS idx_detections_scope
    ON detections(detected_at, traffic_status, predicted_category, batch_id,
                  source_ip, destination_ip, reconstruction_error, threshold);
-- Lets the live-only panels find captured windows without scanning CSV rows.
CREATE INDEX IF NOT EXISTS idx_batches_mode ON batches(mode);
"""


# Category names of model bundles exported up to run final-02 and the names used since
# (see LEGACY_CLASS_NAMES in backend/detection/predictor.py).
RENAMED_CATEGORIES = {"SPOOFING": "MITM", "MIRAI": "MALWARE"}

# Which batches each dashboard source covers. A live capture of the loopback test
# environment is 'simulated' and is never counted as 'live'.
SOURCE_BATCHES = {
    "all": "1 = 1",
    "csv": "mode = 'csv'",
    "live": "mode = 'live' AND origin IS NOT 'simulated'",
    "simulated": "origin = 'simulated'",
}

# Attack records of one type from one device that follow each other within this many
# seconds belong to one attack event. A capture window is at most a few seconds long,
# so a full minute without such a record means that burst has ended.
ATTACK_EVENT_GAP_SECONDS = 60
# `detection_status` of a live batch above its limit that is not part of a sustained run
# (backend/detection/confirmation.py). It is stored as an anomaly without an attack category,
# so every attack figure leaves it out.
ISOLATED_STATUS = "Isolated anomaly"

# Batches judged while the live monitor learned normal traffic. They were compared with
# the strict default threshold only, so they carry no verdict and the dashboard leaves
# them out of every figure.
LEARNING_BATCHES = "SELECT id FROM batches WHERE learning > 0"
# The batches of one account (one parameter: the account id). Each account sees only
# the records it uploaded or captured.
ACCOUNT_BATCHES = "SELECT id FROM batches WHERE user_id = ?"


def utc_now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _stored_time(moment):
    """An aware datetime as text that orders correctly against the stored UTC timestamps."""
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")


def _scope(source="all", since=None, learning="exclude", user_id=None):
    """Conditions (each starting with AND) that limit detections `d` to a dashboard scope.

    `source` is a key of SOURCE_BATCHES; `since` is an aware datetime or None for all time.
    `learning` is "exclude" (records with a verdict, the default), "only" (records judged
    while normal traffic was being learned) or "include". `user_id` keeps the records of
    one account's workspace: the batches it uploaded or captured (None: every account).
    """
    condition, params = "", []
    if user_id is not None:
        condition += f" AND d.batch_id IN ({ACCOUNT_BATCHES})"
        params.append(user_id)
    if learning == "exclude":
        # One list of learning batches per query; batch_id is in the covering index.
        condition += f" AND d.batch_id NOT IN ({LEARNING_BATCHES})"
    elif learning == "only":
        condition += f" AND d.batch_id IN ({LEARNING_BATCHES})"
    if source != "all":
        # A primary-key probe per visited row; an IN list would be rebuilt for every
        # query from all batches of the source (one batch per captured window).
        condition += (" AND EXISTS (SELECT 1 FROM batches WHERE id = d.batch_id"
                      f" AND {SOURCE_BATCHES[source]})")
    if since is not None:
        condition += " AND d.detected_at >= ?"
        params.append(_stored_time(since))
    return condition, params


# Seconds a writer waits for another writer (live monitor, upload) before failing.
BUSY_TIMEOUT_SECONDS = 15


@contextmanager
def connection(path):
    """Yield a row-based connection and always close it."""
    con = sqlite3.connect(Path(path), timeout=BUSY_TIMEOUT_SECONDS)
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
        # Write-ahead logging lets the dashboard keep reading while the live
        # monitor or an upload writes. The setting is stored in the database file.
        con.execute("PRAGMA journal_mode = WAL")
        con.executescript(SCHEMA)
        # Databases created before the `origin` column existed gain it here;
        # their existing batches keep NULL (origin unknown).
        columns = {row["name"] for row in con.execute("PRAGMA table_info(batches)")}
        if "origin" not in columns:
            con.execute("ALTER TABLE batches ADD COLUMN origin TEXT")
        if "learning" not in columns:
            con.execute("ALTER TABLE batches ADD COLUMN learning INTEGER NOT NULL DEFAULT 0")
        con.execute("CREATE INDEX IF NOT EXISTS idx_batches_learning ON batches(id) WHERE learning > 0")
        con.execute("CREATE INDEX IF NOT EXISTS idx_batches_user ON batches(user_id)")
        # Detections stored before the class list named these two categories MITM and
        # MALWARE are renamed once, so history, filters and exports use one set of names.
        version = con.execute("PRAGMA user_version").fetchone()[0]
        if version < 1:
            for old, new in RENAMED_CATEGORIES.items():
                con.execute("UPDATE detections SET predicted_category = ? WHERE predicted_category = ?",
                            (new, old))
                con.execute("UPDATE detections SET detail_json = REPLACE(detail_json, ?, ?)"
                            " WHERE instr(detail_json, ?) > 0", (f'"{old}"', f'"{new}"', f'"{old}"'))
            con.execute("PRAGMA user_version = 1")
        if version < 2:
            # Batches stored with the per-record mark before the column existed.
            con.execute(
                "UPDATE batches SET learning = 1 WHERE learning = 0 AND id IN ("
                " SELECT batch_id FROM detections"
                " WHERE instr(detail_json, '\"judged_while_learning\"') > 0)")
            con.execute("PRAGMA user_version = 2")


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


def create_batch(path, user_id, mode, filename=None, rows=0, duration_ms=None, origin=None,
                 learning=False):
    with connection(path) as con:
        cursor = con.execute(
            "INSERT INTO batches (user_id, mode, filename, rows, duration_ms, created_at, origin, learning)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (user_id, mode, filename, rows, duration_ms, utc_now(), origin, 1 if learning else 0),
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


def data_fingerprint(path):
    """Cheap marker that changes whenever detections or batches are added or removed.

    Ids are AUTOINCREMENT (never reused) and detections are append-only apart
    from whole-batch deletion, which changes the batch count. Marking batches as
    judged while learning (or removing the marks) changes the count of marked ones.
    """
    with connection(path) as con:
        return tuple(con.execute(
            "SELECT (SELECT MAX(id) FROM detections), (SELECT MAX(id) FROM batches),"
            " (SELECT COUNT(*) FROM batches),"
            f" (SELECT COUNT(*) FROM ({LEARNING_BATCHES}))"
        ).fetchone())


def delete_batch(path, batch_id):
    """Remove a batch and (by cascade) its detections, e.g. after a failed upload."""
    with connection(path) as con:
        con.execute("DELETE FROM batches WHERE id = ?", (batch_id,))


def list_users(path):
    with connection(path) as con:
        rows = con.execute("SELECT id, username, created_at FROM users ORDER BY id").fetchall()
    return [dict(row) for row in rows]


def set_password(path, username, password_hash):
    with connection(path) as con:
        cursor = con.execute("UPDATE users SET password_hash = ? WHERE username = ?",
                             (password_hash, username))
        if cursor.rowcount == 0:
            raise ValueError(f"No user named {username!r}.")


def update_batch(path, batch_id, rows, duration_ms):
    with connection(path) as con:
        con.execute("UPDATE batches SET rows = ?, duration_ms = ? WHERE id = ?",
                    (rows, duration_ms, batch_id))


def summary(path, source="all", since=None, user_id=None):
    """Dashboard counters for one source and time range, one meaning per number.

    * attacks: the classifier assigned an attack category.
    * autoencoder_flagged: reconstruction error above the stored cutoff,
      whatever the classifier said.
    * unclassified: anomalies without a reported attack: the classifier said BENIGN, or the
      anomaly of a live capture was isolated (not part of a sustained run).
    * isolated: the isolated anomalies among them.
    * anomalous: attacks + unclassified (every record that is not NORMAL).
    * judged_while_learning: records of the scope left out of every figure because they
      were judged while the live monitor learned normal traffic (no verdict).
    """
    scope, params = _scope(source, since, user_id=user_id)
    learning_scope, learning_params = _scope(source, since, learning="only", user_id=user_id)
    batch_params = [] if since is None else [_stored_time(since)]
    with connection(path) as con:
        row = con.execute(f"""
            SELECT COUNT(*) AS total,
                   COALESCE(SUM(d.traffic_status = 'NORMAL'), 0) AS normal,
                   COALESCE(SUM(d.traffic_status = 'ANOMALY'), 0) AS anomalous,
                   COALESCE(SUM(d.traffic_status = 'ANOMALY'
                                AND d.predicted_category <> 'BENIGN'), 0) AS attacks,
                   COALESCE(SUM(d.traffic_status = 'ANOMALY'
                                AND d.predicted_category = 'BENIGN'), 0) AS unclassified,
                   COALESCE(SUM(d.reconstruction_error > d.threshold), 0) AS autoencoder_flagged,
                   MAX(d.detected_at) AS last_detection
            FROM detections AS d INDEXED BY idx_detections_scope
            WHERE 1 = 1{scope}
        """, params).fetchone()
        account = "" if user_id is None else " AND user_id = ?"
        batches = con.execute(
            f"SELECT COUNT(*) FROM batches WHERE learning = 0 AND {SOURCE_BATCHES[source]}{account}"
            f"{' AND created_at >= ?' if batch_params else ''}",
            ([] if user_id is None else [user_id]) + batch_params).fetchone()[0]
        judged_while_learning = con.execute(
            f"SELECT COUNT(*) FROM detections AS d INDEXED BY idx_detections_scope"
            f" WHERE 1 = 1{learning_scope}", learning_params).fetchone()[0]
        # Only the anomalies without an attack category are read for their status.
        isolated = con.execute(
            f"SELECT COUNT(*) FROM detections AS d INDEXED BY idx_detections_scope"
            f" WHERE d.traffic_status = 'ANOMALY' AND d.predicted_category = 'BENIGN'"
            f" AND d.detection_status = ?{scope}", (ISOLATED_STATUS, *params)).fetchone()[0]
    result = dict(row)
    result["isolated"] = isolated
    total = result["total"]
    result["batches"] = batches
    result["judged_while_learning"] = judged_while_learning
    result["anomaly_rate"] = result["anomalous"] / total if total else None
    result["attack_rate"] = result["attacks"] / total if total else None
    result["autoencoder_rate"] = result["autoencoder_flagged"] / total if total else None
    return result


def category_distribution(path, *, attacks_only=False, source="all", since=None, user_id=None):
    scope, params = _scope(source, since, user_id=user_id)
    attacks = " AND d.traffic_status = 'ANOMALY' AND d.predicted_category <> 'BENIGN'" if attacks_only else ""
    with connection(path) as con:
        rows = con.execute(f"""
            SELECT d.predicted_category AS category, COUNT(*) AS count
            FROM detections AS d INDEXED BY idx_detections_scope
            WHERE 1 = 1{attacks}{scope}
            GROUP BY d.predicted_category ORDER BY count DESC, category
        """, params).fetchall()
    return [dict(row) for row in rows]


# IST-aligned bucket widths of the dashboard activity chart, smallest first.
ACTIVITY_BUCKET_SECONDS = (300, 3600, 86400, 604800)
# With more buckets than this the width is raised (and weekly buckets keep only
# the most recent ones), so one chart stays readable at any stored-data span.
ACTIVITY_MAX_BUCKETS = 60


def _display_offset_seconds():
    """The IST offset in seconds (fixed: IST has no daylight saving)."""
    return int(DISPLAY_TIMEZONE.utcoffset(None).total_seconds())


def _bucket_start(moment, width_seconds):
    """The start of the IST-aligned bucket of `width_seconds` containing `moment`.

    Buckets start on the IST clock, like every time the pages show: adding the
    IST offset, flooring to the width and subtracting the offset again puts an
    hourly bucket at 22:00 IST rather than 22:30 (a UTC hour).
    """
    shifted = moment.timestamp() + _display_offset_seconds()
    start = (shifted // width_seconds) * width_seconds - _display_offset_seconds()
    return datetime.fromtimestamp(start, tz=timezone.utc)


def _stored_moment(text):
    """A stored `detected_at` value as an aware UTC datetime."""
    moment = datetime.fromisoformat(text)
    return moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)


def processing_activity(path, source="all", since=None, user_id=None, bucket_seconds=None):
    """Count records per IST-aligned time bucket covering the selected scope.

    Returns {"bucket_seconds": width, "buckets": rows}. Each row is one bucket:
    its UTC `start` instant and its `normal`, `unclassified` and `attacks`
    records, which are mutually exclusive, so their sum is every record
    analyzed in that bucket. The window is the selected time range; for all
    time it is the span of the stored records of the source. `bucket_seconds`
    fixes the width; None chooses the smallest width that keeps the chart
    within ACTIVITY_MAX_BUCKETS buckets.

    The times are processing times: when the detector analyzed each record.
    For a CSV upload that is when the file was processed, not when the traffic
    was originally observed.

    One range query per bucket reads only the covering (detected_at, status,
    category) index, which is several times faster than grouping by a text
    expression once the table holds hundreds of thousands of rows.
    """
    scope, scope_params = _scope(source, user_id=user_id)
    with connection(path) as con:
        if since is not None:
            first_moment, last_moment = since, datetime.now(timezone.utc)
        else:
            earliest, latest = con.execute(
                f"SELECT MIN(d.detected_at), MAX(d.detected_at)"
                f" FROM detections AS d INDEXED BY idx_detections_scope"
                f" WHERE 1 = 1{scope}", scope_params
            ).fetchone()
            if earliest is None:
                return {"bucket_seconds": ACTIVITY_BUCKET_SECONDS[-1], "buckets": []}
            first_moment, last_moment = _stored_moment(earliest), _stored_moment(latest)
        if bucket_seconds is None:
            span = (last_moment - first_moment).total_seconds()
            for candidate in ACTIVITY_BUCKET_SECONDS:
                bucket_seconds = candidate
                if span / candidate <= ACTIVITY_MAX_BUCKETS:
                    break
        width = timedelta(seconds=bucket_seconds)
        first = _bucket_start(first_moment, bucket_seconds)
        count = int((last_moment - first) / width) + 1
        overflow = count - ACTIVITY_MAX_BUCKETS
        if overflow > 0:  # only reachable with weekly buckets on very old data
            first += width * overflow
            count = ACTIVITY_MAX_BUCKETS
        buckets = []
        for index in range(count):
            start = first + width * index
            end = start + width
            normal, unclassified, attacks = con.execute(f"""
                SELECT COALESCE(SUM(d.traffic_status = 'NORMAL'), 0),
                       COALESCE(SUM(d.traffic_status = 'ANOMALY' AND d.predicted_category = 'BENIGN'), 0),
                       COALESCE(SUM(d.traffic_status = 'ANOMALY' AND d.predicted_category <> 'BENIGN'), 0)
                FROM detections AS d INDEXED BY idx_detections_scope
                WHERE d.detected_at >= ? AND d.detected_at < ?{scope}
            """, (start.strftime("%Y-%m-%dT%H:%M:%S"), end.strftime("%Y-%m-%dT%H:%M:%S"),
                  *scope_params)).fetchone()
            buckets.append({"start": start.strftime("%Y-%m-%dT%H:%M:%SZ"), "normal": normal,
                            "unclassified": unclassified, "attacks": attacks})
    return {"bucket_seconds": bucket_seconds, "buckets": buckets}


def batch_owner(path, batch_id):
    """The account that uploaded or captured a batch, or None when it does not exist."""
    with connection(path) as con:
        row = con.execute("SELECT user_id FROM batches WHERE id = ?", (batch_id,)).fetchone()
    return None if row is None else row["user_id"]


def batch_detections(path, batch_id):
    with connection(path) as con:
        rows = con.execute(
            "SELECT * FROM detections WHERE batch_id = ? ORDER BY id", (batch_id,)
        ).fetchall()
    return [dict(row) for row in rows]


def recent(path, limit=20, user_id=None):
    """The newest records with a verdict (for the new-anomaly alert), of one account if given."""
    account, params = ("", []) if user_id is None else (f" AND batch_id IN ({ACCOUNT_BATCHES})", [user_id])
    with connection(path) as con:
        rows = con.execute(
            f"SELECT * FROM detections WHERE batch_id NOT IN ({LEARNING_BATCHES}){account}"
            " ORDER BY id DESC LIMIT ?", (*params, limit)
        ).fetchall()
    return [dict(row) for row in rows]


def recent_suspicious(path, limit=10, source="all", since=None, user_id=None):
    """Get recent AE-flagged records of a scope with their recorded ingestion source.

    `source_mode` is 'csv', 'live' or 'simulated' (a live capture of the loopback
    test environment), so simulated traffic is never listed as a real capture.
    """
    scope, params = _scope(source, since, user_id=user_id)
    with connection(path) as con:
        rows = con.execute(f"""
            SELECT d.id, d.batch_id,
                   CASE WHEN b.origin = 'simulated' THEN 'simulated' ELSE b.mode END AS source_mode,
                   d.detected_at,
                   d.predicted_category, d.reconstruction_error, d.threshold, d.confidence,
                   d.source_ip, d.destination_ip, d.protocol
            FROM detections AS d INDEXED BY idx_detections_scope
            JOIN batches AS b ON b.id = d.batch_id
            WHERE d.traffic_status = 'ANOMALY'{scope}
            ORDER BY d.detected_at DESC, d.id DESC
            LIMIT ?
        """, (*params, limit)).fetchall()
    return [dict(row) for row in rows]


def records_by_source(path, since=None, user_id=None):
    """Stored records per ingestion source ('csv', 'live', 'simulated') in a time range."""
    scope, params = _scope("all", since, user_id=user_id)
    with connection(path) as con:
        rows = con.execute(f"""
            SELECT CASE WHEN b.origin = 'simulated' THEN 'simulated' ELSE b.mode END AS source,
                   COUNT(*) AS count
            FROM detections AS d INDEXED BY idx_detections_scope
            JOIN batches AS b ON b.id = d.batch_id
            WHERE 1 = 1{scope}
            GROUP BY source
        """, params).fetchall()
    counts = {source: 0 for source in SOURCE_BATCHES if source != "all"}
    counts.update({row["source"]: row["count"] for row in rows})
    return counts


def device_addresses(path, source="all", since=None, user_id=None):
    """Every address in a scope, and whether it sent a record classified as an attack.

    Addresses come from the records themselves (captures and CSV files that carry
    them); the caller decides which of them are devices on the monitored network.
    """
    scope, params = _scope(source, since, user_id=user_id)
    with connection(path) as con:
        pairs = con.execute(f"""
            SELECT d.source_ip, d.destination_ip,
                   MAX(d.traffic_status = 'ANOMALY' AND d.predicted_category <> 'BENIGN') AS attack
            FROM detections AS d INDEXED BY idx_detections_scope
            WHERE (d.source_ip IS NOT NULL OR d.destination_ip IS NOT NULL){scope}
            GROUP BY d.source_ip, d.destination_ip
        """, params).fetchall()
    attack_source = {}
    for source_ip, destination_ip, attack in pairs:
        if source_ip is not None:
            attack_source[source_ip] = attack_source.get(source_ip, False) or bool(attack)
        if destination_ip is not None:
            attack_source.setdefault(destination_ip, False)
    return [{"address": address, "attack_source": flagged}
            for address, flagged in sorted(attack_source.items())]


def flagged_records_by_address(path, source="all", since=None, user_id=None):
    """Flagged records per address in a scope, most associated first.

    A flagged record is an anomaly classified as an attack or left unclassified;
    isolated anomalies of a live capture are left out, because no attack is reported
    for them. An address is counted once per record it appears in, as
    source or as destination; a record whose two addresses are the same counts
    once. The caller decides which addresses are devices on the monitored
    network, so the association means appearance in flagged traffic, never a
    confirmed role.
    """
    scope, params = _scope(source, since, user_id=user_id)
    with connection(path) as con:
        pairs = con.execute(f"""
            SELECT d.source_ip, d.destination_ip, COUNT(*) AS count
            FROM detections AS d INDEXED BY idx_detections_scope
            WHERE d.traffic_status = 'ANOMALY'
              AND NOT (d.predicted_category = 'BENIGN' AND d.detection_status = ?)
              AND (d.source_ip IS NOT NULL OR d.destination_ip IS NOT NULL){scope}
            GROUP BY d.source_ip, d.destination_ip
        """, (ISOLATED_STATUS, *params)).fetchall()
    counts = {}
    for source_ip, destination_ip, count in pairs:
        for address in {source_ip, destination_ip}:
            if address is not None:
                counts[address] = counts.get(address, 0) + count
    return [{"address": address, "flagged": flagged}
            for address, flagged in sorted(counts.items(), key=lambda item: (-item[1], item[0]))]


def attack_events(path, source="all", since=None, user_id=None, gap_seconds=ATTACK_EVENT_GAP_SECONDS):
    """Count attack events per attack type in a scope, most frequent type first.

    Many records can belong to one attack, so records are grouped: an event is a run
    of attack records with the same attack type and the same origin in which no two
    consecutive records are more than `gap_seconds` apart. The origin is the source
    address, or the batch for records without one (CSV rows), so one upload gives at
    most one event per attack type.
    """
    scope, params = _scope(source, since, user_id=user_id)
    with connection(path) as con:
        # Oldest first, in the order of the index, so one pass can compare each record
        # with the previous record of the same origin and attack type.
        rows = con.execute(f"""
            SELECT d.source_ip, d.batch_id, d.predicted_category, d.detected_at
            FROM detections AS d INDEXED BY idx_detections_scope
            WHERE d.traffic_status = 'ANOMALY' AND d.predicted_category <> 'BENIGN'{scope}
            ORDER BY d.detected_at
        """, params)
        last_seen, events = {}, {}
        for source_ip, batch_id, category, detected_at in rows:
            run = (source_ip or f"batch {batch_id}", category)
            moment = datetime.fromisoformat(detected_at).timestamp()
            if run not in last_seen or moment - last_seen[run] > gap_seconds:
                events[category] = events.get(category, 0) + 1
            last_seen[run] = moment
    return [{"category": category, "count": count}
            for category, count in sorted(events.items(), key=lambda item: (-item[1], item[0]))]


def outcomes_by_source(path, source="all", since=None, user_id=None):
    """Outcome split ('normal', 'unclassified', 'attacks') per ingestion source."""
    scope, params = _scope(source, since, user_id=user_id)
    with connection(path) as con:
        rows = con.execute(f"""
            SELECT CASE WHEN b.origin = 'simulated' THEN 'simulated' ELSE b.mode END AS source,
                   COALESCE(SUM(d.traffic_status = 'NORMAL'), 0) AS normal,
                   COALESCE(SUM(d.traffic_status = 'ANOMALY' AND d.predicted_category = 'BENIGN'), 0) AS unclassified,
                   COALESCE(SUM(d.traffic_status = 'ANOMALY' AND d.predicted_category <> 'BENIGN'), 0) AS attacks
            FROM detections AS d INDEXED BY idx_detections_scope
            JOIN batches AS b ON b.id = d.batch_id
            WHERE 1 = 1{scope}
            GROUP BY source
        """, params).fetchall()
    order = {"live": 0, "simulated": 1, "csv": 2}
    items = [dict(row) for row in rows]
    return sorted(items, key=lambda item: order.get(item["source"], 99))


def attack_confidence_tiers(path, source="all", since=None, user_id=None):
    """Classified attacks grouped by category and ANN confidence tier."""
    scope, params = _scope(source, since, user_id=user_id)
    with connection(path) as con:
        rows = con.execute(f"""
            SELECT d.predicted_category AS category,
                   COALESCE(SUM(d.confidence >= 0.8), 0) AS high,
                   COALESCE(SUM(d.confidence >= 0.5 AND d.confidence < 0.8), 0) AS medium,
                   COALESCE(SUM(d.confidence IS NULL OR d.confidence < 0.5), 0) AS low
            FROM detections AS d INDEXED BY idx_detections_scope
            WHERE d.traffic_status = 'ANOMALY' AND d.predicted_category <> 'BENIGN'{scope}
            GROUP BY d.predicted_category
        """, params).fetchall()
    return sorted(
        [dict(row) for row in rows],
        key=lambda row: (-(row["high"] + row["medium"] + row["low"]), row["category"]),
    )


def pair_outcomes(path, source="all", since=None, user_id=None):
    """Outcome counts of every (sending address, receiving address) pair of the scope.

    Records without addresses (uploaded files) are left out.
    """
    scope, params = _scope(source, since, user_id=user_id)
    with connection(path) as con:
        pairs = con.execute(f"""
            SELECT d.source_ip, d.destination_ip,
                   COALESCE(SUM(d.traffic_status = 'NORMAL'), 0) AS normal,
                   COALESCE(SUM(d.traffic_status = 'ANOMALY' AND d.predicted_category = 'BENIGN'), 0) AS unclassified,
                   COALESCE(SUM(d.traffic_status = 'ANOMALY' AND d.predicted_category <> 'BENIGN'), 0) AS attacks
            FROM detections AS d INDEXED BY idx_detections_scope
            WHERE (d.source_ip IS NOT NULL OR d.destination_ip IS NOT NULL){scope}
            GROUP BY d.source_ip, d.destination_ip
        """, params).fetchall()
    return [dict(row) for row in pairs]


def device_outcomes(path, source="all", since=None, user_id=None, pairs=None):
    """Traffic outcome breakdown per IP address (deduplicated per record).

    `attacks` counts the suspected attack records an address sent or received;
    `attacks_sent` and `attacks_received` say which, so a page can tell the suspected
    attacker from its target. `pairs` is the result of `pair_outcomes` for the same
    scope, when the caller has it.
    """
    if pairs is None:
        pairs = pair_outcomes(path, source, since, user_id)
    totals = {}
    for pair in pairs:
        for address in {pair["source_ip"], pair["destination_ip"]}:
            if address is None:
                continue
            entry = totals.setdefault(address, {"address": address, "normal": 0, "unclassified": 0, "attacks": 0,
                                                "attacks_sent": 0, "attacks_received": 0})
            entry["normal"] += pair["normal"]
            entry["unclassified"] += pair["unclassified"]
            entry["attacks"] += pair["attacks"]
            if address == pair["source_ip"]:
                entry["attacks_sent"] += pair["attacks"]
            if address == pair["destination_ip"]:
                entry["attacks_received"] += pair["attacks"]
    return sorted(
        totals.values(),
        key=lambda row: (-(row["unclassified"] + row["attacks"]), -row["normal"], row["address"]),
    )


def conversation_outcomes(pairs, limit=6):
    """The conversations to show first: those with suspected attacks, then the busiest.

    A conversation is one direction of a pair of addresses (sender, receiver), so an
    attacker and its target stay apart from the target's answers. On a network without
    an attack the list is its main flows; an attack moves to the top. `count` is the
    number of conversations in the scope and `with_attacks` how many of them hold
    suspected attacks; `items` holds the first `limit`.
    """
    rows = [pair for pair in pairs if pair["source_ip"] and pair["destination_ip"]]
    rows.sort(key=lambda row: (-row["attacks"], -(row["normal"] + row["unclassified"] + row["attacks"]),
                               row["source_ip"], row["destination_ip"]))
    return {"count": len(rows), "with_attacks": sum(row["attacks"] > 0 for row in rows), "items": rows[:limit]}


def upload_outcomes(path, source="all", since=None, user_id=None, limit=6):
    """Outcome counts per uploaded file of the scope, newest first.

    Uploaded records carry no addresses, so the file is what they can be told apart by.
    `count` is the number of files in the scope and `with_attacks` how many of them hold
    suspected attacks; `items` holds the newest `limit`.
    """
    scope, params = _scope(source, since, user_id=user_id)
    with connection(path) as con:
        rows = con.execute(f"""
            SELECT b.id AS batch_id, b.filename, b.created_at,
                   COALESCE(SUM(d.traffic_status = 'NORMAL'), 0) AS normal,
                   COALESCE(SUM(d.traffic_status = 'ANOMALY' AND d.predicted_category = 'BENIGN'), 0) AS unclassified,
                   COALESCE(SUM(d.traffic_status = 'ANOMALY' AND d.predicted_category <> 'BENIGN'), 0) AS attacks
            FROM detections AS d INDEXED BY idx_detections_scope
            JOIN batches AS b ON b.id = d.batch_id
            WHERE b.mode = 'csv'{scope}
            GROUP BY b.id
            ORDER BY b.id DESC
        """, params).fetchall()
    return {"count": len(rows), "with_attacks": sum(row["attacks"] > 0 for row in rows),
            "items": [dict(row) for row in rows[:limit]]}


def connection_listing(conversations, uploads, outcome="all", order="volume", page=1, page_size=6):
    """Filter, sort and paginate directional conversations and uploaded files in a scope."""
    rows = [{**row, "kind": "connection"} for row in conversations["items"]]
    rows.extend({**row, "kind": "file"} for row in uploads["items"])
    for row in rows:
        row["total"] = row["normal"] + row["unclassified"] + row["attacks"]
    if outcome == "attack":
        rows = [row for row in rows if row["attacks"]]
    elif outcome == "unclassified":
        rows = [row for row in rows if row["unclassified"]]
    elif outcome == "normal":
        rows = [row for row in rows if row["normal"] == row["total"]]
    if order == "attacks":
        rows.sort(key=lambda row: (-row["attacks"], -row["total"]))
    elif order == "attack_share":
        rows.sort(key=lambda row: (-(row["attacks"] / row["total"] if row["total"] else 0), -row["total"]))
    else:
        rows.sort(key=lambda row: (-row["total"], -row["attacks"]))
    total = len(rows)
    pages = max(1, (total + page_size - 1) // page_size)
    page = min(page, pages)
    start = (page - 1) * page_size
    return {"items": rows[start:start + page_size], "total": total, "page": page,
            "page_size": page_size, "pages": pages, "outcome": outcome, "order": order}


def verdict_protocol_matrix(path, source="all", since=None, user_id=None, max_protocols=6):
    """Every record of the scope cross-tabulated by verdict and protocol.

    The rows are "Normal", "Unconfirmed" (anomalies without a reported attack) and one
    row per attack category, so the matrix has content on a network without an attack
    and shows the attacks beside the ordinary traffic when there are some. The busiest
    `max_protocols` protocols are columns; the others are added up under OTHER, which
    also holds records stored without a protocol.
    """
    scope, params = _scope(source, since, user_id=user_id)
    with connection(path) as con:
        rows = con.execute(f"""
            SELECT CASE WHEN d.traffic_status = 'NORMAL' THEN 'normal'
                        WHEN d.predicted_category = 'BENIGN' THEN 'unclassified'
                        ELSE 'attack' END AS kind,
                   CASE WHEN d.traffic_status = 'ANOMALY' AND d.predicted_category <> 'BENIGN'
                        THEN d.predicted_category END AS category,
                   COALESCE(NULLIF(UPPER(TRIM(d.protocol)), ''), 'OTHER') AS protocol,
                   COUNT(*) AS count
            FROM detections AS d INDEXED BY idx_detections_scope
            WHERE 1 = 1{scope}
            GROUP BY kind, category, protocol
        """, params).fetchall()
    if not rows:
        return {"protocols": [], "rows": []}

    protocol_totals = {}
    for row in rows:
        protocol_totals[row["protocol"]] = protocol_totals.get(row["protocol"], 0) + row["count"]
    ranked = sorted(protocol_totals, key=lambda name: (name == "OTHER", -protocol_totals[name], name))
    protocols = [name for name in ranked if name != "OTHER"][:max_protocols]
    overflow = set(ranked) - set(protocols)
    if overflow:
        protocols.append("OTHER")

    grouped = {}
    for row in rows:
        key = (row["kind"], row["category"])
        counts = grouped.setdefault(key, {name: 0 for name in protocols})
        counts["OTHER" if row["protocol"] in overflow else row["protocol"]] += row["count"]

    def entry(kind, category=None):
        counts = grouped.get((kind, category), {name: 0 for name in protocols})
        return {"kind": kind, "category": category, "total": sum(counts.values()), "counts": counts}

    attacks = sorted((entry("attack", category) for kind, category in grouped if kind == "attack"),
                     key=lambda item: (-item["total"], item["category"]))
    return {"protocols": protocols, "rows": [entry("normal"), entry("unclassified"), *attacks]}


def attack_category_breakdown(path, source="all", since=None, user_id=None):
    """Classified attack categories with record counts and mean ANN confidence."""
    scope, params = _scope(source, since, user_id=user_id)
    with connection(path) as con:
        rows = con.execute(f"""
            SELECT d.predicted_category AS category,
                   COUNT(*) AS count,
                   AVG(d.confidence) AS avg_confidence
            FROM detections AS d INDEXED BY idx_detections_scope
            WHERE d.traffic_status = 'ANOMALY' AND d.predicted_category <> 'BENIGN'{scope}
            GROUP BY d.predicted_category
        """, params).fetchall()
    return sorted(
        [{"category": row["category"], "count": row["count"],
          "avg_confidence": float(row["avg_confidence"]) if row["avg_confidence"] is not None else None}
         for row in rows],
        key=lambda item: (-item["count"], item["category"]),
    )


ERROR_RATIO_BANDS = {
    "<=0.5x": ("≤ 0.5×", "d.reconstruction_error <= 0.5 * d.threshold"),
    "0.5-1x": ("0.5–1×", "d.reconstruction_error > 0.5 * d.threshold AND d.reconstruction_error <= d.threshold"),
    "1-2x": ("1–2×", "d.reconstruction_error > d.threshold AND d.reconstruction_error <= 2.0 * d.threshold"),
    "2-10x": ("2–10×", "d.reconstruction_error > 2.0 * d.threshold AND d.reconstruction_error <= 10.0 * d.threshold"),
    ">10x": ("> 10×", "d.reconstruction_error > 10.0 * d.threshold"),
}


def error_ratio_buckets(path, source="all", since=None, user_id=None):
    """Distribution of Stage 1 reconstruction_error / threshold across 5 bands."""
    bands = [(key, label, condition) for key, (label, condition) in ERROR_RATIO_BANDS.items()]
    scope, params = _scope(source, since, user_id=user_id)
    select_parts = []
    for index, (_, _, cond) in enumerate(bands):
        select_parts.append(f"COALESCE(SUM(CASE WHEN {cond} AND d.traffic_status = 'NORMAL' THEN 1 ELSE 0 END), 0) AS n{index}")
        select_parts.append(f"COALESCE(SUM(CASE WHEN {cond} AND d.traffic_status = 'ANOMALY' AND d.predicted_category = 'BENIGN' THEN 1 ELSE 0 END), 0) AS u{index}")
        select_parts.append(f"COALESCE(SUM(CASE WHEN {cond} AND d.traffic_status = 'ANOMALY' AND d.predicted_category <> 'BENIGN' THEN 1 ELSE 0 END), 0) AS a{index}")
    with connection(path) as con:
        row = con.execute(
            f"SELECT {', '.join(select_parts)} FROM detections AS d INDEXED BY idx_detections_scope"
            f" WHERE d.threshold > 0 AND d.reconstruction_error IS NOT NULL{scope}",
            params,
        ).fetchone()
    return [
        {"key": key, "label": label, "normal": row[index * 3],
         "unclassified": row[index * 3 + 1], "attacks": row[index * 3 + 2]}
        for index, (key, label, _) in enumerate(bands)
    ]



# ------------------------------------------------- learning periods of earlier captures
# Until 2026-12-18 the page learned normal traffic for this long at every capture start,
# and batches judged meanwhile were stored without a mark.
LEGACY_LEARNING_SECONDS = 180


def find_learning_periods(path, seconds=LEGACY_LEARNING_SECONDS, gap_seconds=60, start_tolerance=30):
    """Learning periods of earlier live captures, found from the limits they produced.

    When a learning period ended, a new set of learned limits came into use: records
    started to carry a `threshold_source` with a limit no earlier record had used. In
    one capture (live records of one origin without a pause longer than `gap_seconds`)
    the first such record marks the end of a period that lasted `seconds`. A period is
    accepted only when it began within `start_tolerance` seconds of the capture's first
    record, because the page started learning when a capture started; any other is
    returned under "skipped" and left alone. Returns {"periods": [...], "skipped": [...]}
    with the batches each period covers. Nothing is changed.
    """
    with connection(path) as con:
        rows = con.execute(
            "SELECT d.batch_id, d.detected_at, d.threshold, d.traffic_status, d.predicted_category,"
            " b.origin, b.learning,"
            " json_extract(d.detail_json, '$.threshold_source') IS NOT NULL AS learned"
            " FROM detections AS d JOIN batches AS b ON b.id = d.batch_id"
            " WHERE b.mode = 'live' ORDER BY d.detected_at, d.id"
        ).fetchall()
        records_per_batch = dict(con.execute(
            "SELECT batch_id, COUNT(*) FROM detections GROUP BY batch_id").fetchall())

    captures, current = [], None
    for row in rows:
        moment = _stored_moment(row["detected_at"])
        if (current is None or row["origin"] != current["origin"]
                or (moment - current["end"]).total_seconds() > gap_seconds):
            current = {"origin": row["origin"], "start": moment, "end": moment, "rows": []}
            captures.append(current)
        current["end"] = moment
        current["rows"].append((moment, row))

    periods, skipped, seen = [], [], set()
    for capture in captures:
        ends = []
        for moment, row in capture["rows"]:
            if not row["learned"]:
                continue
            value = round(row["threshold"], 9)
            if value not in seen and (not ends or (moment - ends[-1]).total_seconds() > seconds):
                ends.append(moment)
            seen.add(value)
        for end in ends:
            start = end - timedelta(seconds=seconds)
            entry = {"origin": capture["origin"], "capture_start": capture["start"].isoformat(),
                     "start": start.isoformat(), "end": end.isoformat()}
            if abs((start - capture["start"]).total_seconds()) > start_tolerance:
                skipped.append({**entry, "reason": "did not begin when the capture began"})
                continue
            inside = [row for moment, row in capture["rows"] if start <= moment < end]
            counted = {}
            for row in inside:
                counted[row["batch_id"]] = counted.get(row["batch_id"], 0) + 1
            # A batch is marked only when every record of it lies inside the period.
            batch_ids = sorted(batch for batch, count in counted.items()
                               if count == records_per_batch.get(batch))
            unmarked = {batch for batch in batch_ids
                        if any(row["batch_id"] == batch and row["learning"] == 0 for row in inside)}
            periods.append({
                **entry,
                "records": len(inside),
                "anomalous": sum(row["traffic_status"] == "ANOMALY" for row in inside),
                "attacks": sum(row["traffic_status"] == "ANOMALY" and row["predicted_category"] != "BENIGN"
                               for row in inside),
                "batch_ids": batch_ids,
                "unmarked_batches": len(unmarked),
            })
    return {"periods": periods, "skipped": skipped}


def mark_learning_periods(path, periods):
    """Mark the batches of the given periods as judged while learning (inferred, value 2)."""
    batch_ids = sorted({batch for period in periods for batch in period["batch_ids"]})
    marked = 0
    with connection(path) as con:
        for start in range(0, len(batch_ids), 500):
            chunk = batch_ids[start:start + 500]
            cursor = con.execute(
                f"UPDATE batches SET learning = 2 WHERE learning = 0"
                f" AND id IN ({', '.join('?' * len(chunk))})", chunk)
            marked += cursor.rowcount
    return marked


def unmark_inferred_learning(path):
    """Undo mark_learning_periods: inferred batches count as ordinary records again."""
    with connection(path) as con:
        return con.execute("UPDATE batches SET learning = 0 WHERE learning = 2").rowcount


def backup_database(path, target):
    """A consistent copy of the database (SQLite's online backup), safe while it is in use."""
    target = Path(target)
    target.parent.mkdir(parents=True, exist_ok=True)
    source = sqlite3.connect(Path(path), timeout=BUSY_TIMEOUT_SECONDS)
    copy = sqlite3.connect(target)
    try:
        source.backup(copy)
    finally:
        copy.close()
        source.close()
    return target

# The history lists every stored record; a record judged while normal traffic was being
# learned is kept and marked, so the page can say it has no verdict.
WHILE_LEARNING_COLUMN = (f"CASE WHEN batch_id IN ({LEARNING_BATCHES}) THEN 1 ELSE 0 END"
                         " AS judged_while_learning")


def _history_filters(category, status, user_id, score_band, source, since):
    scope, params = _scope(source, since, learning="exclude" if score_band else "include", user_id=user_id)
    where = " WHERE 1 = 1" + scope
    if category:
        where += " AND d.predicted_category = ?"
        params.append(category)
    if status:
        where += " AND d.traffic_status = ?"
        params.append(status)
    if score_band:
        _, condition = ERROR_RATIO_BANDS[score_band]
        where += f" AND d.threshold > 0 AND d.reconstruction_error IS NOT NULL AND ({condition})"
    return where, params


def query(path, category=None, status=None, limit=100, offset=0, user_id=None,
          score_band=None, source="all", since=None):
    where, params = _history_filters(category, status, user_id, score_band, source, since)
    with connection(path) as con:
        total = con.execute(f"SELECT COUNT(*) FROM detections AS d{where}", params).fetchone()[0]
        rows = con.execute(
            f"SELECT d.*, {WHILE_LEARNING_COLUMN} FROM detections AS d{where} ORDER BY d.id DESC LIMIT ? OFFSET ?",
            [*params, limit, offset],
        ).fetchall()
    return {"total": total, "items": [dict(row) for row in rows]}


def all_matching(path, category=None, status=None, user_id=None, score_band=None, source="all", since=None):
    where, params = _history_filters(category, status, user_id, score_band, source, since)
    with connection(path) as con:
        rows = con.execute(f"SELECT d.*, {WHILE_LEARNING_COLUMN} FROM detections AS d{where} ORDER BY d.id",
                           params).fetchall()
    return [dict(row) for row in rows]


# The two sources of live batches: a real network and the test environment (simulated
# devices on loopback). The monitoring page shows one of them at a time, so a simulated
# attack is never counted in the figures of a real network.
LIVE_ORIGINS = {
    None: "",
    "network": " AND b.origin IS NOT 'simulated'",
    "simulated": " AND b.origin = 'simulated'",
}


def live_timeline(path, limit=60, user_id=None, origin=None):
    """Most recent captured windows, oldest first, for the monitoring charts.

    `origin` keeps the windows of one source: "network" or "simulated" (LIVE_ORIGINS).

    Only rows whose batch was recorded in `live` mode are returned: uploaded CSV
    batches are offline predictions and must never be shown as captured traffic.
    `threshold_basis` says which learned limit judged a window ("conversation",
    "device" or "overall", the limit of the whole network); it is None for the model's
    own threshold. Windows stored before
    device profiles existed say "conversation" through their `threshold_source`.
    `while_learning` is 1 for a window judged while normal traffic was being learned:
    it was compared with the strict default threshold and is no verdict.
    An isolated anomaly (`detection_status`) carries the classifier's suggestion as
    `candidate_category` and `candidate_confidence`.
    """
    with connection(path) as con:
        rows = con.execute(
            "SELECT d.id, d.traffic_status, d.predicted_category, d.detection_status,"
            " d.reconstruction_error,"
            " d.threshold, d.confidence, d.detected_at, d.source_ip, d.destination_ip,"
            " d.protocol, d.inference_ms, b.origin,"
            " json_extract(d.detail_json, '$.candidate_category') AS candidate_category,"
            " json_extract(d.detail_json, '$.candidate_confidence') AS candidate_confidence,"
            " COALESCE(json_extract(d.detail_json, '$.threshold_basis'),"
            "   CASE WHEN json_extract(d.detail_json, '$.threshold_source') IS NOT NULL"
            "   THEN 'conversation' END) AS threshold_basis,"
            " (b.learning > 0) AS while_learning"
            " FROM detections AS d"
            " JOIN batches AS b ON b.id = d.batch_id"
            f" WHERE b.mode = 'live'{LIVE_ORIGINS[origin]}{'' if user_id is None else ' AND b.user_id = ?'}"
            " ORDER BY d.id DESC LIMIT ?", (*([] if user_id is None else [user_id]), limit)
        ).fetchall()
    return [dict(row) for row in reversed(rows)]


def bucket_start(moment, width_seconds):
    """The start of the IST-aligned bucket of `width_seconds` containing `moment` (public)."""
    return _bucket_start(moment, width_seconds)


def live_activity(path, since, bucket_seconds, user_id=None, until=None, origin=None):
    """Captured batches per time bucket and verdict from `since` on, for the monitoring page.

    Every bucket from `since` to `until` (now) is returned, empty ones included, with its
    `normal`, `isolated` (above the limit but not part of a sustained run), `unclassified`
    (sustained, without an attack category) and `attacks` batches and the batches judged
    while normal traffic was learned (`learning`, no verdict). `categories` counts the suspected attacks
    per type, `totals` adds the buckets up. `attack_runs` groups the suspected attack batches
    into attacks (`live_attack_runs`). Only live captures are counted, of one account
    when `user_id` is given and of one source ("network" or "simulated") when `origin` is
    given. The grouping runs in SQLite, so a month costs one pass over
    the time index rather than one row per batch in Python.
    """
    until = until or datetime.now(timezone.utc)
    count = max(1, int((until - since).total_seconds() // bucket_seconds) + 1)
    start_text = since.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
    end_text = (since + timedelta(seconds=bucket_seconds * count)).astimezone(timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%S")
    account = LIVE_ORIGINS[origin] + ("" if user_id is None else " AND b.user_id = ?")
    account_params = [] if user_id is None else [user_id]
    with connection(path) as con:
        rows = con.execute(f"""
            SELECT CAST((julianday(d.detected_at) - julianday(?)) * 86400.0 / ? AS INTEGER) AS bucket,
                   COALESCE(SUM(b.learning = 0 AND d.traffic_status = 'NORMAL'), 0) AS normal,
                   COALESCE(SUM(b.learning = 0 AND d.traffic_status = 'ANOMALY'
                                AND d.predicted_category = 'BENIGN'), 0) AS unclassified,
                   COALESCE(SUM(b.learning = 0 AND d.traffic_status = 'ANOMALY'
                                AND d.predicted_category <> 'BENIGN'), 0) AS attacks,
                   COALESCE(SUM(b.learning > 0), 0) AS learning
            FROM detections AS d INDEXED BY idx_detections_scope
            JOIN batches AS b ON b.id = d.batch_id
            WHERE d.detected_at >= ? AND d.detected_at < ? AND b.mode = 'live'{account}
            GROUP BY bucket
        """, (start_text, bucket_seconds, start_text, end_text, *account_params)).fetchall()
        categories = con.execute(f"""
            SELECT d.predicted_category AS category, COUNT(*) AS count
            FROM detections AS d INDEXED BY idx_detections_scope
            JOIN batches AS b ON b.id = d.batch_id
            WHERE d.detected_at >= ? AND d.detected_at < ? AND b.mode = 'live' AND b.learning = 0{account}
              AND d.traffic_status = 'ANOMALY' AND d.predicted_category <> 'BENIGN'
            GROUP BY d.predicted_category ORDER BY count DESC, category
        """, (start_text, end_text, *account_params)).fetchall()
        # Isolated anomalies are stored without an attack category, like unclassified ones.
        # They are few, so they are counted apart instead of reading every row's status.
        isolated = con.execute(f"""
            SELECT CAST((julianday(d.detected_at) - julianday(?)) * 86400.0 / ? AS INTEGER) AS bucket,
                   COUNT(*) AS count
            FROM detections AS d INDEXED BY idx_detections_scope
            JOIN batches AS b ON b.id = d.batch_id
            WHERE d.detected_at >= ? AND d.detected_at < ? AND b.mode = 'live' AND b.learning = 0{account}
              AND d.traffic_status = 'ANOMALY' AND d.predicted_category = 'BENIGN'
              AND d.detection_status = ?
            GROUP BY bucket
        """, (start_text, bucket_seconds, start_text, end_text, *account_params, ISOLATED_STATUS)).fetchall()
        attack_rows = con.execute(f"""
            SELECT d.source_ip, d.destination_ip, d.detected_at, d.predicted_category,
                   json_extract(d.detail_json, '$.confirmation.basis') AS basis
            FROM detections AS d INDEXED BY idx_detections_scope
            JOIN batches AS b ON b.id = d.batch_id
            WHERE d.detected_at >= ? AND d.detected_at < ? AND b.mode = 'live' AND b.learning = 0{account}
              AND d.traffic_status = 'ANOMALY' AND d.predicted_category <> 'BENIGN'
            ORDER BY d.detected_at
        """, (start_text, end_text, *account_params)).fetchall()
    counted = {row["bucket"]: dict(row) for row in rows}
    for row in isolated:
        entry = counted.setdefault(row["bucket"], {})
        entry["isolated"] = row["count"]
        entry["unclassified"] = max(0, entry.get("unclassified", 0) - row["count"])
    keys = ("normal", "isolated", "unclassified", "attacks", "learning")
    buckets = []
    for index in range(count):
        entry = counted.get(index, {})
        start = since + timedelta(seconds=bucket_seconds * index)
        buckets.append({"start": start.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                        **{key: entry.get(key, 0) for key in keys}})
    return {
        "since": since.astimezone(timezone.utc).isoformat(),
        "bucket_seconds": bucket_seconds,
        "buckets": buckets,
        "categories": [dict(row) for row in categories],
        "totals": {key: sum(bucket[key] for bucket in buckets) for key in keys},
        "attack_runs": live_attack_runs(attack_rows),
    }


def live_attack_runs(rows, gap_seconds=ATTACK_EVENT_GAP_SECONDS):
    """Suspected attack batches of a capture grouped into attacks, for the monitoring page.

    Hundreds of batches can belong to one attack, so a count of batches reads as hundreds of
    attacks. An attack is a run of suspected attack batches of one device in which no two
    consecutive batches are more than `gap_seconds` apart (the gap of the dashboard's attack
    events). The device is the one the batches were confirmed for, as in the alert emails:
    the sender, or the target when many senders flooded one device. `rows` hold source_ip,
    destination_ip, detected_at, predicted_category and basis, oldest first.
    """
    last_seen, current, runs = {}, {}, []
    for row in rows:
        device = (row["destination_ip"] if row["basis"] == "destination" else row["source_ip"]) or "unknown"
        moment = datetime.fromisoformat(str(row["detected_at"])).timestamp()
        if device not in last_seen or moment - last_seen[device] > gap_seconds:
            current[device] = {"device": device, "started_at": row["detected_at"], "batches": 0, "types": {}}
            runs.append(current[device])
        run = current[device]
        run["batches"] += 1
        run["last_seen_at"] = row["detected_at"]
        run["types"][row["predicted_category"]] = run["types"].get(row["predicted_category"], 0) + 1
        last_seen[device] = moment
    latest = max(runs, key=lambda run: run["last_seen_at"]) if runs else None
    return {
        "count": len(runs),
        "devices": len({run["device"] for run in runs}),
        "batches": sum(run["batches"] for run in runs),
        "gap_seconds": gap_seconds,
        "latest": None if latest is None else {
            "device": latest["device"], "started_at": latest["started_at"],
            "last_seen_at": latest["last_seen_at"], "batches": latest["batches"],
            "type": max(latest["types"], key=latest["types"].get),
        },
    }


def live_monitor_stats(path, window=60, user_id=None, origin=None):
    """Counts over the most recent captured windows, used for the monitoring header."""
    with connection(path) as con:
        rows = con.execute(
            "SELECT d.traffic_status, d.predicted_category FROM detections AS d"
            " JOIN batches AS b ON b.id = d.batch_id"
            f" WHERE b.mode = 'live'{LIVE_ORIGINS[origin]}{'' if user_id is None else ' AND b.user_id = ?'}"
            " ORDER BY d.id DESC LIMIT ?", (*([] if user_id is None else [user_id]), window),
        ).fetchall()
    anomalies = sum(row["traffic_status"] == "ANOMALY" for row in rows)
    attacks = sum(row["traffic_status"] == "ANOMALY" and row["predicted_category"] != "BENIGN"
                  for row in rows)
    return {"window": len(rows), "anomalies": anomalies, "attacks": attacks}
