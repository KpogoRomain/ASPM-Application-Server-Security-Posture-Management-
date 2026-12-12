"""SQLite state store (WAL). Schema from handoff file 3, section 2.5."""
from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

SCHEMA_V1 = """
CREATE TABLE IF NOT EXISTS runs(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  asset TEXT NOT NULL, tool TEXT NOT NULL, profile TEXT NOT NULL,
  env TEXT, target TEXT,
  status TEXT NOT NULL CHECK(status IN
    ('queued','running','success','failed','timeout','skipped')),
  started TEXT, finished TEXT, exit_code INTEGER, attempt INTEGER DEFAULT 1,
  image_digest TEXT, tool_version TEXT, raw_path TEXT,
  dojo_test_id INTEGER, findings_total INTEGER, error TEXT);
CREATE INDEX IF NOT EXISTS idx_runs_asset_tool ON runs(asset, tool, profile, status);
CREATE TABLE IF NOT EXISTS assets_cache(
  name TEXT PRIMARY KEY, hash TEXT, last_seen TEXT, errors TEXT);
CREATE TABLE IF NOT EXISTS enrich_state(
  finding_id INTEGER PRIMARY KEY, cve_list_hash TEXT, epss REAL, kev INTEGER,
  score REAL, band TEXT, updated TEXT);
CREATE TABLE IF NOT EXISTS feed_state(
  feed TEXT PRIMARY KEY, fetched_at TEXT, checksum TEXT, record_count INTEGER);
"""

SCHEMA_V2 = """
CREATE TABLE IF NOT EXISTS system_jobs(
  name TEXT PRIMARY KEY, last_attempt TEXT, last_success TEXT, last_error TEXT);
CREATE TABLE IF NOT EXISTS alerts(
  key TEXT PRIMARY KEY, last_sent TEXT, subject TEXT, count INTEGER DEFAULT 0);
"""

# Schema v3 (OC-1, additive only): lets the web API request scans and follow them.
# Nothing here changes how the CLI or the scheduler behave; every new run column is nullable.
V3_RUN_COLUMNS = (("stage", "TEXT"), ("trigger_kind", "TEXT"), ("request_id", "INTEGER"))

SCHEMA_V3 = """
CREATE TABLE IF NOT EXISTS scan_requests(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  asset TEXT NOT NULL, tool TEXT NOT NULL, profile TEXT NOT NULL, target TEXT,
  requested_by TEXT, api_request_id TEXT,
  status TEXT NOT NULL DEFAULT 'requested' CHECK(status IN
    ('requested','queued','claimed','rejected','expired')),
  queue_reason TEXT,
  run_id INTEGER REFERENCES runs(id) ON DELETE SET NULL,
  created_at TEXT NOT NULL, updated_at TEXT NOT NULL, error TEXT);
CREATE INDEX IF NOT EXISTS idx_scan_requests_status ON scan_requests(status, id);
CREATE INDEX IF NOT EXISTS idx_runs_request ON runs(request_id);
CREATE TABLE IF NOT EXISTS run_events(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  scan_key TEXT NOT NULL, seq INTEGER NOT NULL, at TEXT NOT NULL,
  type TEXT NOT NULL, data TEXT,
  UNIQUE(scan_key, seq));
"""


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def connect(path: Path) -> sqlite3.Connection:
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path))
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    _migrate(conn)
    return conn


def _migrate(conn: sqlite3.Connection) -> None:
    version = conn.execute("PRAGMA user_version").fetchone()[0]
    if version < 1:
        conn.executescript(SCHEMA_V1)
        conn.execute("PRAGMA user_version=1")
        conn.commit()
    if version < 2:
        conn.executescript(SCHEMA_V2)
        conn.execute("PRAGMA user_version=2")
        conn.commit()
    if version < 3:
        _migrate_v3(conn)


def _migrate_v3(conn: sqlite3.Connection) -> None:
    """Add the OC-1 columns and tables. Safe to run again: it only adds what is missing."""
    have = {r[1] for r in conn.execute("PRAGMA table_info(runs)")}
    for name, decl in V3_RUN_COLUMNS:
        if name not in have:
            conn.execute(f"ALTER TABLE runs ADD COLUMN {name} {decl}")
    conn.executescript(SCHEMA_V3)
    conn.execute("PRAGMA user_version=3")
    conn.commit()


def upsert_asset_cache(conn: sqlite3.Connection, name: str, digest: str,
                       errors: list[str]) -> None:
    conn.execute(
        "INSERT INTO assets_cache(name,hash,last_seen,errors) VALUES(?,?,?,?) "
        "ON CONFLICT(name) DO UPDATE SET hash=excluded.hash, "
        "last_seen=excluded.last_seen, errors=excluded.errors",
        (name, digest, now_iso(), json.dumps(errors)))
    conn.commit()


def known_assets(conn: sqlite3.Connection) -> set[str]:
    return {r["name"] for r in conn.execute("SELECT name FROM assets_cache")}


# ------------------------------------------------------------------ runs
def insert_run(conn: sqlite3.Connection, commit: bool = True, **fields) -> int:
    cols = ",".join(fields)
    marks = ",".join("?" * len(fields))
    cur = conn.execute(f"INSERT INTO runs({cols}) VALUES({marks})", tuple(fields.values()))
    if commit:
        conn.commit()
    return int(cur.lastrowid)


def update_run(conn: sqlite3.Connection, run_id: int, **fields) -> None:
    sets = ",".join(f"{k}=?" for k in fields)
    conn.execute(f"UPDATE runs SET {sets} WHERE id=?", (*fields.values(), run_id))
    conn.commit()


def get_run(conn: sqlite3.Connection, run_id: int):
    return conn.execute("SELECT * FROM runs WHERE id=?", (run_id,)).fetchone()


def list_runs(conn: sqlite3.Connection, asset=None, tool=None, limit: int = 20):
    q, args = "SELECT * FROM runs WHERE 1=1", []
    if asset:
        q += " AND asset=?"; args.append(asset)
    if tool:
        q += " AND tool=?"; args.append(tool)
    q += " ORDER BY id DESC LIMIT ?"; args.append(limit)
    return conn.execute(q, args).fetchall()


def running_rows(conn: sqlite3.Connection):
    return conn.execute("SELECT * FROM runs WHERE status='running'").fetchall()


def recover_stale(conn: sqlite3.Connection, older_than_hours: int = 12,
                  now: datetime | None = None, commit: bool = True) -> int:
    """Rows stuck in 'running' (crash, power loss) must not block the gate forever."""
    now = now or datetime.now(timezone.utc)
    n = 0
    for r in running_rows(conn):
        started = datetime.fromisoformat(r["started"]) if r["started"] else None
        if started and started.tzinfo is None:          # tolerate naive timestamps (treat as UTC)
            started = started.replace(tzinfo=timezone.utc)
        if started and (now - started).total_seconds() > older_than_hours * 3600:
            msg = "stale: marked failed after crash or restart"
            conn.execute("UPDATE runs SET status='failed', finished=?, error=? WHERE id=?",
                         (now_iso(), msg, r["id"]))
            n += 1
            try:        # OC-1: followers of this scan must see that it ended (never blocks recovery)
                keys = r.keys()
                append_event(conn, scan_key(r["id"], r["request_id"] if "request_id" in keys else None),
                             "scan.failed",
                             {"status": "failed", "stage": r["stage"] if "stage" in keys else None,
                              "error_code": "INTERRUPTED", "error": msg}, commit=False)
            except sqlite3.Error:
                pass
    if commit:
        conn.commit()
    return n


def upsert_enrich_state(conn: sqlite3.Connection, finding_id: int, cve_hash: str, epss,
                        kev: bool, score: float, band: str, commit: bool = False) -> None:
    conn.execute(
        "INSERT INTO enrich_state(finding_id,cve_list_hash,epss,kev,score,band,updated) "
        "VALUES(?,?,?,?,?,?,?) ON CONFLICT(finding_id) DO UPDATE SET "
        "cve_list_hash=excluded.cve_list_hash, epss=excluded.epss, kev=excluded.kev, "
        "score=excluded.score, band=excluded.band, updated=excluded.updated",
        (finding_id, cve_hash, epss, 1 if kev else 0, round(score, 2), band, now_iso()))
    if commit:
        conn.commit()


# ------------------------------------------------------- scheduler helpers
def job_history(conn: sqlite3.Connection, asset: str, tool: str, profile: str, target: str) -> dict:
    """What the scheduler needs to know about one job's past."""
    rows = conn.execute(
        "SELECT status, finished FROM runs WHERE asset=? AND tool=? AND profile=? AND target=? "
        "ORDER BY id DESC LIMIT 50", (asset, tool, profile, target)).fetchall()
    hist = {"running": False, "last_success": None, "last_finish": None, "consecutive_failures": 0}
    counting = True
    for r in rows:
        if r["status"] == "running":
            hist["running"] = True
            continue
        fin = datetime.fromisoformat(r["finished"]) if r["finished"] else None
        if fin and fin.tzinfo is None:
            fin = fin.replace(tzinfo=timezone.utc)
        if hist["last_finish"] is None and fin:
            hist["last_finish"] = fin
        if r["status"] == "success":
            hist["last_success"] = hist["last_success"] or fin
            counting = False
        elif counting and r["status"] in ("failed", "timeout"):
            hist["consecutive_failures"] += 1
        if hist["last_success"] and not counting:
            break
    return hist


def last_error(conn: sqlite3.Connection, asset: str, tool: str, profile: str, target: str):
    r = conn.execute("SELECT error FROM runs WHERE asset=? AND tool=? AND profile=? AND target=? "
                     "AND status IN ('failed','timeout') ORDER BY id DESC LIMIT 1",
                     (asset, tool, profile, target)).fetchone()
    return r["error"] if r else None


def get_system_job(conn: sqlite3.Connection, name: str):
    return conn.execute("SELECT * FROM system_jobs WHERE name=?", (name,)).fetchone()


def set_system_job(conn: sqlite3.Connection, name: str, ok: bool, error: str | None = None) -> None:
    now = now_iso()
    conn.execute(
        "INSERT INTO system_jobs(name,last_attempt,last_success,last_error) VALUES(?,?,?,?) "
        "ON CONFLICT(name) DO UPDATE SET last_attempt=excluded.last_attempt, "
        "last_success=CASE WHEN ? THEN excluded.last_success ELSE system_jobs.last_success END, "
        "last_error=excluded.last_error",
        (name, now, now if ok else None, None if ok else error, 1 if ok else 0))
    conn.commit()


def alert_last_sent(conn: sqlite3.Connection, key: str):
    r = conn.execute("SELECT last_sent FROM alerts WHERE key=?", (key,)).fetchone()
    return datetime.fromisoformat(r["last_sent"]) if r else None


def record_alert(conn: sqlite3.Connection, key: str, subject: str) -> None:
    conn.execute("INSERT INTO alerts(key,last_sent,subject,count) VALUES(?,?,?,1) "
                 "ON CONFLICT(key) DO UPDATE SET last_sent=excluded.last_sent, "
                 "subject=excluded.subject, count=alerts.count+1", (key, now_iso(), subject))
    conn.commit()


def prune_runs(conn: sqlite3.Connection, older_than_days: int) -> int:
    cutoff = (datetime.now(timezone.utc) - timedelta(days=older_than_days)).isoformat(timespec="seconds")
    cur = conn.execute("DELETE FROM runs WHERE status != 'running' AND "
                       "COALESCE(finished, started) < ?", (cutoff,))
    pruned = cur.rowcount
    # OC-1: finished scan requests and old events follow the same retention as the runs
    conn.execute("DELETE FROM scan_requests WHERE status NOT IN ('requested','queued') AND updated_at < ?",
                 (cutoff,))
    conn.execute("DELETE FROM run_events WHERE at < ?", (cutoff,))
    conn.commit()
    return pruned


# ---- OC-1: scan events (additive; used by the pipeline, the request poller and the API) ----

def scan_key(run_id: int, request_id: int | None = None) -> str:
    """Stable id of a scan's event stream: req-<n> for a user request, run-<n> otherwise."""
    return f"req-{request_id}" if request_id else f"run-{run_id}"


def append_event(conn: sqlite3.Connection, key: str, event_type: str,
                 data: dict | None = None, commit: bool = True) -> int:
    """Append one event to a scan's stream and return its sequence number (1, 2, 3, ...).

    One INSERT..SELECT computes the next number, and UNIQUE(scan_key, seq) rejects a duplicate,
    so two writers can never produce the same sequence number."""
    payload = json.dumps(data, separators=(",", ":"), sort_keys=True) if data is not None else None
    cur = conn.execute(
        "INSERT INTO run_events(scan_key,seq,at,type,data) "
        "SELECT ?, COALESCE(MAX(seq),0)+1, ?, ?, ? FROM run_events WHERE scan_key=?",
        (key, now_iso(), event_type, payload, key))
    seq = conn.execute("SELECT seq FROM run_events WHERE id=?", (cur.lastrowid,)).fetchone()[0]
    if commit:
        conn.commit()
    return seq


def list_events(conn: sqlite3.Connection, key: str, after_seq: int = 0, limit: int = 500) -> list[dict]:
    """Events of one scan after `after_seq`, oldest first (used to replay after a reconnect)."""
    rows = conn.execute("SELECT seq,at,type,data FROM run_events WHERE scan_key=? AND seq>? "
                        "ORDER BY seq LIMIT ?", (key, after_seq, limit)).fetchall()
    return [{"sequence": r["seq"], "occurred_at": r["at"], "event_type": r["type"],
             "data": json.loads(r["data"]) if r["data"] else {}} for r in rows]


def set_run_stage(conn: sqlite3.Connection, run_id: int, request_id: int | None,
                  stage: str, message: str | None = None) -> None:
    """Record the run's current stage and the matching event in one commit."""
    conn.execute("UPDATE runs SET stage=? WHERE id=?", (stage, run_id))
    append_event(conn, scan_key(run_id, request_id), "scan.stage_changed",
                 {"stage": stage, "message": message}, commit=False)
    conn.commit()
