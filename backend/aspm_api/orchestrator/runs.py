"""Read-only access to `runs` / `scan_requests` / `run_events` in state.db (schema v3).

Standard library only. Opens the database with mode=ro and PRAGMA query_only, so this module cannot
write even by mistake, and it never runs the orchestrator's migration (that is the daemon's job).

The API never calls execute_job. Scan *requests* (INSERT into scan_requests) belong to WP5.

Mapping rules (CONTRACTS-001 sections 4, 5.4, 6.1 and CHANGELOG 1.1.0):
  runs.status running -> running; success -> completed; failed -> failed;
  timeout -> failed with error.code TIMEOUT. `queued` and `skipped` are never written by the
  orchestrator and are NOT mapped: such rows are not returned.
"""
from __future__ import annotations

import json
import sqlite3
import urllib.parse
from contextlib import contextmanager
from pathlib import Path
from datetime import datetime
from typing import Any, Iterator, Optional

from ..redaction import redact_text
from ..timeutil import parse_time, to_z_lenient

MIN_SCHEMA_VERSION = 3

STATUS_TO_API = {"running": "running", "success": "completed", "failed": "failed", "timeout": "failed"}
API_STATUS_TO_DB = {"running": ("running",), "completed": ("success",), "failed": ("failed", "timeout")}
VISIBLE_DB_STATUSES = tuple(STATUS_TO_API)

ENV_TO_API = {"prod": "production", "preprod": "preproduction"}
ENV_FROM_API = {v: k for k, v in ENV_TO_API.items()}
TRIGGER_TO_API = {"api": "user", "scheduler": "scheduler", "cli": "cli"}
API_TRIGGER_TO_DB = {"user": "api", "scheduler": "scheduler", "cli": "cli"}

# error.code values of a scan (CONTRACTS-001 5.4). REJECTED/EXPIRED belong to requests only.
RUN_ERROR_CODES = frozenset({"STEP_FAILED", "TIMEOUT", "INTERRUPTED", "IMPORT_FAILED", "UPSTREAM", "UNEXPECTED"})

SORT_COLUMNS = {"id": "r.id", "started_at": "r.started", "finished_at": "r.finished", "asset_id": "r.asset"}


class StateDbUnavailable(Exception):
    """state.db is missing, unreadable or older than schema v3. The message is safe to show."""


def env_to_api(value: Optional[str]) -> Optional[str]:
    return ENV_TO_API.get(value, value) if value else value


def open_state_ro(path: Path | str) -> sqlite3.Connection:
    p = Path(path)
    if not p.is_file():
        raise StateDbUnavailable("the orchestrator state database was not found")
    uri = "file:" + urllib.parse.quote(str(p.resolve())) + "?mode=ro"
    try:
        conn = sqlite3.connect(uri, uri=True, timeout=5)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA query_only=ON")
        version = conn.execute("PRAGMA user_version").fetchone()[0]
    except sqlite3.Error:
        raise StateDbUnavailable("the orchestrator state database could not be opened") from None
    if version < MIN_SCHEMA_VERSION:
        conn.close()
        raise StateDbUnavailable(
            f"the orchestrator state database is at schema v{version}; v{MIN_SCHEMA_VERSION} is "
            f"required (start the ASPM daemon once to migrate it)")
    return conn


@contextmanager
def state_ro(path: Path | str) -> Iterator[sqlite3.Connection]:
    conn = open_state_ro(path)
    try:
        yield conn
    except sqlite3.Error:
        raise StateDbUnavailable("the orchestrator state database could not be read") from None
    finally:
        conn.close()


# ------------------------------------------------------------------ mapping
def scan_key(run_id: int, request_id: Optional[int]) -> str:
    """Same rule as aspm.state.scan_key: req-<n> for a user request, run-<n> otherwise."""
    return f"req-{request_id}" if request_id else f"run-{run_id}"


def fallback_error_code(db_status: str, error_text: Optional[str]) -> str:
    """For runs without a terminal event (written before OC-1, or pruned events)."""
    if db_status == "timeout":
        return "TIMEOUT"
    if error_text and error_text.startswith("stale:"):
        return "INTERRUPTED"
    return "UNEXPECTED"


def _in_clause(n: int) -> str:
    return ",".join("?" * n)


def _batch_requests(conn: sqlite3.Connection, ids: list[int]) -> dict[int, sqlite3.Row]:
    if not ids:
        return {}
    rows = conn.execute(f"SELECT id, requested_by, created_at FROM scan_requests WHERE id IN ({_in_clause(len(ids))})",
                        ids).fetchall()
    return {r["id"]: r for r in rows}


def _batch_events(conn: sqlite3.Connection, keys: list[str]) -> tuple[dict[str, str], dict[str, dict]]:
    """(latest event time by scan key, data of the last scan.failed event by scan key)."""
    if not keys:
        return {}, {}
    marks = _in_clause(len(keys))
    last = {r["scan_key"]: r["last_at"] for r in conn.execute(
        f"SELECT scan_key, MAX(at) AS last_at FROM run_events WHERE scan_key IN ({marks}) GROUP BY scan_key", keys)}
    failed: dict[str, dict] = {}
    for r in conn.execute(
            f"SELECT scan_key, data FROM run_events WHERE scan_key IN ({marks}) AND type='scan.failed' "
            f"ORDER BY seq", keys):
        try:
            failed[r["scan_key"]] = json.loads(r["data"]) if r["data"] else {}
        except ValueError:
            failed[r["scan_key"]] = {}
    return last, failed


def rows_to_scans(conn: sqlite3.Connection, rows: list[sqlite3.Row]) -> list[dict[str, Any]]:
    rows = [r for r in rows if r["status"] in STATUS_TO_API]
    reqs = _batch_requests(conn, sorted({r["request_id"] for r in rows if r["request_id"]}))
    keys = [scan_key(r["id"], r["request_id"]) for r in rows]
    last_event, failed_event = _batch_events(conn, keys)
    return [_row_to_scan(r, reqs.get(r["request_id"]) if r["request_id"] else None,
                         last_event.get(k), failed_event.get(k)) for r, k in zip(rows, keys)]


def parse_time_safe(value: Optional[str]):
    try:
        return parse_time(value)
    except ValueError:
        return None


def _row_to_scan(r: sqlite3.Row, req: Optional[sqlite3.Row], last_event_at: Optional[str],
                 failed: Optional[dict]) -> dict[str, Any]:
    status = STATUS_TO_API[r["status"]]
    trigger = TRIGGER_TO_API.get(r["trigger_kind"], "cli")      # NULL = run written before OC-1 [PROPOSED]
    started, finished = r["started"], r["finished"]
    times = [t for t in (parse_time_safe(last_event_at), parse_time_safe(finished), parse_time_safe(started)) if t]
    error = None
    if status == "failed":
        code = (failed or {}).get("error_code")
        if r["status"] == "timeout":
            code = "TIMEOUT"
        elif code not in RUN_ERROR_CODES:
            code = fallback_error_code(r["status"], r["error"])
        message = redact_text(r["error"] or (failed or {}).get("error") or "The scan failed", 500)
        error = {"code": code, "message": message}
    return {
        "id": scan_key(r["id"], r["request_id"]),
        "run_id": r["id"],
        "trigger": trigger,
        "asset_id": r["asset"],
        "scanner": r["tool"],
        "profile": r["profile"],
        "environment": env_to_api(r["env"]),
        "target": r["target"],
        "requested_by": req["requested_by"] if req is not None else None,
        "requested_at": to_z_lenient(req["created_at"]) if req is not None else to_z_lenient(started),
        "status": status,
        "stage": r["stage"],
        "queue_reason": None,
        "progress": None,                      # stays null for every scanner in v1
        "started_at": to_z_lenient(started),
        "updated_at": to_z_lenient(max(times)) if times else None,
        "finished_at": to_z_lenient(finished),
        "attempt": r["attempt"],
        "exit_code": r["exit_code"],
        "error": error,
        "result": {
            "dojo_test_id": str(r["dojo_test_id"]) if r["dojo_test_id"] is not None else None,
            "findings_total": r["findings_total"],
        },
    }


# ------------------------------------------------------------------ queries
def list_runs(conn: sqlite3.Connection, *, asset: Optional[str] = None, tool: Optional[str] = None,
              status: Optional[str] = None, trigger: Optional[str] = None, sort: str = "-id",
              limit: int = 25, offset: int = 0) -> tuple[list[dict[str, Any]], int]:
    """One page of runs as Scan dicts, plus the total number of matching runs.

    status and trigger are API values (completed/failed/running, user/scheduler/cli).
    Unknown status or trigger values match nothing. `sort` is one of SORT_COLUMNS, optionally with '-'.
    """
    desc = sort.startswith("-")
    name = sort[1:] if desc else sort
    if name not in SORT_COLUMNS:
        raise ValueError(f"unsupported sort field {name!r}")
    where, args = [f"r.status IN ({_in_clause(len(VISIBLE_DB_STATUSES))})"], list(VISIBLE_DB_STATUSES)
    if asset:
        where.append("r.asset=?"); args.append(asset)
    if tool:
        where.append("r.tool=?"); args.append(tool)
    if status is not None:
        db = API_STATUS_TO_DB.get(status)
        if db is None:
            return [], 0
        where.append(f"r.status IN ({_in_clause(len(db))})"); args.extend(db)
    if trigger is not None:
        db_trigger = API_TRIGGER_TO_DB.get(trigger)
        if db_trigger is None:
            return [], 0
        if db_trigger == "cli":          # legacy rows (NULL) are reported as cli
            where.append("(r.trigger_kind='cli' OR r.trigger_kind IS NULL)")
        else:
            where.append("r.trigger_kind=?"); args.append(db_trigger)
    clause = " AND ".join(where)
    total = conn.execute(f"SELECT COUNT(*) FROM runs r WHERE {clause}", args).fetchone()[0]
    col = SORT_COLUMNS[name]
    order = f"{col} IS NULL, {col} {'DESC' if desc else 'ASC'}, r.id DESC"
    rows = conn.execute(f"SELECT r.* FROM runs r WHERE {clause} ORDER BY {order} LIMIT ? OFFSET ?",
                        [*args, limit, offset]).fetchall()
    return rows_to_scans(conn, rows), int(total)


def get_scan_by_run_id(conn: sqlite3.Connection, run_id: int) -> Optional[dict[str, Any]]:
    r = conn.execute("SELECT * FROM runs WHERE id=?", (run_id,)).fetchone()
    scans = rows_to_scans(conn, [r]) if r is not None else []
    return scans[0] if scans else None


def get_scan_by_request_id(conn: sqlite3.Connection, request_id: int) -> Optional[dict[str, Any]]:
    """The run of a user request, once the daemon has claimed it. None while it has no run row."""
    r = conn.execute("SELECT * FROM runs WHERE request_id=? ORDER BY id DESC LIMIT 1", (request_id,)).fetchone()
    scans = rows_to_scans(conn, [r]) if r is not None else []
    return scans[0] if scans else None


def last_success_by_asset(conn: sqlite3.Connection) -> dict[str, str]:
    """Latest successful run per asset (any tool), as Z strings."""
    best: dict[str, Any] = {}
    for r in conn.execute("SELECT asset, finished FROM runs WHERE status='success' AND finished IS NOT NULL"):
        t = parse_time_safe(r["finished"])
        if t and (r["asset"] not in best or t > best[r["asset"]]):
            best[r["asset"]] = t
    return {a: to_z_lenient(t) for a, t in best.items()}


def schema_version(path: Path | str) -> Optional[int]:
    """PRAGMA user_version of state.db, read-only; None if the file is missing or unreadable.
    Unlike open_state_ro this does not require v3: /system/info reports whatever is there."""
    p = Path(path)
    if not p.is_file():
        return None
    try:
        conn = sqlite3.connect("file:" + urllib.parse.quote(str(p.resolve())) + "?mode=ro", uri=True, timeout=5)
        try:
            return int(conn.execute("PRAGMA user_version").fetchone()[0])
        finally:
            conn.close()
    except sqlite3.Error:
        return None


def scan_counts(conn: sqlite3.Connection, since: datetime) -> dict[str, int]:
    """Outcomes since `since` (completed/failed by finish time) and the runs running now.
    [PROPOSED] `running` counts every running row, whatever its age."""
    out = {"completed": 0, "failed": 0, "running": 0}
    marks = _in_clause(len(VISIBLE_DB_STATUSES))
    for r in conn.execute(f"SELECT status, started, finished FROM runs WHERE status IN ({marks})",
                          list(VISIBLE_DB_STATUSES)):
        api = STATUS_TO_API[r["status"]]
        if api == "running":
            out["running"] += 1
            continue
        t = parse_time_safe(r["finished"] or r["started"])
        if t is not None and t >= since:
            out[api] += 1
    return out
