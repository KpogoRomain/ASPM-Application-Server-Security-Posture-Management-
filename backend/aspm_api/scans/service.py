"""Scan service: creates scan requests and reads scans, from state.db (OC-1 tables) only.

The API never executes a scan. create() validates through aspm.scan_requests.create_request (the same
function the daemon re-runs) and inserts one scan_requests row; the daemon is the only executor.
"""
from __future__ import annotations

import json
import logging
import sqlite3
from typing import Callable, Optional, Protocol

from aspm.scan_requests import RequestRejected, create_request
from aspm.state import list_events

from .errors import ScanApiError
from datetime import date, datetime
from pathlib import Path

from .logs import read_chunk, resolve_log_path
from .events import to_wire
from .mapping import ENVIRONMENT, build_scan, event_key_of, parse_scan_id, status_and_stage
from .redaction import Redactor

log = logging.getLogger(__name__)

SORT_FIELDS = ("requested_at", "started_at", "finished_at")
DEFAULT_SORT = "-requested_at"
MAX_PAGE_SIZE = 200
STATUSES = ("requested", "queued", "running", "completed", "failed", "cancelled")   # cancelled: never produced in v1
TRIGGERS = ("user", "scheduler", "cli")

_RUN_STATUS_SQL = ("CASE {c} WHEN 'running' THEN 'running' WHEN 'success' THEN 'completed' "
                   "WHEN 'queued' THEN 'queued' ELSE 'failed' END")
# One row per scan, with the API status computed exactly as mapping.status_and_stage does, so that the
# list can filter and sort in SQL. A run started from a request is listed once, as the request.
_SCANS_SQL = f"""
SELECT 'req' AS kind, sr.id AS n, sr.asset AS asset, sr.tool AS tool, 'user' AS trig,
       sr.created_at AS requested_at, ru.started AS started_at,
       CASE WHEN ru.id IS NOT NULL THEN ru.finished
            WHEN sr.status IN ('rejected','expired') THEN sr.updated_at END AS finished_at,
       CASE WHEN ru.id IS NOT NULL THEN {_RUN_STATUS_SQL.format(c='ru.status')}
            WHEN sr.status = 'queued' THEN 'queued'
            WHEN sr.status IN ('rejected','expired') THEN 'failed'
            ELSE 'requested' END AS st
FROM scan_requests sr
LEFT JOIN runs ru ON ru.id = COALESCE(sr.run_id, (SELECT MAX(id) FROM runs WHERE request_id = sr.id))
UNION ALL
SELECT 'run', ru.id, ru.asset, ru.tool,
       CASE ru.trigger_kind WHEN 'api' THEN 'user' WHEN 'scheduler' THEN 'scheduler' ELSE 'cli' END,
       ru.started, ru.started, ru.finished, {_RUN_STATUS_SQL.format(c='ru.status')}
FROM runs ru
WHERE ru.request_id IS NULL OR ru.request_id NOT IN (SELECT id FROM scan_requests)
"""

# errors.json: request_rejection_codes_to_api (a test compares this with the contract file)
POLICY_DETAIL_CODES = ("ASSET_INVALID", "ASSET_PAUSED", "TOOL_UNKNOWN", "TOOL_NOT_ENABLED",
                       "PROFILE_NOT_ALLOWED", "TARGET_INVALID", "TARGET_REQUIRED",
                       "AUTHORIZATION_REQUIRED", "AUTHORIZATION_EXPIRED")


class AuditSink(Protocol):
    """WP3 audit_record, IF-1: (action, resource_type, resource_id, outcome, metadata)."""
    def record(self, action: str, resource_type: str, resource_id: Optional[str], outcome: str,
               metadata: dict) -> None: ...


class ScanLinkRecorder(Protocol):
    """IF-1 [PROPOSED]: WP3 stores (scan id, user, API request id) in scan_request_links."""
    def record_scan_link(self, scan_id: str, user_id: str, api_request_id: str) -> None: ...


def reject_to_api_error(e: RequestRejected) -> ScanApiError:
    """errors.json: ASSET_NOT_FOUND -> NOT_FOUND, DUPLICATE -> CONFLICT, everything else -> SCAN_POLICY_VIOLATION."""
    if e.code == "ASSET_NOT_FOUND":
        return ScanApiError("NOT_FOUND", e.message)
    if e.code == "DUPLICATE":
        return ScanApiError("CONFLICT", e.message)
    detail = {"code": e.code, "reason": e.message}
    if e.choices:
        detail["choices"] = list(e.choices)
    return ScanApiError("SCAN_POLICY_VIOLATION", e.message, [detail])


class ScanService:
    def __init__(self, *, connect: Callable[[], sqlite3.Connection], assets: Callable[[], list],
                 manifests: Callable[[], dict], audit: Optional[AuditSink] = None,
                 links: Optional[ScanLinkRecorder] = None, redact: Optional[Callable] = None,
                 runs_dir: Optional[Callable[[], Path]] = None,
                 raw_retention_days: Optional[Callable[[], int]] = None):
        self._connect, self._assets, self._manifests = connect, assets, manifests
        self._runs_dir, self._retention = runs_dir, raw_retention_days
        self._audit, self._links = audit, links
        self._redact = redact or Redactor()

    # ------------------------------------------------------------------ connection
    def _open(self) -> sqlite3.Connection:
        try:
            conn = self._connect()
            version = conn.execute("PRAGMA user_version").fetchone()[0]
        except sqlite3.Error as e:
            log.error("state.db unavailable: %s", e)
            raise ScanApiError("UPSTREAM_UNAVAILABLE", "the scan state database is unavailable",
                               [{"source": "state_db"}])
        if version < 3:
            conn.close()
            raise ScanApiError("UPSTREAM_UNAVAILABLE",
                               "the scan state database has not been upgraded yet (start the ASPM daemon once)",
                               [{"source": "state_db"}])
        return conn

    # ------------------------------------------------------------------ create
    def create(self, *, asset_id: str, scanner: str, profile: str, target: Optional[str],
               user_id: str, api_request_id: str) -> dict:
        try:
            assets, manifests = self._assets(), self._manifests()
        except ScanApiError:
            raise
        except Exception as e:                      # unreadable assets.json / manifests: never leak paths
            log.error("orchestrator data unavailable: %s", e)
            raise ScanApiError("UPSTREAM_UNAVAILABLE", "the asset inventory is unavailable",
                               [{"source": "orchestrator"}])
        conn = self._open()
        try:
            try:
                row = create_request(conn, assets, manifests, asset=asset_id, tool=scanner, profile=profile,
                                     target=target, requested_by=user_id, api_request_id=api_request_id)
            except RequestRejected as e:
                err = reject_to_api_error(e)
                self._audit_record("scan.request", "asset", asset_id, "failure",
                                   {"asset_id": asset_id, "scanner": scanner, "profile": profile,
                                    "target": target, "reason": e.code})
                raise err
            except sqlite3.Error as e:
                log.error("scan request insert failed: %s", e)
                raise ScanApiError("UPSTREAM_UNAVAILABLE", "the scan state database is unavailable",
                                   [{"source": "state_db"}])
            scan = self._assemble(conn, [(row, None)])[0]
        finally:
            conn.close()
        self._after_create(scan, user_id, api_request_id, row)
        return scan

    def _after_create(self, scan: dict, user_id: str, api_request_id: str, row) -> None:
        """The request is already stored; a failing link or audit write is logged, never undone."""
        if self._links is not None:
            try:
                self._links.record_scan_link(scan["id"], user_id, api_request_id)
            except Exception:
                log.exception("could not record the user link for %s", scan["id"])
        self._audit_record("scan.request", "scan", scan["id"], "success",
                           {"asset_id": scan["asset_id"], "scanner": scan["scanner"],
                            "profile": scan["profile"], "target": scan["target"],
                            "environment": scan["environment"]})

    def _audit_record(self, action: str, resource_type: str, resource_id: Optional[str], outcome: str,
                      metadata: dict) -> None:
        if self._audit is None:
            return
        try:
            self._audit.record(action, resource_type, resource_id, outcome, metadata)
        except Exception:
            log.exception("audit write failed for %s", action)

    # ------------------------------------------------------------------ read
    def _find(self, conn, scan_id: str):
        """(request row, run row) of a scan id (req-<n> or run-<n>); NOT_FOUND when neither exists."""
        parsed = parse_scan_id(scan_id)
        if parsed is None:
            raise ScanApiError("NOT_FOUND", "scan not found")
        kind, n = parsed
        req = run = None
        if kind == "req":
            req = conn.execute("SELECT * FROM scan_requests WHERE id=?", (n,)).fetchone()
            run = self._run_of_request(conn, req) if req is not None else \
                conn.execute("SELECT * FROM runs WHERE request_id=? ORDER BY id DESC LIMIT 1", (n,)).fetchone()
        else:
            run = conn.execute("SELECT * FROM runs WHERE id=?", (n,)).fetchone()
            if run is not None and run["request_id"]:
                req = conn.execute("SELECT * FROM scan_requests WHERE id=?", (run["request_id"],)).fetchone()
        if req is None and run is None:
            raise ScanApiError("NOT_FOUND", "scan not found")
        return req, run

    def get(self, scan_id: str) -> dict:
        conn = self._open()
        try:
            req, run = self._find(conn, scan_id)
            return self._assemble(conn, [(req, run)])[0]
        except sqlite3.Error as e:
            log.error("scan read failed: %s", e)
            raise ScanApiError("UPSTREAM_UNAVAILABLE", "the scan state database is unavailable",
                               [{"source": "state_db"}])
        finally:
            conn.close()

    def stream_key(self, scan_id: str) -> str:
        """The event stream of a scan (req-<n> or run-<n> give the same one); NOT_FOUND if the scan is unknown."""
        conn = self._open()
        try:
            req, run = self._find(conn, scan_id)
            return event_key_of(req, run)
        except sqlite3.Error as e:
            log.error("scan read failed: %s", e)
            raise ScanApiError("UPSTREAM_UNAVAILABLE", "the scan state database is unavailable",
                               [{"source": "state_db"}])
        finally:
            conn.close()

    def events_after(self, scan_id: str, after_seq: int, limit: int = 200) -> tuple[list[dict], bool]:
        """(contract events after a sequence, scan finished?). Opens its own short connection every call."""
        conn = self._open()
        try:
            try:
                req, run = self._find(conn, scan_id)
            except ScanApiError:                       # pruned while streaming: nothing more will come
                return [], True
            key = event_key_of(req, run)
            wire = [w for w in (to_wire(key, e, self._redact) for e in list_events(conn, key, after_seq, limit))
                    if w is not None]
            status, _ = status_and_stage(req, run, None)
            return wire, status in ("completed", "failed")
        except sqlite3.Error as e:
            log.error("event read failed: %s", e)
            raise ScanApiError("UPSTREAM_UNAVAILABLE", "the scan state database is unavailable",
                               [{"source": "state_db"}])
        finally:
            conn.close()

    def read_log(self, scan_id: str, offset: int = 0) -> dict:
        """Redacted run.log text from a byte offset: {text, next_offset, complete} (openapi ScanLogChunk)."""
        conn = self._open()
        try:
            req, run = self._find(conn, scan_id)
            scan = self._assemble(conn, [(req, run)])[0]
            raw_path = run["raw_path"] if run is not None else None
            started = run["started"] if run is not None else None
        except sqlite3.Error as e:
            log.error("scan read failed: %s", e)
            raise ScanApiError("UPSTREAM_UNAVAILABLE", "the scan state database is unavailable",
                               [{"source": "state_db"}])
        finally:
            conn.close()
        finished = scan["status"] in ("completed", "failed")
        if run is None:                  # no run, so no log: nothing to come while pending, nothing ever if rejected
            return {"text": "", "next_offset": 0, "complete": finished}
        if self._runs_dir is None:
            raise ScanApiError("UPSTREAM_UNAVAILABLE", "the run logs are not configured", [{"source": "orchestrator"}])
        path = resolve_log_path(raw_path, self._runs_dir())
        chunk = read_chunk(path, offset, finished, self._redact) if path is not None else None
        if chunk is not None:
            return chunk
        if not finished:                 # the scan was just claimed: the log file is created a moment later
            return {"text": "", "next_offset": 0, "complete": False}
        if self._log_is_purged(started):
            raise ScanApiError("NOT_FOUND", "the log of this scan is no longer kept",
                               [{"reason": "log_purged"}])
        return {"text": "", "next_offset": 0, "complete": True}      # finished before any log was written

    def _log_is_purged(self, started: Optional[str]) -> bool:
        """Raw outputs are deleted by day folder after retention.raw_outputs_days (aspm.cleanup.purge_old_runs)."""
        try:
            day = datetime.fromisoformat(started).date() if started else None
        except ValueError:
            day = None
        if day is None:
            return True
        keep = self._retention() if self._retention else 14
        return (date.today() - day).days > keep

    def list_scans(self, *, page: int = 1, page_size: int = 25, sort: str = DEFAULT_SORT,
                   asset_id: Optional[str] = None, scanner: Optional[str] = None,
                   status: Optional[str] = None, trigger: Optional[str] = None) -> tuple[list[dict], int]:
        """User requests and scheduler/CLI runs in one list, filtered and sorted in SQL."""
        field = sort[1:] if sort.startswith("-") else sort
        if field not in SORT_FIELDS:
            raise ScanApiError("VALIDATION_ERROR", "unsupported sort",
                               [{"field": "sort", "reason": f"use one of {', '.join(SORT_FIELDS)}, optionally with a leading '-'"}])
        if status is not None and status not in STATUSES:
            raise ScanApiError("VALIDATION_ERROR", "invalid status",
                               [{"field": "status", "reason": f"use one of {', '.join(STATUSES)}"}])
        if trigger is not None and trigger not in TRIGGERS:
            raise ScanApiError("VALIDATION_ERROR", "invalid trigger",
                               [{"field": "trigger", "reason": f"use one of {', '.join(TRIGGERS)}"}])
        direction = "DESC" if sort.startswith("-") else "ASC"
        where, args = [], []
        for col, val in (("asset", asset_id), ("tool", scanner), ("st", status), ("trig", trigger)):
            if val is not None:
                where.append(f"{col} = ?")
                args.append(val)
        clause = (" WHERE " + " AND ".join(where)) if where else ""
        conn = self._open()
        try:
            total = conn.execute(f"SELECT COUNT(*) FROM ({_SCANS_SQL}){clause}", args).fetchone()[0]
            rows = conn.execute(
                f"SELECT kind, n FROM ({_SCANS_SQL}){clause} "
                f"ORDER BY {field} IS NULL, {field} {direction}, kind, n {direction} LIMIT ? OFFSET ?",
                [*args, page_size, (page - 1) * page_size]).fetchall()
            return self._assemble(conn, self._pairs(conn, rows)), total
        except sqlite3.Error as e:
            log.error("scan list failed: %s", e)
            raise ScanApiError("UPSTREAM_UNAVAILABLE", "the scan state database is unavailable",
                               [{"source": "state_db"}])
        finally:
            conn.close()

    def tools(self) -> list[dict]:
        """Scanners and profiles from the enabled tool manifests (openapi ScanTool)."""
        try:
            manifests = self._manifests()
        except ScanApiError:
            raise
        except Exception as e:
            log.error("tool manifests unavailable: %s", e)
            raise ScanApiError("UPSTREAM_UNAVAILABLE", "the tool manifests are unavailable",
                               [{"source": "orchestrator"}])
        return [{"tool": name, "runner": m.runner,
                 "profiles": [{"name": pname, "environment": ENVIRONMENT.get(p.env, p.env),
                               "applies_to": p.applies_to} for pname, p in m.profiles.items()]}
                for name, m in sorted(manifests.items())]

    # ------------------------------------------------------------------ internals
    @staticmethod
    def _run_of_request(conn, req):
        run = None
        if req["run_id"]:
            run = conn.execute("SELECT * FROM runs WHERE id=?", (req["run_id"],)).fetchone()
        if run is None:                              # on_claim link missed: the run still carries request_id
            run = conn.execute("SELECT * FROM runs WHERE request_id=? ORDER BY id DESC LIMIT 1",
                               (req["id"],)).fetchone()
        return run

    def _pairs(self, conn, rows) -> list[tuple]:
        req_ids = [r["n"] for r in rows if r["kind"] == "req"]
        run_ids = [r["n"] for r in rows if r["kind"] == "run"]
        reqs = {r["id"]: r for r in self._in(conn, "SELECT * FROM scan_requests WHERE id IN ({})", req_ids)}
        runs_by_id = {r["id"]: r for r in self._in(conn, "SELECT * FROM runs WHERE id IN ({})", run_ids)}
        linked = [q["run_id"] for q in reqs.values() if q["run_id"]]
        runs_by_id.update({r["id"]: r for r in self._in(conn, "SELECT * FROM runs WHERE id IN ({})", linked)})
        by_request = {r["request_id"]: r for r in self._in(
            conn, "SELECT * FROM runs WHERE request_id IN ({}) ORDER BY id", req_ids)}
        out = []
        for r in rows:
            if r["kind"] == "req":
                q = reqs[r["n"]]
                run = runs_by_id.get(q["run_id"]) if q["run_id"] else None
                out.append((q, run or by_request.get(q["id"])))
            else:
                out.append((None, runs_by_id[r["n"]]))
        return out

    @staticmethod
    def _in(conn, sql: str, ids: list) -> list:
        if not ids:
            return []
        return conn.execute(sql.format(",".join("?" * len(ids))), ids).fetchall()

    def _assemble(self, conn, pairs: list[tuple]) -> list[dict]:
        keys = [event_key_of(q, r) for q, r in pairs]
        marks = ",".join("?" * len(keys))
        last = {r[0]: r[1] for r in conn.execute(
            f"SELECT scan_key, MAX(at) FROM run_events WHERE scan_key IN ({marks}) GROUP BY scan_key", keys)}
        hint, terminal = {}, {}
        for r in conn.execute(
                f"SELECT scan_key, seq, type, data FROM run_events WHERE scan_key IN ({marks}) "
                f"AND (type IN ('scan.completed','scan.failed') OR (seq=1 AND type='scan.requested')) "
                f"ORDER BY seq", keys):
            data = json.loads(r["data"]) if r["data"] else {}
            if r["type"] == "scan.requested":
                hint[r["scan_key"]] = data.get("environment")
            else:
                terminal[r["scan_key"]] = {"event_type": r["type"], "data": data}
        return [build_scan(q, r, env_hint=hint.get(k) or self._profile_env(q, r), last_event_at=last.get(k),
                           terminal=terminal.get(k), redact=self._redact)
                for (q, r), k in zip(pairs, keys)]

    def _profile_env(self, req, run) -> Optional[str]:
        """Only when a request has neither a run nor its first event: the environment its profile implies."""
        src = run if run is not None else req
        try:
            return self._manifests()[src["tool"]].profiles[src["profile"]].env
        except Exception:
            return None
