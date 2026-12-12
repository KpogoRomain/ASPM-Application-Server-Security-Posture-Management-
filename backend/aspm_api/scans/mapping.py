"""Pure mapping from orchestrator rows to the Scan object (CONTRACTS-001 5.4 and 6.1).

No database access here. `req` is a scan_requests row (or None), `run` a runs row (or None).
Nothing is invented: a value the orchestrator does not hold is None.
"""
from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any, Callable, Optional

ENVIRONMENT = {"prod": "production", "preprod": "preproduction"}
# runs.trigger_kind -> API trigger. NULL (runs written before schema v3) shows as "cli" [PROPOSED].
TRIGGER = {"api": "user", "scheduler": "scheduler", "cli": "cli"}
# errors.json "scan_error_codes"; a test keeps this list in sync with the contract file
SCAN_ERROR_CODES = ("STEP_FAILED", "TIMEOUT", "INTERRUPTED", "IMPORT_FAILED", "UPSTREAM", "UNEXPECTED",
                    "REJECTED", "EXPIRED")
SCAN_ID = re.compile(r"^(req|run)-([1-9][0-9]{0,17})$")


def to_z(ts: Optional[str]) -> Optional[str]:
    """Orchestrator timestamps (+00:00, or naive = UTC) to ISO-8601 UTC with Z."""
    if not ts:
        return None
    try:
        d = datetime.fromisoformat(ts)
    except ValueError:
        return None
    if d.tzinfo is None:
        d = d.replace(tzinfo=timezone.utc)
    return d.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_scan_id(scan_id: str) -> Optional[tuple[str, int]]:
    m = SCAN_ID.match(scan_id or "")
    return (m.group(1), int(m.group(2))) if m else None


def scan_id_of(req, run) -> str:
    if req is not None:
        return f"req-{req['id']}"
    if run is not None and run["request_id"]:
        return f"req-{run['request_id']}"
    return f"run-{run['id']}"


def event_key_of(req, run) -> str:
    """The key of the scan's event stream (same rule as aspm.state.scan_key)."""
    return scan_id_of(req, run)


def status_and_stage(req, run, terminal: Optional[dict]) -> tuple[str, Optional[str]]:
    if run is not None:
        rs = run["status"]
        stage = run["stage"]
        if rs == "running":
            return "running", stage or "running"
        if rs == "success":
            return "completed", stage
        if rs in ("failed", "timeout"):
            return "failed", stage
        if rs == "queued":                      # never written by the orchestrator [VERIFIED]; kept defensive
            return "queued", "queued"
        return "failed", stage                  # 'skipped': never written either
    rs = req["status"]
    if rs == "requested":
        return "requested", "requested"
    if rs == "queued":
        return "queued", "queued"
    if rs in ("rejected", "expired"):
        stage = (terminal or {}).get("data", {}).get("stage") or "requested"
        return "failed", stage
    # 'claimed' and no run row yet: the daemon took it but no run exists. Shown as requested [OPEN]
    return "requested", "requested"


def _error(req, run, status: str, terminal: Optional[dict], redact: Callable) -> Optional[dict]:
    if status != "failed":
        return None
    data = (terminal or {}).get("data", {}) if terminal and terminal.get("event_type") == "scan.failed" else {}
    code = data.get("error_code")
    message = data.get("error")
    if run is not None:
        if run["status"] == "timeout":
            code = "TIMEOUT"
        message = message or run["error"]
        if code not in SCAN_ERROR_CODES:
            code = "UNEXPECTED"
    else:
        if code not in SCAN_ERROR_CODES:
            code = "EXPIRED" if req["status"] == "expired" else "REJECTED"
        message = message or req["error"]
        reason = data.get("reason")
        if reason and message and reason not in message:
            message = f"{message} ({reason})"
    return {"code": code, "message": redact(message or "the scan failed")}


def build_scan(req, run, *, env_hint: Optional[str], last_event_at: Optional[str],
               terminal: Optional[dict], redact: Callable[[Any], Any]) -> dict:
    """req/run: sqlite3.Row or dict; terminal: the last scan.completed/scan.failed event, if any."""
    status, stage = status_and_stage(req, run, terminal)
    env = (run["env"] if run is not None else None) or env_hint
    finished = None
    if status in ("completed", "failed"):
        finished = to_z(run["finished"]) if run is not None else to_z(req["updated_at"])
    stamps = [to_z(last_event_at), finished, to_z(run["started"]) if run is not None else None,
              to_z(req["updated_at"]) if req is not None else None,
              to_z(req["created_at"]) if req is not None else None]
    updated = max((s for s in stamps if s), default=None)
    src = run if run is not None else req
    trigger = "user" if req is not None else TRIGGER.get(run["trigger_kind"], "cli")
    return {
        "id": scan_id_of(req, run),
        "run_id": run["id"] if run is not None else None,
        "trigger": trigger,
        "asset_id": src["asset"],
        "scanner": src["tool"],
        "profile": src["profile"],
        "environment": ENVIRONMENT.get(env, env) if env else None,
        "target": src["target"],
        "requested_by": req["requested_by"] if req is not None else None,
        "requested_at": to_z(req["created_at"]) if req is not None else to_z(run["started"]),
        "status": status,
        "stage": stage,
        "queue_reason": redact(req["queue_reason"]) if req is not None and status == "queued" else None,
        "progress": None,                                   # stays null for every scanner in v1
        "started_at": to_z(run["started"]) if run is not None else None,
        "updated_at": updated,
        "finished_at": finished,
        "attempt": (run["attempt"] if run["attempt"] is not None else 1) if run is not None else 0,   # contract: integer, required
        "exit_code": run["exit_code"] if run is not None else None,
        "error": _error(req, run, status, terminal, redact),
        "result": {"dojo_test_id": (str(run["dojo_test_id"]) if run["dojo_test_id"] is not None else None)   # contract: string
                        if run is not None else None,
                   "findings_total": run["findings_total"] if run is not None else None},
    }
