"""Scan requests: how the web API asks the daemon to run a scan (OC-1, step 3).

The API never runs a scan. It calls create_request(), which validates the request and stores
it in scan_requests; the daemon's poller (Scheduler.poll_requests) re-validates it with the
SAME function, checks the concurrency gate, and runs it through the normal pipeline.

Eligibility is exactly what the CLI and the scheduler already use: an entry of asset.schedule
(derived from Dojo tags and the tool manifests) plus targets_for(). So the production/preprod
rules stay in the manifests, in one place, and a request can never reach further than
`aspm run` could.
"""
from __future__ import annotations

import sqlite3
from dataclasses import dataclass
from datetime import date, datetime, timedelta, timezone
from typing import Optional

from .models import Asset, Manifest
from .render import RenderError, targets_for
from .state import append_event, now_iso

# Decision 6: a manual ZAP or GVM launch needs a written authorization on the asset.
AUTHORIZATION_REQUIRED_TOOLS = frozenset({"zap", "gvm"})
PENDING = ("requested", "queued")


class RequestRejected(Exception):
    """The request is not allowed. `code` is stable and meant for programs."""

    def __init__(self, code: str, message: str, choices: Optional[list] = None):
        super().__init__(message)
        self.code, self.message, self.choices = code, message, choices or []


@dataclass(frozen=True)
class ValidScan:
    asset: Asset
    manifest: Manifest
    profile: str
    target: str
    env: str                      # from the manifest profile, never from the caller

    @property
    def key(self) -> tuple:
        return (self.asset.name, self.manifest.name, self.profile, self.target)


def validate_scan_request(assets: list[Asset], manifests: dict[str, Manifest], *, asset: str,
                          tool: str, profile: str, target: Optional[str] = None,
                          today: Optional[date] = None) -> ValidScan:
    """Raise RequestRejected unless this exact scan could be started by `aspm run`."""
    a = next((x for x in assets if x.name == asset), None)
    if a is None:
        raise RequestRejected("ASSET_NOT_FOUND", f"asset {asset!r} not found")
    if a.errors:
        raise RequestRejected("ASSET_INVALID", f"asset {asset} is invalid: {' | '.join(a.errors)}")
    if "scan:off" in a.tags:
        raise RequestRejected("ASSET_PAUSED", f"asset {asset} is paused (scan:off)")
    m = manifests.get(tool)
    if m is None:
        raise RequestRejected("TOOL_UNKNOWN", f"no manifest for tool {tool!r}")
    entries = [e for e in a.schedule if e.tool == tool]
    if not entries:
        raise RequestRejected("TOOL_NOT_ENABLED",
                              f"{asset} has no {tool} scan (check its scan:{tool} tag and targets)")
    entries = [e for e in entries if e.profile == profile]
    if not entries or profile not in m.profiles:
        allowed = sorted({e.profile for e in a.schedule if e.tool == tool})
        raise RequestRejected("PROFILE_NOT_ALLOWED",
                              f"profile {profile!r} is not allowed for {asset}/{tool}", allowed)
    prof = m.profiles[profile]
    choices: list[str] = []
    for e in entries:
        try:
            for t in targets_for(a, prof, None, e.target):
                if t not in choices:
                    choices.append(t)
        except (RenderError, ValueError) as ex:
            raise RequestRejected("TARGET_INVALID", str(ex))
    if target:
        if target not in choices:
            raise RequestRejected("TARGET_INVALID", f"target {target!r} is not one of this asset's targets",
                                  choices)
        chosen = target
    elif len(choices) == 1:
        chosen = choices[0]
    else:
        raise RequestRejected("TARGET_REQUIRED", "this asset has several targets: choose one", choices)
    if tool in AUTHORIZATION_REQUIRED_TOOLS:
        _check_authorization(a, tool, today or datetime.now(timezone.utc).date())
    return ValidScan(a, m, profile, chosen, prof.env)


def _check_authorization(a: Asset, tool: str, today: date) -> None:
    auth = a.authorization
    if not auth:
        raise RequestRejected("AUTHORIZATION_REQUIRED",
                              f"{tool} needs a written target authorization: add "
                              f"'authorization: {{ref: ..., expires: YYYY-MM-DD}}' to the asset's ---aspm--- block")
    if date.fromisoformat(auth["expires"]) < today:
        raise RequestRejected("AUTHORIZATION_EXPIRED",
                              f"the authorization {auth['ref']!r} for {a.name} expired on {auth['expires']}")


# ------------------------------------------------------------------ database side

def _key(req_id: int) -> str:
    return f"req-{req_id}"


def find_active_duplicate(conn: sqlite3.Connection, v: ValidScan) -> Optional[str]:
    """A message if the same scan is already waiting or running, else None."""
    a, t, p, tg = v.key
    row = conn.execute(
        "SELECT id FROM scan_requests WHERE asset=? AND tool=? AND profile=? AND target=? "
        "AND (status IN ('requested','queued') OR (status='claimed' AND run_id IS NULL)) "
        "ORDER BY id LIMIT 1", (a, t, p, tg)).fetchone()
    if row:
        return f"the same scan is already requested (req-{row['id']})"
    row = conn.execute("SELECT id FROM runs WHERE status='running' AND asset=? AND tool=? "
                       "AND profile=? AND target=? LIMIT 1", (a, t, p, tg)).fetchone()
    if row:
        return f"the same scan is already running (run-{row['id']})"
    return None


def create_request(conn: sqlite3.Connection, assets: list[Asset], manifests: dict[str, Manifest], *,
                   asset: str, tool: str, profile: str, target: Optional[str], requested_by: Optional[str],
                   api_request_id: Optional[str] = None, today: Optional[date] = None) -> dict:
    """Validate and store a request. Called by the API. Raises RequestRejected (incl. DUPLICATE)."""
    v = validate_scan_request(assets, manifests, asset=asset, tool=tool, profile=profile,
                              target=target, today=today)
    dup = find_active_duplicate(conn, v)
    if dup:
        raise RequestRejected("DUPLICATE", dup)
    now = now_iso()
    cur = conn.execute(
        "INSERT INTO scan_requests(asset,tool,profile,target,requested_by,api_request_id,status,"
        "created_at,updated_at) VALUES(?,?,?,?,?,?,'requested',?,?)",
        (v.asset.name, v.manifest.name, v.profile, v.target, requested_by, api_request_id, now, now))
    req_id = cur.lastrowid
    append_event(conn, _key(req_id), "scan.requested",
                 {"asset": v.asset.name, "scanner": v.manifest.name, "profile": v.profile,
                  "environment": v.env, "target": v.target}, commit=False)
    conn.commit()
    return dict(conn.execute("SELECT * FROM scan_requests WHERE id=?", (req_id,)).fetchone())


# ------------------------------------------------------------------ daemon side

def pending_requests(conn: sqlite3.Connection, limit: int = 50) -> list[sqlite3.Row]:
    return conn.execute("SELECT * FROM scan_requests WHERE status IN ('requested','queued') "
                        "ORDER BY id LIMIT ?", (limit,)).fetchall()


def _fail_event(conn, req_id: int, stage: str, code: str, message: str, reason: Optional[str] = None) -> None:
    data = {"status": "failed", "stage": stage, "error_code": code, "error": message[:500]}
    if reason:
        data["reason"] = reason
    append_event(conn, _key(req_id), "scan.failed", data, commit=False)


def expire_requests(conn: sqlite3.Connection, expiry_s: int, now: Optional[datetime] = None) -> int:
    """Requests that could not start in time are closed (EXPIRED), never silently kept forever."""
    now = now or datetime.now(timezone.utc)
    cutoff = (now - timedelta(seconds=expiry_s)).isoformat(timespec="seconds")
    rows = conn.execute("SELECT id,status FROM scan_requests WHERE status IN ('requested','queued') "
                        "AND created_at < ?", (cutoff,)).fetchall()
    for r in rows:
        msg = "the scan could not start in time"
        conn.execute("UPDATE scan_requests SET status='expired', error=?, updated_at=? WHERE id=?",
                     (msg, now_iso(), r["id"]))
        _fail_event(conn, r["id"], r["status"], "EXPIRED", msg)
    if rows:
        conn.commit()
    return len(rows)


def reject_request(conn: sqlite3.Connection, req_id: int, code: str, message: str) -> None:
    row = conn.execute("SELECT status FROM scan_requests WHERE id=?", (req_id,)).fetchone()
    stage = row["status"] if row else "requested"
    conn.execute("UPDATE scan_requests SET status='rejected', error=?, updated_at=? WHERE id=?",
                 (message[:500], now_iso(), req_id))
    _fail_event(conn, req_id, stage, "REJECTED", message, reason=code)
    conn.commit()


def set_queued(conn: sqlite3.Connection, req_id: int, reason: str) -> None:
    """Waiting for a free slot. The first move to 'queued' emits scan.queued; later reason
    changes (e.g. the running counts) only update the stored text, to avoid event spam."""
    row = conn.execute("SELECT status FROM scan_requests WHERE id=?", (req_id,)).fetchone()
    if row is None:
        return
    conn.execute("UPDATE scan_requests SET status='queued', queue_reason=?, updated_at=? WHERE id=?",
                 (reason[:500], now_iso(), req_id))
    if row["status"] != "queued":
        append_event(conn, _key(req_id), "scan.queued", {"reason": reason[:500]}, commit=False)
    conn.commit()


def mark_claimed(conn: sqlite3.Connection, req_id: int) -> bool:
    """Take the request for execution. False if someone else already did."""
    cur = conn.execute("UPDATE scan_requests SET status='claimed', updated_at=? WHERE id=? "
                       "AND status IN ('requested','queued')", (now_iso(), req_id))
    conn.commit()
    return cur.rowcount == 1


def link_run(conn: sqlite3.Connection, req_id: int, run_id: int) -> None:
    conn.execute("UPDATE scan_requests SET run_id=?, updated_at=? WHERE id=?", (run_id, now_iso(), req_id))
    conn.commit()


def get_request(conn: sqlite3.Connection, req_id: int) -> Optional[sqlite3.Row]:
    return conn.execute("SELECT * FROM scan_requests WHERE id=?", (req_id,)).fetchone()
