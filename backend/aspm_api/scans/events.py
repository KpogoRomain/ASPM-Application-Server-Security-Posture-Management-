"""Wire format of the job events (contracts/events.schema.json) and of the SSE frames.

The orchestrator stores events in run_events. This module converts each stored event to the contract:
  * a WHITELIST per event type (the schema has additionalProperties: false, and nothing else may leave);
  * scan.requested: environment prod/preprod -> production/preproduction;
  * scan.completed: dojo_test_id is a string;
  * scan.failed: error is redacted and cut to 500 characters, reason is redacted;
  * every free-text value goes through the redactor.
Nothing is invented: no event is created here, only stored ones are converted.
"""
from __future__ import annotations

import json
from typing import Any, Callable, Optional

from .mapping import ENVIRONMENT, to_z

ERROR_MAX = 500
TERMINAL_EVENTS = frozenset({"scan.completed", "scan.failed"})
KNOWN_EVENTS = frozenset({"scan.requested", "scan.queued", "scan.stage_changed", "scan.log_appended",
                          "scan.completed", "scan.failed"})


def _s(value: Any, redact: Callable, limit: Optional[int] = None) -> Optional[str]:
    if value is None:
        return None
    text = redact(str(value))
    return text[:limit] if limit else text


def _data(event_type: str, d: dict, redact: Callable) -> dict:
    if event_type == "scan.requested":
        env = d.get("environment")
        return {"asset": _s(d.get("asset"), redact), "scanner": _s(d.get("scanner"), redact),
                "profile": _s(d.get("profile"), redact), "environment": ENVIRONMENT.get(env, env),
                "target": _s(d.get("target"), redact)}
    if event_type == "scan.queued":
        return {"reason": _s(d.get("reason"), redact) or ""}
    if event_type == "scan.stage_changed":
        return {"stage": d.get("stage"), "message": _s(d.get("message"), redact)}
    if event_type == "scan.log_appended":
        return {"offset": d.get("offset"), "length": d.get("length")}
    if event_type == "scan.completed":
        test = d.get("dojo_test_id")
        return {"status": "completed", "findings_total": d.get("findings_total"),
                "dojo_test_id": None if test is None else str(test)}
    out = {"status": "failed", "stage": d.get("stage"), "error_code": d.get("error_code"),
           "error": _s(d.get("error"), redact, ERROR_MAX) or ""}
    if d.get("reason"):
        out["reason"] = _s(d.get("reason"), redact)
    return out


def to_wire(key: str, event: dict, redact: Callable) -> Optional[dict]:
    """event: {sequence, occurred_at, event_type, data} as aspm.state.list_events returns it.
    Returns None for an event type the contract does not know (it is skipped, never forwarded)."""
    etype = event["event_type"]
    if etype not in KNOWN_EVENTS:
        return None
    return {"event_id": f"{key}:{event['sequence']}", "event_type": etype,
            "occurred_at": to_z(event["occurred_at"]) or event["occurred_at"], "job_id": key,
            "sequence": event["sequence"], "data": _data(etype, event.get("data") or {}, redact)}


def sse_frame(wire: dict) -> str:
    """id = sequence, data = the JobEvent JSON on one line (openapi: GET /jobs/{id}/events)."""
    return f"id: {wire['sequence']}\ndata: {json.dumps(wire, separators=(',', ':'))}\n\n"


def sse_comment(text: str) -> str:
    return f": {text}\n\n"
