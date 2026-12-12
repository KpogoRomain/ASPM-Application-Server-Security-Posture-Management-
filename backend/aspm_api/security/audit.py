"""Audit service. IF-1: audit_record(action, resource_type, resource_id, outcome, metadata).

Who acted, from where and under which request ID is not a parameter: it comes from the
request context bound by the dependencies in deps.py. Each record is committed in its own
database session, so a denied or failed action is still recorded when the request itself
rolls back.

audit_events is append-only: the database refuses UPDATE and DELETE (trigger) and the
application DB role only has INSERT and SELECT (see identity/grants.py). Metadata never
holds passwords, tokens, TOTP secrets, cookies, recovery codes or command output.
"""
from __future__ import annotations

import contextlib
import contextvars
import logging
import re
import uuid
from dataclasses import dataclass
from typing import Any, Optional

from ..identity import clock
from ..identity.db import get_sessionmaker
from ..identity.models import AuditEvent

log = logging.getLogger("aspm_api.audit")

OUTCOMES = ("success", "failure", "denied")
_ACTION_RE = re.compile(r"^[a-z]+(\.[a-z_]+)+$")
_FORBIDDEN_KEY = re.compile(
    r"(pass(word|wd|phrase)?|secret|token|cookie|authorization|api[_-]?key|private|recovery|otp|totp"
    r"|^code$|^output$|^stdout$|^stderr$)", re.IGNORECASE)
# Keys that contain a sensitive word but only ever carry a yes/no flag. Their value is kept when it is a real
# boolean; a string under the same key is still redacted.
_BOOLEAN_FLAG_KEYS = frozenset({"must_change_password", "mfa_enabled", "mfa_required"})
_MAX_STR, _MAX_DEPTH, _MAX_ITEMS = 500, 5, 50
REDACTED = "[REDACTED]"


@dataclass
class AuditContext:
    request_id: Optional[str] = None
    source_ip: Optional[str] = None
    user_agent: Optional[str] = None
    actor_id: Optional[str] = None
    actor_username: Optional[str] = None


_ctx: contextvars.ContextVar[Optional[AuditContext]] = contextvars.ContextVar("aspm_audit_ctx", default=None)


@contextlib.contextmanager
def bound_context(ctx: AuditContext):
    """Write audit rows under a different context (for example a lockout summary written while another
    user's request is running), then restore the original."""
    token = _ctx.set(ctx)
    try:
        yield ctx
    finally:
        _ctx.reset(token)


def get_context() -> Optional[AuditContext]:
    return _ctx.get()


def set_context(ctx: Optional[AuditContext]) -> None:
    _ctx.set(ctx)


def touch_context(**fields: Any) -> AuditContext:
    """Get or create the context and set the given (non-None) fields on it."""
    ctx = _ctx.get()
    if ctx is None:
        ctx = AuditContext()
        _ctx.set(ctx)
    for k, v in fields.items():
        if v is not None:
            setattr(ctx, k, v)
    return ctx


def set_actor(user_id: Optional[str], username: Optional[str]) -> None:
    touch_context(actor_id=user_id, actor_username=username)


def sanitize(value: Any, depth: int = 0) -> Any:
    """Make metadata JSON-safe, bounded, and free of obviously sensitive keys."""
    if depth >= _MAX_DEPTH:
        return "[TRUNCATED]"
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for i, (k, v) in enumerate(value.items()):
            if i >= _MAX_ITEMS:
                out["_truncated"] = True
                break
            key = str(k)[:64]
            if key in _BOOLEAN_FLAG_KEYS and isinstance(v, bool):
                out[key] = v
            else:
                out[key] = REDACTED if _FORBIDDEN_KEY.search(key) else sanitize(v, depth + 1)
        return out
    if isinstance(value, (list, tuple, set, frozenset)):
        items = list(value)[:_MAX_ITEMS]
        return [sanitize(v, depth + 1) for v in items]
    if value is None or isinstance(value, (bool, int, float)):
        return value
    text = str(value)
    return text if len(text) <= _MAX_STR else text[:_MAX_STR] + "...[truncated]"


def audit_record(action: str, resource_type: str, resource_id: Optional[str], outcome: str,
                 metadata: Optional[dict] = None) -> None:
    if outcome not in OUTCOMES:
        raise ValueError(f"audit outcome must be one of {OUTCOMES}")
    if not _ACTION_RE.match(action):
        raise ValueError(f"audit action must look like '<domain>.<verb>': {action!r}")
    ctx = _ctx.get() or AuditContext()
    row = AuditEvent(
        occurred_at=clock.now(), actor_id=ctx.actor_id, actor_username=ctx.actor_username,
        action=action, resource_type=resource_type[:64],
        resource_id=None if resource_id is None else str(resource_id)[:128],
        outcome=outcome, source_ip=ctx.source_ip,
        user_agent=(ctx.user_agent or "")[:255] or None,
        request_id=ctx.request_id or "sys-" + uuid.uuid4().hex[:16],     # openapi AuditEvent: never null
        metadata_=sanitize(metadata) if metadata else {})                 # openapi AuditEvent: always an object
    with get_sessionmaker()() as session:
        session.add(row)
        session.commit()
