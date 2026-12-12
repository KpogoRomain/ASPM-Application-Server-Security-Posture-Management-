"""Runtime-editable security settings (openapi Settings / SettingsUpdate).

Stored one row per key in identity_settings and laid over the environment defaults. The change is applied to
this process at once; other worker processes pick it up within REFRESH_SECONDS (they re-read the table).
audit_retention_days joined the contract in 1.2.4. The API only stores the value: old audit rows are removed solely by
`python -m aspm_api.identity.audit_purge`, run with the database owner role.
"""
from __future__ import annotations

import dataclasses
import logging
import time
from typing import Any, Optional

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..errors import ApiError
from . import clock
from .models import IdentitySetting
from .settings import IdentitySettings, get_settings, set_settings

log = logging.getLogger("aspm_api.identity")

REFRESH_SECONDS = 30
RETENTION_KEY = "audit_retention_days"
API_KEYS = ("session_idle_minutes", "session_absolute_hours", "mfa_required", "password_min_length",
            "lockout_threshold", "lockout_minutes", RETENTION_KEY)
RANGES = {                       # inclusive; the approved password policy is 12..128 characters
    "session_idle_minutes": (5, 1440),
    "session_absolute_hours": (1, 168),
    "password_min_length": (12, 128),
    "lockout_threshold": (3, 20),
    "lockout_minutes": (1, 1440),
    RETENTION_KEY: (90, 3650),            # 1.2.4: the database refuses to delete audit rows younger than 90 days
}
_last_refresh = 0.0


def forget_refresh() -> None:
    global _last_refresh
    _last_refresh = 0.0


def to_api(s: IdentitySettings) -> dict[str, Any]:
    return {"session_idle_minutes": s.session_idle_seconds // 60, "session_absolute_hours": s.session_absolute_seconds // 3600,
            "mfa_required": s.mfa_required, "password_min_length": s.password_min_length,
            "lockout_threshold": s.lockout_threshold, "lockout_minutes": s.lockout_minutes,
            RETENTION_KEY: s.audit_retention_days}


def _to_fields(values: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, v in values.items():
        if key == "session_idle_minutes":
            out["session_idle_seconds"] = int(v) * 60
        elif key == "session_absolute_hours":
            out["session_absolute_seconds"] = int(v) * 3600
        elif key in ("mfa_required", "password_min_length", "lockout_threshold", "lockout_minutes", RETENTION_KEY):
            out[key] = v
    return out


def validate(patch: dict[str, Any], current: dict[str, Any]) -> dict[str, Any]:
    """Return the validated subset of `patch`; raise VALIDATION_ERROR with one detail per problem."""
    problems: list[dict[str, str]] = []
    for key, v in patch.items():
        if key == "mfa_required":
            if not isinstance(v, bool):
                problems.append({"field": key, "reason": "must be true or false"})
        elif key in RANGES:
            lo, hi = RANGES[key]
            if isinstance(v, bool) or not isinstance(v, int) or not lo <= v <= hi:
                problems.append({"field": key, "reason": f"must be a whole number from {lo} to {hi}"})
        else:
            problems.append({"field": key, "reason": "unknown setting"})
    if not problems:
        merged = {**current, **patch}
        if merged["session_idle_minutes"] > merged["session_absolute_hours"] * 60:
            problems.append({"field": "session_idle_minutes", "reason": "must not exceed session_absolute_hours"})
    if problems:
        raise ApiError("VALIDATION_ERROR", "Invalid settings.", details=problems)
    return dict(patch)


def stored_values(db: Session) -> dict[str, Any]:
    return {r.key: r.value for r in db.scalars(select(IdentitySetting))}


def apply_overrides(db: Session) -> IdentitySettings:
    """Lay the stored values over the current settings and install the result."""
    global _last_refresh
    stored = {k: v for k, v in stored_values(db).items() if k in API_KEYS or k == RETENTION_KEY}
    current = get_settings()
    new = dataclasses.replace(current, **_to_fields(stored)) if stored else current
    set_settings(new)
    _last_refresh = time.monotonic()
    return new


def refresh_if_stale(db: Session) -> None:
    """Called on the request path: re-read the table at most every REFRESH_SECONDS (cheap, one query)."""
    global _last_refresh
    if time.monotonic() - _last_refresh < REFRESH_SECONDS and _last_refresh:
        return
    try:
        apply_overrides(db)
    except Exception:                                   # noqa: BLE001 - never fail a request over this
        log.exception("could not refresh identity settings; keeping the current ones")
        _last_refresh = time.monotonic()
        db.rollback()


def update(db: Session, patch: dict[str, Any], *, actor_id: Optional[str]) -> tuple[dict[str, Any], dict[str, dict]]:
    """Validate and store a change. Returns (new API settings, {key: {"old": .., "new": ..}} for what changed)."""
    current = to_api(get_settings())
    clean = validate(patch, current)
    changes = {k: {"old": current[k], "new": v} for k, v in clean.items() if current.get(k) != v}
    for key, change in changes.items():
        row = db.get(IdentitySetting, key)
        if row is None:
            db.add(IdentitySetting(key=key, value=change["new"], updated_by=actor_id))
        else:
            row.value, row.updated_by, row.updated_at = change["new"], actor_id, clock.now()
    db.commit()
    apply_overrides(db)
    return to_api(get_settings()), changes
