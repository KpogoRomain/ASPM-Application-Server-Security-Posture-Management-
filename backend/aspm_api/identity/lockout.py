"""Brute-force protection: fixed lockout per account and per source address.

After `lockout_threshold` failures (account) the account is locked for `lockout_minutes`, measured from
the last failure (openapi Settings.lockout_threshold / lockout_minutes). Once the lock ends, each further
failure locks again for the full period, so a guesser gets one try per lock period.

Account streak: failed password/MFA attempts since the last *completed* login. A correct
password alone does not reset it, so an attacker who knows the password cannot keep resetting
the counter to guess more TOTP codes. Attempts made while locked are rejected without being
recorded, so the lock cannot be extended forever by hammering. Unknown usernames are tracked
the same way as real ones (no enumeration).
"""
from __future__ import annotations

import math
from datetime import timedelta
from typing import Optional

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from . import clock
from .models import LoginAttempt
from .settings import get_settings

KIND_PASSWORD, KIND_MFA, KIND_SESSION = "password", "mfa", "session"
# Attempts refused because of a lockout. Stored so they can be summarised; they never count towards a lock.
KIND_BLOCKED_LOGIN, KIND_BLOCKED_MFA = "blocked_login", "blocked_mfa"
KIND_BLOCKED_PASSWORD, KIND_BLOCKED_SETUP = "blocked_password", "blocked_setup"
_BLOCKED_PREFIX = "blocked"


def normalize_username(username: str) -> str:
    return (username or "").strip().lower()[:64]


def record(db: Session, *, account: Optional[str], source_ip: Optional[str], kind: str, success: bool,
           user_id: Optional[str] = None) -> None:
    db.add(LoginAttempt(at=clock.now(), account=account, source_ip=source_ip, kind=kind,
                        success=success, user_id=user_id))
    db.commit()


def _lock_seconds(failures: int, threshold: int) -> int:
    return get_settings().lockout_minutes * 60 if failures >= threshold else 0


def _remaining(failures: int, threshold: int, last_failure_at) -> int:
    lock = _lock_seconds(failures, threshold)
    if not lock or last_failure_at is None:
        return 0
    left = (last_failure_at + timedelta(seconds=lock) - clock.now()).total_seconds()
    return max(0, math.ceil(left))


def seconds_locked(db: Session, *, account: str, source_ip: Optional[str]) -> int:
    """Seconds until another attempt is allowed; 0 when not locked."""
    s = get_settings()
    # the failure window is never shorter than the lock itself, or old failures would end a lock early
    since = clock.now() - timedelta(seconds=max(s.lockout_window_seconds, s.lockout_minutes * 60))
    wait = 0
    if account:
        rows = db.execute(select(LoginAttempt.success, LoginAttempt.kind, LoginAttempt.at)
                          .where(LoginAttempt.account == account, LoginAttempt.at >= since,
                                 LoginAttempt.kind.not_like(_BLOCKED_PREFIX + "%"))     # hammering must not push real failures out
                          .order_by(LoginAttempt.at.desc()).limit(200)).all()
        failures, last = 0, None
        for success, kind, at in rows:
            if kind == KIND_SESSION and success:
                break
            if not success:
                failures += 1
                last = last or at
        wait = max(wait, _remaining(failures, s.lockout_threshold, last))
    if source_ip:
        rows = db.execute(select(LoginAttempt.at)
                          .where(LoginAttempt.source_ip == source_ip, LoginAttempt.success.is_(False),
                                 LoginAttempt.at >= since, LoginAttempt.kind.not_like(_BLOCKED_PREFIX + "%")).order_by(LoginAttempt.at.desc()).limit(500)).all()
        wait = max(wait, _remaining(len(rows), s.lockout_ip_threshold, rows[0][0] if rows else None))
    return wait


def purge_attempts(db: Session, older_than_days: int = 30) -> int:
    res = db.execute(delete(LoginAttempt).where(LoginAttempt.at < clock.now() - timedelta(days=older_than_days)))
    db.commit()
    return res.rowcount


def note_blocked(db: Session, *, account: Optional[str], source_ip: Optional[str], kind: str,
                 user_id: Optional[str] = None) -> None:
    """An attempt that was refused because of a lockout. One cheap row, no audit row yet."""
    record(db, account=account or None, source_ip=source_ip, kind=kind, success=False, user_id=user_id)


_BLOCKED_AUDIT = {   # kind -> (audit action, resource type)
    KIND_BLOCKED_LOGIN: ("auth.login", "user"),
    KIND_BLOCKED_MFA: ("auth.mfa.verify", "user"),
    KIND_BLOCKED_PASSWORD: ("auth.password.change", "user"),
    KIND_BLOCKED_SETUP: ("user.create", "user"),
}


def flush_blocked_summaries(db: Session) -> int:
    """Write ONE audit row per (kind, account, address) lockout window that has ended, with metadata.attempts
    (CHANGELOG 1.2.2). The audit table is append-only, so the count is kept in login_attempts and the row is
    written once the window is over. Returns the number of audit rows written. Safe to call often."""
    import uuid
    from sqlalchemy import update

    from ..security.audit import AuditContext, audit_record, bound_context
    window = timedelta(minutes=get_settings().lockout_minutes)
    now = clock.now()
    rows = db.scalars(select(LoginAttempt).where(LoginAttempt.kind.like(_BLOCKED_PREFIX + "%"),
                                                 LoginAttempt.summarized_at.is_(None))
                      .order_by(LoginAttempt.at).limit(5000)).all()
    groups: dict[tuple, list[list[LoginAttempt]]] = {}
    for r in rows:                                    # split each (kind, account, address) into windows
        windows = groups.setdefault((r.kind, r.account, r.source_ip), [])
        if not windows or r.at > windows[-1][0].at + window:
            windows.append([])
        windows[-1].append(r)
    written = 0
    for (kind, account, ip), windows in groups.items():
        for w in windows:
            if w[0].at + window > now:
                continue                              # window still open: more attempts may follow
            action, rtype = _BLOCKED_AUDIT.get(kind, ("auth.login", "user"))
            uid = next((r.user_id for r in w if r.user_id), None)
            if uid is None and account and kind != KIND_BLOCKED_SETUP:
                from .models import User                  # the lock check ran before the user lookup
                uid = db.scalar(select(User.id).where(User.username == account))
            ids = [r.id for r in w]
            # CLAIM FIRST: one atomic UPDATE takes the rows that nobody has summarised yet. Of several simultaneous
            # flushers (maintenance timer, an audit read, a login) exactly one gets them, so a window can never be
            # written twice. A flusher that gets 0 rows simply moves on.
            claimed = db.execute(update(LoginAttempt).where(LoginAttempt.id.in_(ids), LoginAttempt.summarized_at.is_(None))
                                 .values(summarized_at=now)).rowcount
            db.commit()
            if not claimed:
                continue
            ctx = AuditContext(request_id="sys-lockout-" + uuid.uuid4().hex[:12], source_ip=ip)
            try:
                with bound_context(ctx):
                    audit_record(action, rtype, uid, "failure", {
                        "reason": "locked_out", "attempts": claimed,
                        "first_attempt_at": w[0].at.isoformat(), "last_attempt_at": w[-1].at.isoformat()})
            except Exception:
                db.rollback()                         # give the rows back so the next flush can try again
                db.execute(update(LoginAttempt).where(LoginAttempt.id.in_(ids)).values(summarized_at=None))
                db.commit()
                raise
            written += 1
    return written


def flush_safely(db: Session) -> int:
    """flush_blocked_summaries for the request path (sign-in, GET /audit): it must never block or fail the request.
    Any error is logged and swallowed; the scheduled `maintenance flush` is the primary path and will retry."""
    import logging
    try:
        return flush_blocked_summaries(db)
    except Exception:                                 # noqa: BLE001
        logging.getLogger("aspm_api.lockout").warning("lockout summary flush failed; the scheduled flush will retry",
                                                      exc_info=True)
        try:
            db.rollback()
        except Exception:                             # noqa: BLE001
            pass
        return 0
