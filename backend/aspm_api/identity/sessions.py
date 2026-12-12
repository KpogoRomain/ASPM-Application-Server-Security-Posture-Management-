"""Server-side sessions (CONTRACTS-001 section 2).

The cookie holds a random opaque token; the database holds only its SHA-256. CSRF uses the
double-submit pattern: the aspm_csrf cookie value must equal the X-CSRF-Token header AND
match the hash stored on the session, so a token planted by an attacker never validates.
"""
from __future__ import annotations

import hashlib
import hmac
import secrets
from dataclasses import dataclass
from datetime import timedelta
from typing import Optional

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from . import clock
from .constants import SessionState
from .models import AuthSession, User
from . import runtime_settings
from .settings import get_settings


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


@dataclass(frozen=True)
class IssuedSession:
    row: AuthSession
    token: str            # cookie value, shown once
    csrf: str             # csrf cookie value


def _new_pair() -> tuple[str, str]:
    return secrets.token_urlsafe(32), secrets.token_urlsafe(32)


def create_session(db: Session, user: User, state: SessionState, *, source_ip: Optional[str] = None,
                   user_agent: Optional[str] = None) -> IssuedSession:
    s, now = get_settings(), clock.now()
    ttl = s.session_absolute_seconds if state == SessionState.AUTHENTICATED else s.preauth_seconds
    token, csrf = _new_pair()
    row = AuthSession(user_id=user.id, token_hash=hash_token(token), csrf_hash=hash_token(csrf),
                      state=state.value, created_at=now, last_seen_at=now,
                      absolute_expires_at=now + timedelta(seconds=ttl),
                      mfa_verified_at=now if state == SessionState.AUTHENTICATED else None,
                      source_ip=source_ip, user_agent=(user_agent or "")[:255] or None)
    db.add(row)
    db.commit()
    return IssuedSession(row, token, csrf)


def resolve_session(db: Session, token: Optional[str], *, touch: bool = True) -> Optional[AuthSession]:
    """The live session for a cookie value, or None (unknown, revoked, expired, user disabled)."""
    if not token or len(token) > 256:
        return None
    runtime_settings.refresh_if_stale(db)
    row = db.scalar(select(AuthSession).where(AuthSession.token_hash == hash_token(token)))
    if row is None or row.revoked_at is not None:
        return None
    s, now = get_settings(), clock.now()
    if row.absolute_expires_at <= now:
        return None
    if row.state == SessionState.AUTHENTICATED.value and \
            (now - row.last_seen_at).total_seconds() > s.session_idle_seconds:
        return None
    user = db.get(User, row.user_id)
    if user is None or not user.is_active:
        return None
    if touch and (now - row.last_seen_at).total_seconds() >= s.session_touch_seconds:
        row.last_seen_at = now
        db.commit()
    return row


def set_state(db: Session, row: AuthSession, state: SessionState) -> Optional[IssuedSession]:
    """Move the session to a new state. Reaching AUTHENTICATED rotates the cookie values
    (session-fixation defence) and starts the full lifetime; the caller must send the new cookies."""
    row.state = state.value
    if state != SessionState.AUTHENTICATED:
        db.commit()
        return None
    now = clock.now()
    token, csrf = _new_pair()
    row.token_hash, row.csrf_hash = hash_token(token), hash_token(csrf)
    row.absolute_expires_at = now + timedelta(seconds=get_settings().session_absolute_seconds)
    row.last_seen_at, row.mfa_verified_at = now, now
    db.commit()
    return IssuedSession(row, token, csrf)


def csrf_valid(row: AuthSession, cookie_value: Optional[str], header_value: Optional[str]) -> bool:
    if not cookie_value or not header_value:
        return False
    if not hmac.compare_digest(cookie_value.encode(), header_value.encode()):
        return False
    return hmac.compare_digest(hash_token(cookie_value), row.csrf_hash)


def new_anonymous_csrf() -> str:
    """CSRF token for a browser with no session yet (login, bootstrap): CHANGELOG 1.1.1 item 4."""
    return secrets.token_urlsafe(32)


def anonymous_csrf_valid(cookie_value: Optional[str], header_value: Optional[str]) -> bool:
    """Plain double-submit: no session exists to bind to, so the cookie must equal the header."""
    if not cookie_value or not header_value or len(cookie_value) > 256:
        return False
    return hmac.compare_digest(cookie_value.encode(), header_value.encode())


def revoke_session(db: Session, session_id: str, reason: str) -> bool:
    res = db.execute(update(AuthSession).where(AuthSession.id == session_id, AuthSession.revoked_at.is_(None))
                     .values(revoked_at=clock.now(), revoked_reason=reason[:64]))
    db.commit()
    return res.rowcount == 1


def revoke_user_sessions(db: Session, user_id: str, reason: str, *, except_session_id: Optional[str] = None) -> int:
    q = update(AuthSession).where(AuthSession.user_id == user_id, AuthSession.revoked_at.is_(None))
    if except_session_id:
        q = q.where(AuthSession.id != except_session_id)
    res = db.execute(q.values(revoked_at=clock.now(), revoked_reason=reason[:64]))
    db.commit()
    return res.rowcount


def session_expires_at(row: AuthSession):
    """The earlier of the absolute limit and the idle limit (for GET /auth/me session_expires_at)."""
    s = get_settings()
    if row.state != SessionState.AUTHENTICATED.value:
        return row.absolute_expires_at
    return min(row.absolute_expires_at, row.last_seen_at + timedelta(seconds=s.session_idle_seconds))


def live_sessions(db: Session, user_id: str) -> list[AuthSession]:
    """Authenticated, unrevoked, unexpired sessions of a user, most recently used first."""
    now = clock.now()
    rows = db.scalars(select(AuthSession).where(
        AuthSession.user_id == user_id, AuthSession.revoked_at.is_(None),
        AuthSession.state == SessionState.AUTHENTICATED.value, AuthSession.absolute_expires_at > now)
        .order_by(AuthSession.last_seen_at.desc())).all()
    return [r for r in rows if session_expires_at(r) > now]


def session_out(row: AuthSession, current_id: Optional[str] = None) -> dict:
    return {"id": row.id, "created_at": row.created_at, "last_seen_at": row.last_seen_at,
            "expires_at": session_expires_at(row), "user_agent": row.user_agent, "source_ip": row.source_ip,
            "current": row.id == current_id}


def purge_dead_sessions(db: Session, *, expired_days: int = 7, revoked_days: int = 30) -> int:
    """Delete sessions that expired a week ago or were revoked a month ago (housekeeping; keeps the table small)."""
    from sqlalchemy import delete, or_
    now = clock.now()
    res = db.execute(delete(AuthSession).where(or_(
        AuthSession.absolute_expires_at < now - timedelta(days=expired_days),
        AuthSession.revoked_at < now - timedelta(days=revoked_days))))
    db.commit()
    return res.rowcount
