"""IF-1: the FastAPI dependencies other packages import.

    current_user()                 -> CurrentUser   (401 if there is no usable session)
    require_permission("x.y")      -> dependency    (403 + audit record if the permission is missing)

Extra helpers for the auth endpoints (step B): bind_request_context, current_session,
pending_session.

Authorization is server-side only. A session that has not finished the login state machine
(MFA, enrolment, forced password change) cannot reach any protected route.
"""
from __future__ import annotations

import ipaddress
import uuid
from dataclasses import dataclass
from typing import Callable, Optional

from fastapi import Depends, Request
from sqlalchemy.orm import Session

from ..identity import sessions
from ..identity.constants import CSRF_COOKIE, CSRF_HEADER, SESSION_COOKIE, UNSAFE_METHODS, SessionState
from ..identity.db import get_db
from ..identity.models import AuthSession, User
from ..identity.settings import get_settings
from . import audit_actions as A
from .audit import AuditContext, audit_record, log, set_actor, set_context
from ..errors import ApiError
from .permissions import require_registered


@dataclass(frozen=True)
class CurrentUser:
    id: str
    username: str
    display_name: str
    permissions: frozenset[str]


# ----------------------------------------------------------------------------- request context

def client_ip(request: Request) -> Optional[str]:
    """The caller's address. X-Forwarded-For is honoured only when the direct peer is a
    configured trusted proxy (ASPM_TRUSTED_PROXIES); otherwise a client could forge it and
    dodge the per-address lockout, or lock out someone else."""
    peer = request.client.host if request.client else None
    trusted = get_settings().trusted_proxies
    if not peer or not trusted:
        return peer

    def is_trusted(addr: str) -> bool:
        try:
            ip = ipaddress.ip_address(addr)
            return any(ip in ipaddress.ip_network(t, strict=False) for t in trusted)
        except ValueError:
            return False

    if not is_trusted(peer):
        return peer
    hops = [h.strip() for h in request.headers.get("x-forwarded-for", "").split(",") if h.strip()]
    for hop in reversed(hops):                  # rightmost address that is not a trusted proxy
        if not is_trusted(hop):
            return hop
    return peer


async def bind_request_context(request: Request) -> AuditContext:
    """Bind request id, address and user agent for audit records. Async on purpose: the context
    object must be created in the request's own task so threadpool code can see and update it."""
    rid = getattr(request.state, "request_id", None)
    if not rid:
        rid = "req-" + uuid.uuid4().hex[:16]
        request.state.request_id = rid
    ctx = AuditContext(request_id=rid, source_ip=client_ip(request),
                       user_agent=(request.headers.get("user-agent") or "")[:255] or None)
    set_context(ctx)
    return ctx


# ----------------------------------------------------------------------------- sessions

def _load_session(request: Request, db: Session) -> AuthSession:
    row = sessions.resolve_session(db, request.cookies.get(SESSION_COOKIE))
    if row is None:
        raise ApiError("UNAUTHENTICATED", "Authentication required.")
    if request.method.upper() in UNSAFE_METHODS and not sessions.csrf_valid(
            row, request.cookies.get(CSRF_COOKIE), request.headers.get(CSRF_HEADER)):
        user = db.get(User, row.user_id)
        if user:
            set_actor(user.id, user.username)
        audit_record(A.AUTH_CSRF, "session", row.id, "denied", {"method": request.method, "path": request.url.path})
        raise ApiError("FORBIDDEN", "Request rejected.", details=[{"reason": "csrf"}])
    return row


def anonymous_csrf(request: Request, _ctx: AuditContext = Depends(bind_request_context)) -> None:
    """CSRF for routes that run before any session exists (login, bootstrap): plain double-submit,
    cookie == X-CSRF-Token, constant-time compare. 403 FORBIDDEN details[0].reason == 'csrf' otherwise."""
    if not sessions.anonymous_csrf_valid(request.cookies.get(CSRF_COOKIE), request.headers.get(CSRF_HEADER)):
        audit_record(A.AUTH_CSRF, "request", None, "failure", {"method": request.method, "path": request.url.path})
        raise ApiError("FORBIDDEN", "Request rejected.", details=[{"reason": "csrf"}])


def pending_session(request: Request, db: Session = Depends(get_db),
                    _ctx: AuditContext = Depends(bind_request_context)) -> AuthSession:
    """Any live session, whatever its login state. For the auth endpoints (MFA verify, enrolment,
    password change, logout). CSRF is enforced on unsafe methods."""
    return _load_session(request, db)


def current_session(request: Request, db: Session = Depends(get_db),
                    _ctx: AuditContext = Depends(bind_request_context)) -> AuthSession:
    """A fully authenticated session (login state machine finished)."""
    row = _load_session(request, db)
    if row.state == SessionState.AUTHENTICATED.value:
        return row
    # CHANGELOG 1.1.1 item 3: a pre-auth session (MFA or password step pending) gets 401 MFA_REQUIRED
    # on every protected route; GET /auth/me (step B) is the one place that reports the state.
    raise ApiError("MFA_REQUIRED", "Sign-in is not complete.", details=[{"state": row.state}])


def current_user(session: AuthSession = Depends(current_session), db: Session = Depends(get_db)) -> CurrentUser:
    user = db.get(User, session.user_id)
    if user is None or not user.is_active:
        raise ApiError("UNAUTHENTICATED", "Authentication required.")
    set_actor(user.id, user.username)
    # Imported here, not at module level: identity.users imports security.permissions, which loads the
    # security package, which loads this module. A top-level import would be a cycle.
    from ..identity.users import permissions_for_user
    return CurrentUser(id=user.id, username=user.username, display_name=user.display_name,
                       permissions=permissions_for_user(db, user.id))


def require_permission(perm: str) -> Callable[..., CurrentUser]:
    """Dependency factory. The permission ID is checked against the registry when the route is
    declared, so a typo fails at start-up instead of silently locking everyone out or in."""
    require_registered(perm)

    def _dependency(request: Request, user: CurrentUser = Depends(current_user)) -> CurrentUser:
        if perm not in user.permissions:
            try:
                audit_record(A.AUTHZ_CHECK, "permission", perm, "denied",
                             {"method": request.method, "path": request.url.path})
            except Exception:  # noqa: BLE001 - the 403 must still be returned
                log.error("could not write the audit record for a denied permission check")
            raise ApiError("FORBIDDEN", "You do not have permission to do this.",
                           details=[{"reason": "missing_permission"}])
        return user

    _dependency.__name__ = f"require_{perm.replace('.', '_')}"
    return _dependency
