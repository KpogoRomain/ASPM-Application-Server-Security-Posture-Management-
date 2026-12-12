"""HTTP routes of WP3, step B: /auth/* and /setup/bootstrap. Paths are relative to /api/v1.

Bodies follow openapi.yaml 1.2.1. The module is named `api` on purpose (see identity/__init__.py).
Everything under /auth/mfa, /auth/password, /auth/logout and /auth/sessions needs a session cookie plus the
session's CSRF token; login and bootstrap need the anonymous double-submit CSRF token.
"""
from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, Depends, Request, Response
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..envelope import Envelope, envelope
from ..errors import ApiError
from ..security import audit_actions as A
from ..security.audit import AuditContext, audit_record, set_actor
from ..security.cookies import clear_auth_cookies, set_auth_cookies
from ..security.csrf import CsrfCookieRoute
from ..security.deps import (anonymous_csrf, bind_request_context, current_session, pending_session)
from . import auth_service, bootstrap, clock, sessions
from .constants import SESSION_COOKIE, SessionState
from .db import get_db
from .models import AuthSession, MfaSecret, User
from .schemas import (BootstrapRequest, LoginRequest, Me, MfaEnrollConfirmRequest, MfaEnrollStart,
                      MfaVerifyRequest, PasswordChangeRequest, RecoveryCodes, SessionOut, StateData)
from .users import permissions_for_user

router = APIRouter(route_class=CsrfCookieRoute, tags=["identity"])
from .api_admin import admin_router  # noqa: E402  (after `router` exists; both are mounted together)
router.include_router(admin_router)


def _no_store(response: Response) -> None:
    response.headers["Cache-Control"] = "no-store"          # secrets and recovery codes must not be cached


def _finish(request: Request, response: Response, outcome: auth_service.AuthOutcome, data: Optional[dict] = None):
    if outcome.issued is not None:
        set_auth_cookies(response, outcome.issued)
    _no_store(response)
    return envelope(request, data if data is not None else {"state": outcome.state})


def _setup_open(db: Session = Depends(get_db)) -> None:
    """First dependency of /setup/bootstrap: once an administrator exists the route does not exist (404)."""
    if bootstrap.admin_exists(db):
        raise ApiError("NOT_FOUND", "Not found.")


# --------------------------------------------------------------------------------------- setup

@router.post("/setup/bootstrap", response_model=Envelope[StateData])
def setup_bootstrap(body: BootstrapRequest, request: Request, response: Response,
                    _open: None = Depends(_setup_open), _csrf: None = Depends(anonymous_csrf),
                    ctx: AuditContext = Depends(bind_request_context), db: Session = Depends(get_db)):
    outcome = bootstrap.bootstrap_admin(db, username=body.username, password=body.password,
                                        display_name=body.display_name, setup_token=body.setup_token,
                                        source_ip=ctx.source_ip, user_agent=ctx.user_agent)
    return _finish(request, response, outcome)


# --------------------------------------------------------------------------------------- login

@router.post("/auth/login", response_model=Envelope[StateData])
def login(body: LoginRequest, request: Request, response: Response, _csrf: None = Depends(anonymous_csrf),
          ctx: AuditContext = Depends(bind_request_context), db: Session = Depends(get_db)):
    outcome = auth_service.login(db, username=body.username, password=body.password,
                                 source_ip=ctx.source_ip, user_agent=ctx.user_agent)
    previous = sessions.resolve_session(db, request.cookies.get(SESSION_COOKIE), touch=False)
    if previous is not None and previous.id != outcome.session_id:         # logging in again replaces the old one
        sessions.revoke_session(db, previous.id, "replaced_by_login")
    return _finish(request, response, outcome)


@router.post("/auth/logout", status_code=204)
def logout(session: AuthSession = Depends(pending_session), db: Session = Depends(get_db)):
    auth_service.logout(db, session)
    out = Response(status_code=204)
    clear_auth_cookies(out)
    return out


@router.get("/auth/me", response_model=Envelope[Me])
def me(request: Request, response: Response, session: AuthSession = Depends(pending_session),
       db: Session = Depends(get_db)):
    user = db.get(User, session.user_id)
    done = session.state == SessionState.AUTHENTICATED.value
    mfa = db.get(MfaSecret, user.id)
    set_actor(user.id, user.username)
    _no_store(response)
    return envelope(request, {
        "id": user.id, "username": user.username, "display_name": user.display_name, "active": user.is_active,
        "mfa_enabled": bool(mfa and mfa.confirmed_at), "state": session.state,
        "roles": sorted(r.name for r in user.roles) if done else [],
        "permissions": sorted(permissions_for_user(db, user.id)) if done else [],
        "session_expires_at": sessions.session_expires_at(session)})


# --------------------------------------------------------------------------------------- MFA

@router.post("/auth/mfa/verify", response_model=Envelope[StateData])
def mfa_verify(body: MfaVerifyRequest, request: Request, response: Response,
               session: AuthSession = Depends(pending_session), ctx: AuditContext = Depends(bind_request_context),
               db: Session = Depends(get_db)):
    outcome = auth_service.verify_mfa(db, session, code=body.code, recovery_code=body.recovery_code,
                                      source_ip=ctx.source_ip)
    return _finish(request, response, outcome)


@router.post("/auth/mfa/enroll/start", response_model=Envelope[MfaEnrollStart])
def mfa_enroll_start(request: Request, response: Response, session: AuthSession = Depends(pending_session),
                     db: Session = Depends(get_db)):
    started = auth_service.enroll_start(db, session)
    _no_store(response)
    return envelope(request, {"otpauth_uri": started.otpauth_uri, "secret_b32": started.secret_b32,
                              "qr_svg": started.qr_svg})


@router.post("/auth/mfa/enroll/confirm", response_model=Envelope[RecoveryCodes])
def mfa_enroll_confirm(body: MfaEnrollConfirmRequest, request: Request, response: Response,
                       session: AuthSession = Depends(pending_session),
                       ctx: AuditContext = Depends(bind_request_context), db: Session = Depends(get_db)):
    outcome = auth_service.enroll_confirm(db, session, code=body.code, source_ip=ctx.source_ip)
    return _finish(request, response, outcome, {"recovery_codes": outcome.recovery_codes or []})


# --------------------------------------------------------------------------------------- password

@router.post("/auth/password/change", response_model=Envelope[StateData])
def password_change(body: PasswordChangeRequest, request: Request, response: Response,
                    session: AuthSession = Depends(pending_session),
                    ctx: AuditContext = Depends(bind_request_context), db: Session = Depends(get_db)):
    outcome = auth_service.change_password(db, session, current_password=body.current_password,
                                           new_password=body.new_password, source_ip=ctx.source_ip)
    return _finish(request, response, outcome)


# --------------------------------------------------------------------------------------- own sessions

@router.get("/auth/sessions", response_model=Envelope[list[SessionOut]])
def list_own_sessions(request: Request, session: AuthSession = Depends(current_session),
                      db: Session = Depends(get_db)):
    return envelope(request, [sessions.session_out(r, session.id) for r in sessions.live_sessions(db, session.user_id)])


@router.delete("/auth/sessions/{session_id}", status_code=204)
def revoke_own_session(session_id: str, session: AuthSession = Depends(current_session),
                       db: Session = Depends(get_db)):
    target = next((r for r in sessions.live_sessions(db, session.user_id) if r.id == session_id), None)
    if target is None:                                    # not yours, not live, or not there: all look the same
        raise ApiError("NOT_FOUND", "Session not found.")
    sessions.revoke_session(db, target.id, "revoked_by_user")
    audit_record(A.AUTH_SESSION_REVOKE, "session", target.id, "success", {"own": True, "current": target.id == session.id})
    out = Response(status_code=204)
    if target.id == session.id:
        clear_auth_cookies(out)
    return out
