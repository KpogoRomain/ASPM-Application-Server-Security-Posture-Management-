"""The login state machine (CONTRACTS-001 section 2): password -> MFA (or enrolment) -> password change.

Order is deliberate: for an enrolled user the MFA step always comes before a forced password
change, so a password can never be changed (and a session never promoted) without the second
factor. Wrong-credential answers are generic, and unknown users cost the same time as known ones.

Services commit their own work before writing audit records. They raise ApiError for
anything the API must report.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from ..security import audit_actions as A
from ..security.audit import audit_record, set_actor, touch_context
from ..errors import ApiError
from . import clock, lockout, passwords, recovery, runtime_settings, sessions, totp
from .constants import SessionState
from .models import AuthSession, MfaSecret, RecoveryCode, User
from .settings import get_settings

S = SessionState


@dataclass
class AuthOutcome:
    state: str
    session_id: str
    issued: Optional[sessions.IssuedSession] = None      # when set, the caller must send these cookies
    recovery_codes: Optional[list[str]] = None           # plaintext, shown once
    recovery_codes_remaining: Optional[int] = None


@dataclass
class EnrollmentStart:
    otpauth_uri: str
    secret_b32: str
    qr_svg: str


# ----------------------------------------------------------------------------- helpers

def _generic_login_error() -> ApiError:
    return ApiError("UNAUTHENTICATED", "Invalid username or password.")


def _locked_error(wait: int) -> ApiError:
    return ApiError("RATE_LIMITED", "Too many attempts. Try again later.",
                    details=[{"retry_after_seconds": wait}], headers={"Retry-After": str(wait)})


def _wrong_state(session: AuthSession) -> ApiError:
    return ApiError("FORBIDDEN", "This step is not available in the current login state.",
                    details=[{"reason": "wrong_state", "state": session.state}])


def _invalid(field: str, reason: str) -> ApiError:
    return ApiError("VALIDATION_ERROR", "Invalid input.", details=[{"field": field, "reason": reason}])


def _confirmed_mfa(db: Session, user_id: str) -> Optional[MfaSecret]:
    row = db.get(MfaSecret, user_id)
    return row if row is not None and row.confirmed_at is not None else None


def _next_state(db: Session, user: User, *, mfa_done: bool) -> SessionState:
    if not mfa_done:
        if _confirmed_mfa(db, user.id):
            return S.MFA_REQUIRED
        if get_settings().mfa_required:
            return S.MFA_ENROLLMENT_REQUIRED
    if user.must_change_password:
        return S.PASSWORD_CHANGE_REQUIRED
    return S.AUTHENTICATED


def _complete(db: Session, user: User, session: AuthSession, *, source_ip: Optional[str],
              mfa_done: bool) -> Optional[sessions.IssuedSession]:
    """Advance the session to its next state; a finished login resets the failure streak."""
    state = _next_state(db, user, mfa_done=mfa_done)
    issued = sessions.set_state(db, session, state)
    if state == S.AUTHENTICATED:
        user.last_login_at = clock.now()
        lockout.record(db, account=user.username, source_ip=source_ip, kind=lockout.KIND_SESSION,
                       success=True, user_id=user.id)
        db.commit()
    return issued


def _check_not_locked(db: Session, *, account: str, source_ip: Optional[str], blocked_kind: str,
                      user: Optional[User]) -> None:
    """Refuse while locked. The refusal is counted (login_attempts) and later audited in ONE row per lockout
    window by lockout.flush_blocked_summaries, so hammering a locked account cannot flood the audit table."""
    wait = lockout.seconds_locked(db, account=account, source_ip=source_ip)
    if wait:
        lockout.note_blocked(db, account=account, source_ip=source_ip, kind=blocked_kind,
                             user_id=user.id if user else None)
        raise _locked_error(wait)


def _unused_recovery_count(db: Session, user_id: str) -> int:
    return len(db.scalars(select(RecoveryCode.id).where(RecoveryCode.user_id == user_id,
                                                        RecoveryCode.used_at.is_(None))).all())


def _user_of(db: Session, session: AuthSession) -> User:
    user = db.get(User, session.user_id)
    if user is None:                       # cannot happen through the API (FK, resolve_session)
        raise ApiError("UNAUTHENTICATED", "No active session.")
    set_actor(user.id, user.username)
    return user


# ----------------------------------------------------------------------------- login

def login(db: Session, *, username: str, password: str, source_ip: Optional[str] = None,
          user_agent: Optional[str] = None) -> AuthOutcome:
    touch_context(source_ip=source_ip, user_agent=user_agent)
    runtime_settings.refresh_if_stale(db)
    account = lockout.normalize_username(username)
    lockout.flush_safely(db)                          # closes any finished lockout window (one audit row each)
    _check_not_locked(db, account=account, source_ip=source_ip, blocked_kind=lockout.KIND_BLOCKED_LOGIN, user=None)

    user = db.scalar(select(User).where(User.username == account)) if account else None
    ok = passwords.verify_password(user.password_hash, password) if user else (passwords.dummy_verify(password) or False)
    if user is not None:
        set_actor(user.id, user.username)
    if not ok or not user.is_active:
        lockout.record(db, account=account or None, source_ip=source_ip, kind=lockout.KIND_PASSWORD,
                       success=False, user_id=user.id if user else None)
        audit_record(A.AUTH_LOGIN, "user", user.id if user else None, "failure",
                     {"reason": "invalid_credentials" if not ok else "account_disabled"})
        raise _generic_login_error()

    if passwords.needs_rehash(user.password_hash):
        user.password_hash = passwords.hash_password(password)
    lockout.record(db, account=account, source_ip=source_ip, kind=lockout.KIND_PASSWORD, success=True, user_id=user.id)
    return begin_session(db, user, source_ip=source_ip, user_agent=user_agent)


def begin_session(db: Session, user: User, *, source_ip: Optional[str] = None,
                  user_agent: Optional[str] = None) -> AuthOutcome:
    """Open the session for a user whose password was just proven (login, or first-administrator
    bootstrap) and put it in the right state of the machine. Audits auth.login."""
    set_actor(user.id, user.username)
    state = _next_state(db, user, mfa_done=False)
    issued = sessions.create_session(db, user, state, source_ip=source_ip, user_agent=user_agent)
    if state == S.AUTHENTICATED:
        user.last_login_at = clock.now()
        lockout.record(db, account=user.username, source_ip=source_ip, kind=lockout.KIND_SESSION, success=True,
                       user_id=user.id)
    db.commit()
    audit_record(A.AUTH_LOGIN, "user", user.id, "success", {"state": state.value})
    return AuthOutcome(state.value, issued.row.id, issued)


# ----------------------------------------------------------------------------- MFA

def verify_mfa(db: Session, session: AuthSession, *, code: Optional[str] = None,
               recovery_code: Optional[str] = None, source_ip: Optional[str] = None) -> AuthOutcome:
    user = _user_of(db, session)
    if session.state != S.MFA_REQUIRED.value:
        raise _wrong_state(session)
    if (code is None) == (recovery_code is None):
        raise _invalid("code", "send exactly one of 'code' or 'recovery_code'")
    _check_not_locked(db, account=user.username, source_ip=source_ip, blocked_kind=lockout.KIND_BLOCKED_MFA, user=user)

    method, ok = ("totp", False) if code is not None else ("recovery", False)
    if code is not None:
        mfa = _confirmed_mfa(db, user.id)
        if mfa is not None:
            step = totp.match_step(totp.decrypt_secret(mfa.secret_enc), code, mfa.last_used_step)
            if step is not None:
                res = db.execute(update(MfaSecret).where(
                    MfaSecret.user_id == user.id,
                    (MfaSecret.last_used_step.is_(None)) | (MfaSecret.last_used_step < step)).values(last_used_step=step))
                db.commit()
                ok = res.rowcount == 1                  # a concurrent replay loses this race
    else:
        if recovery.looks_valid(recovery_code or ""):
            row = db.scalar(select(RecoveryCode).where(
                RecoveryCode.user_id == user.id, RecoveryCode.code_hash == recovery.hash_code(recovery_code),
                RecoveryCode.used_at.is_(None)))
            if row is not None:
                res = db.execute(update(RecoveryCode).where(RecoveryCode.id == row.id, RecoveryCode.used_at.is_(None))
                                 .values(used_at=clock.now()))
                db.commit()
                ok = res.rowcount == 1                  # single use, even under concurrency

    lockout.record(db, account=user.username, source_ip=source_ip, kind=lockout.KIND_MFA, success=ok, user_id=user.id)
    if not ok:
        audit_record(A.AUTH_MFA_VERIFY, "user", user.id, "failure", {"reason": "invalid_code", "method": method})
        raise ApiError("UNAUTHENTICATED", "Invalid verification code.")
    issued = _complete(db, user, session, source_ip=source_ip, mfa_done=True)
    remaining = _unused_recovery_count(db, user.id) if method == "recovery" else None
    audit_record(A.AUTH_MFA_VERIFY, "user", user.id, "success",
                 {"method": method, "unused_codes_left": remaining})
    return AuthOutcome(session.state, session.id, issued, recovery_codes_remaining=remaining)


def enroll_start(db: Session, session: AuthSession) -> EnrollmentStart:
    """Create a fresh pending secret. It is returned here and never again; calling this
    again before confirmation replaces the pending secret."""
    user = _user_of(db, session)
    if session.state not in (S.MFA_ENROLLMENT_REQUIRED.value, S.AUTHENTICATED.value):
        raise _wrong_state(session)
    if _confirmed_mfa(db, user.id):
        # openapi 1.2.2 documents 409 CONFLICT for enroll/start when MFA is already set up
        raise ApiError("CONFLICT", "Two-factor authentication is already set up. Ask an administrator to reset it.",
                       details=[{"reason": "already_enrolled"}])
    secret = totp.new_secret_b32()
    existing = db.get(MfaSecret, user.id)
    if existing is None:
        db.add(MfaSecret(user_id=user.id, secret_enc=totp.encrypt_secret(secret)))
    else:
        existing.secret_enc, existing.last_used_step, existing.created_at = totp.encrypt_secret(secret), None, clock.now()
    db.commit()
    audit_record(A.AUTH_MFA_ENROLL, "user", user.id, "success", {"phase": "start"})
    uri = totp.otpauth_uri(secret, user.username)
    return EnrollmentStart(uri, secret, totp.qr_svg(uri))


def enroll_confirm(db: Session, session: AuthSession, *, code: str, source_ip: Optional[str] = None) -> AuthOutcome:
    user = _user_of(db, session)
    if session.state not in (S.MFA_ENROLLMENT_REQUIRED.value, S.AUTHENTICATED.value):
        raise _wrong_state(session)
    pending = db.get(MfaSecret, user.id)
    if pending is None or pending.confirmed_at is not None:
        raise _invalid("code", "no enrolment is pending: call /auth/mfa/enroll/start first")
    _check_not_locked(db, account=user.username, source_ip=source_ip, blocked_kind=lockout.KIND_BLOCKED_MFA, user=user)
    step = totp.match_step(totp.decrypt_secret(pending.secret_enc), code, None)
    lockout.record(db, account=user.username, source_ip=source_ip, kind=lockout.KIND_MFA,
                   success=step is not None, user_id=user.id)
    if step is None:
        audit_record(A.AUTH_MFA_ENROLL, "user", user.id, "failure", {"phase": "confirm", "reason": "invalid_code"})
        raise ApiError("UNAUTHENTICATED", "Invalid verification code.")
    pending.confirmed_at, pending.last_used_step = clock.now(), step
    db.query(RecoveryCode).filter(RecoveryCode.user_id == user.id).delete()
    codes = [recovery.generate_code() for _ in range(get_settings().recovery_code_count)]
    for c in codes:
        db.add(RecoveryCode(user_id=user.id, code_hash=recovery.hash_code(c)))
    db.commit()
    issued = _complete(db, user, session, source_ip=source_ip, mfa_done=True)
    audit_record(A.AUTH_MFA_ENROLL, "user", user.id, "success", {"phase": "confirm", "codes_issued": len(codes)})
    return AuthOutcome(session.state, session.id, issued, recovery_codes=codes, recovery_codes_remaining=len(codes))


# ----------------------------------------------------------------------------- password, logout

def change_password(db: Session, session: AuthSession, *, current_password: str, new_password: str,
                    source_ip: Optional[str] = None) -> AuthOutcome:
    user = _user_of(db, session)
    if session.state not in (S.AUTHENTICATED.value, S.PASSWORD_CHANGE_REQUIRED.value):
        raise _wrong_state(session)
    _check_not_locked(db, account=user.username, source_ip=source_ip, blocked_kind=lockout.KIND_BLOCKED_PASSWORD, user=user)
    if not passwords.verify_password(user.password_hash, current_password):
        lockout.record(db, account=user.username, source_ip=source_ip, kind=lockout.KIND_PASSWORD,
                       success=False, user_id=user.id)
        audit_record(A.AUTH_PASSWORD_CHANGE, "user", user.id, "failure", {"reason": "wrong_current_password"})
        raise _invalid("current_password", "is incorrect")
    problems = passwords.policy_problems(new_password, user.username)
    if passwords.verify_password(user.password_hash, new_password):
        problems.append("must differ from the current password")
    if problems:
        audit_record(A.AUTH_PASSWORD_CHANGE, "user", user.id, "failure", {"reason": "policy"})
        raise _invalid("new_password", "; ".join(problems))
    user.password_hash, user.must_change_password = passwords.hash_password(new_password), False
    user.password_changed_at = clock.now()
    db.commit()
    revoked = sessions.revoke_user_sessions(db, user.id, "password_changed", except_session_id=session.id)
    issued = _complete(db, user, session, source_ip=source_ip, mfa_done=True)
    audit_record(A.AUTH_PASSWORD_CHANGE, "user", user.id, "success", {"other_sessions_revoked": revoked})
    return AuthOutcome(session.state, session.id, issued)


def logout(db: Session, session: AuthSession) -> None:
    user = _user_of(db, session)
    sessions.revoke_session(db, session.id, "logout")
    audit_record(A.AUTH_LOGOUT, "session", session.id, "success", {"user": user.username})
