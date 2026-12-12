"""First-administrator setup (MASTER-001 s32, CHANGELOG 1.1.1 item 6 / 1.2.1).

* The route POST /setup/bootstrap exists only while no administrator exists; afterwards it answers 404.
* By default (ASPM_BOOTSTRAP_REQUIRE_TOKEN=true) it needs a one-time setup token. The server writes it to
  <ASPM_DATA_DIR>/bootstrap-token (mode 0600), valid for 1 hour, deleted on use. Whoever can read that file
  controls the host anyway; whoever can only reach the web port cannot claim a fresh install.
* DEVIATION from CHANGELOG 1.1.1 item 6, forced by the binding rule "never put secrets in logs": the token is
  written to the file ONLY. The log gets the file's path and the expiry time, never the token.
* There are no default credentials and no public registration. The administrator chooses their own password
  (policy enforced) and is then walked through MFA enrolment by the login state machine.

CLI (run on the host, as the API's user):
    python -m aspm_api.identity.bootstrap prepare   # create the token file, print its PATH
    python -m aspm_api.identity.bootstrap status    # does an administrator exist? is a token file valid?
    python -m aspm_api.identity.bootstrap seed      # create the default roles (idempotent)
"""
from __future__ import annotations

import hmac
import logging
import os
import secrets
import stat
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from ..errors import ApiError
from ..security import audit_actions as A
from ..security.audit import audit_record, set_actor, touch_context
from ..security.permissions import REGISTRY
from . import auth_service, clock, lockout, runtime_settings
from .models import Role, RolePermission, SystemFlag, User, UserRole
from .settings import get_settings
from .users import create_user, validate_user_fields

log = logging.getLogger("aspm_api.bootstrap")

ADMIN_ROLE = "administrator"
SETUP_ACCOUNT = "__setup__"          # lockout key; cannot collide with a real username (usernames start alnum)
_MAX_TOKEN_FILE_BYTES = 512

ROLE_DESCRIPTIONS = {
    "viewer": "Read-only access to dashboards, assets, findings, scans, schedules and reports.",
    "operator": "Viewer plus launching scans, generating and downloading reports, reading commands.",
    "analyst": "Same permissions as operator by default; separate role so they can diverge.",
    "administrator": "Every active permission. Cannot be edited down below that set by the console.",
}


# ----------------------------------------------------------------------------- roles

def admin_exists(db: Session) -> bool:
    """True when ANY user, active or not, holds the administrator role (a disabled administrator must not
    re-open the public setup route)."""
    return db.scalar(select(User.id).join(UserRole, UserRole.user_id == User.id)
                     .join(Role, Role.id == UserRole.role_id).where(Role.name == ADMIN_ROLE).limit(1)) is not None


def seed_default_roles(db: Session, *, commit: bool = True) -> list[str]:
    """Create the default roles from contracts/permissions.json when missing. Never overwrites a role an
    administrator has edited; only the administrator role is topped up with active permissions added later."""
    existing = {r.name: r for r in db.scalars(select(Role))}
    created: list[str] = []
    for name, perms in REGISTRY.default_roles.items():
        if name in existing:
            continue
        role = Role(name=name, description=ROLE_DESCRIPTIONS.get(name, ""), is_system=True)
        role.permissions = [RolePermission(permission_id=p) for p in sorted(perms)]
        db.add(role)
        created.append(name)
    admin = existing.get(ADMIN_ROLE)
    if admin is not None:
        have = {p.permission_id for p in admin.permissions}
        for p in sorted(REGISTRY.active - have):
            admin.permissions.append(RolePermission(permission_id=p))
    db.commit() if commit else db.flush()
    return created


# ----------------------------------------------------------------------------- setup token file

def token_path() -> Path:
    return Path(get_settings().data_dir) / "bootstrap-token"


def _read_valid_token() -> Optional[str]:
    """The token on disk when the file is a regular file, private (0600) and unexpired; else None."""
    path = token_path()
    try:
        st = os.lstat(path)
    except OSError:
        return None
    if not stat.S_ISREG(st.st_mode) or st.st_size > _MAX_TOKEN_FILE_BYTES:
        return None
    if os.name != "nt" and st.st_mode & 0o077:
        log.error("setup token file is readable by other users; ignoring it (expected mode 0600)")
        return None
    if clock.now().timestamp() >= st.st_mtime + get_settings().bootstrap_token_ttl_seconds:
        return None
    try:
        return path.read_text(encoding="utf-8").strip() or None
    except OSError:
        return None


def setup_token_expires_at() -> Optional[datetime]:
    """When the token file on disk stops being valid (its modification time plus the lifetime), or None."""
    try:
        mtime = os.lstat(token_path()).st_mtime
    except OSError:
        return None
    return datetime.fromtimestamp(mtime, timezone.utc) + timedelta(seconds=get_settings().bootstrap_token_ttl_seconds)


def _announce(path: Path, expires: Optional[datetime]) -> None:
    when = expires.strftime("%Y-%m-%d %H:%M:%S UTC") if expires else "unknown"
    log.warning("first-administrator setup is open: setup token file %s (valid until %s). Read it on the host; "
                "the token itself is never logged.", path, when)


def prepare_setup_token(db: Session, *, announce_existing: bool = False) -> Optional[Path]:
    """Make sure a valid setup token file exists while no administrator does. Returns its path (or None when
    setup is closed). Never returns or logs the token itself. `announce_existing` logs path and expiry even when the
    file was already there (the server does this at every start)."""
    path = token_path()
    if admin_exists(db):
        path.unlink(missing_ok=True)
        return None
    if _read_valid_token() is not None:
        if announce_existing:
            _announce(path, setup_token_expires_at())
        return path
    path.parent.mkdir(parents=True, exist_ok=True)
    if os.name != "nt":
        os.chmod(path.parent, 0o700)
    tmp = path.with_name(path.name + ".new")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(secrets.token_urlsafe(24) + "\n")
    ts = clock.now().timestamp()
    os.utime(tmp, (ts, ts))
    os.replace(tmp, path)
    _announce(path, datetime.fromtimestamp(ts, timezone.utc) + timedelta(seconds=get_settings().bootstrap_token_ttl_seconds))
    return path


def token_matches(provided: Optional[str]) -> bool:
    token = _read_valid_token()
    return bool(provided) and token is not None and hmac.compare_digest(provided.encode(), token.encode())


def _claim(provided: Optional[str]) -> Optional[Path]:
    """Atomically take the token (rename). Of two concurrent callers with the right token only one wins."""
    if not token_matches(provided):
        return None
    path = token_path()
    claimed = path.with_name(path.name + ".claimed")
    try:
        os.replace(path, claimed)
    except FileNotFoundError:
        return None
    return claimed


def _release(claimed: Path) -> None:
    try:
        os.replace(claimed, token_path())
    except OSError:
        log.error("could not restore the setup token after a failed setup; run `bootstrap prepare`")


# ----------------------------------------------------------------------------- the bootstrap itself

def _refuse(db: Session, reason: str, ip: Optional[str]) -> ApiError:
    lockout.record(db, account=SETUP_ACCOUNT, source_ip=ip, kind=lockout.KIND_PASSWORD, success=False)
    audit_record(A.USER_CREATE, "user", None, "denied", {"via": "bootstrap", "reason": reason})
    return ApiError("FORBIDDEN", "Setup request refused.", details=[{"reason": reason}])


def bootstrap_admin(db: Session, *, username: str, password: str, display_name: Optional[str],
                    setup_token: Optional[str], source_ip: Optional[str] = None,
                    user_agent: Optional[str] = None) -> auth_service.AuthOutcome:
    """Create the first administrator. ATOMIC regardless of the token switch: the 'bootstrap_done' flag row
    (primary key) is inserted in the same transaction as the roles and the user, so of any number of concurrent
    requests, in this process or in others, exactly one commits and the rest get 404."""
    touch_context(source_ip=source_ip, user_agent=user_agent)
    runtime_settings.refresh_if_stale(db)
    s = get_settings()
    if admin_exists(db):
        raise ApiError("NOT_FOUND", "Not found.")
    lockout.flush_safely(db)
    wait = lockout.seconds_locked(db, account=SETUP_ACCOUNT, source_ip=source_ip)
    if wait:
        lockout.note_blocked(db, account=SETUP_ACCOUNT, source_ip=source_ip, kind=lockout.KIND_BLOCKED_SETUP)
        raise ApiError("RATE_LIMITED", "Too many attempts. Try again later.",
                       details=[{"retry_after_seconds": wait}], headers={"Retry-After": str(wait)})
    claimed: Optional[Path] = None
    validate_args = dict(username=username, display_name=display_name or username, password=password)
    if s.bootstrap_require_token:
        if not token_matches(setup_token):
            prepare_setup_token(db)                    # so the owner finds a fresh file after expiry
            raise _refuse(db, "setup_token_invalid", source_ip)
        validate_user_fields(**validate_args)
        claimed = _claim(setup_token)                  # only now: a typo in the form does not burn the token
        if claimed is None:
            raise _refuse(db, "setup_token_invalid", source_ip)
    else:
        validate_user_fields(**validate_args)
        log.warning("first administrator created without a setup token (ASPM_BOOTSTRAP_REQUIRE_TOKEN=false)")
    db.rollback()                                      # end the read snapshot so the write below sees current data
    try:
        db.add(SystemFlag(key="bootstrap_done", value="1"))
        db.flush()                                     # the guard: a second concurrent bootstrap fails here
        seed_default_roles(db, commit=False)
        user = create_user(db, username=username, display_name=display_name or username, password=password,
                           role_names=[ADMIN_ROLE], must_change_password=False, commit=False)
        db.commit()
    except IntegrityError:
        db.rollback()
        if claimed is not None:
            _release(claimed)
        raise ApiError("NOT_FOUND", "Not found.") from None      # somebody else finished first: the route is closed
    except Exception:
        db.rollback()
        if claimed is not None:
            _release(claimed)
        raise
    if claimed is not None:
        claimed.unlink(missing_ok=True)                # single use
    token_path().unlink(missing_ok=True)
    set_actor(user.id, user.username)
    audit_record(A.USER_CREATE, "user", user.id, "success",
                 {"via": "bootstrap", "role": ADMIN_ROLE, "setup_gate": "token" if s.bootstrap_require_token else "none"})
    return auth_service.begin_session(db, user, source_ip=source_ip, user_agent=user_agent)


# ----------------------------------------------------------------------------- CLI

def main(argv: Optional[list[str]] = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    cmd = args[0] if args else ""
    if cmd not in ("prepare", "status", "seed"):
        print("usage: python -m aspm_api.identity.bootstrap prepare|status|seed", file=sys.stderr)
        return 2
    from . import db as dbmod
    dbmod.init_db(get_settings().database_url)
    try:
        with dbmod.get_sessionmaker()() as db:
            if cmd == "seed":
                created = seed_default_roles(db)
                print("created roles: " + (", ".join(created) if created else "none (all present)"))
            elif cmd == "status":
                exists = admin_exists(db)
                print(f"administrator exists: {'yes' if exists else 'no'}")
                if not exists:
                    print(f"setup token file: {token_path()} ({'valid' if _read_valid_token() else 'missing or expired'})")
            else:
                path = prepare_setup_token(db)
                if path is None:
                    print("setup is closed: an administrator already exists")
                else:
                    print(f"setup token file: {path}\nRead it on this host (it is not shown here). "
                          f"Valid for {get_settings().bootstrap_token_ttl_seconds // 60} minutes.")
    finally:
        dbmod.dispose_db()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
