"""Administration services: users, roles, permissions, sessions of others, audit queries, settings.

Beyond the contract's permission checks (users.manage, roles.manage ...), three rules keep administration from
becoming a way around authorization:
  1. No privilege escalation: you cannot grant, by role or by user, a permission you do not hold yourself.
  2. You cannot manage (edit, disable, reset MFA, revoke sessions of) a user who holds a permission you lack.
  3. The last active administrator cannot be disabled or demoted, nobody can disable themselves, and the
     'administrator' role always keeps every active permission.
All refusals are FORBIDDEN (rules) or VALIDATION_ERROR (bad input) with a machine-readable details[0].reason.
"""
from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any, Iterable, Optional

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..errors import ApiError
from ..security import audit_actions as A
from ..security.audit import audit_record
from ..security.deps import CurrentUser
from ..security.permissions import REGISTRY
from . import sessions
from .bootstrap import ADMIN_ROLE
from .models import AuditEvent, AuthSession, MfaSecret, RecoveryCode, Role, RolePermission, User, UserRole
from .users import create_user, permissions_for_user, validate_user_fields

ROLE_NAME_MAX = 64
ROLE_NAME_RE = re.compile(r"^[a-z][a-z0-9_-]{1,63}$")


def _forbid(reason: str, message: str, **extra: Any) -> ApiError:
    return ApiError("FORBIDDEN", message, details=[{"reason": reason, **extra}])


def _invalid(field: str, reason: str) -> ApiError:
    return ApiError("VALIDATION_ERROR", "Invalid input.", details=[{"field": field, "reason": reason}])


def _not_found(what: str) -> ApiError:
    return ApiError("NOT_FOUND", f"{what} not found.")


# ============================================================================== users

def user_dict(user: User, mfa_enabled: bool) -> dict:
    return {"id": user.id, "username": user.username, "display_name": user.display_name, "active": user.is_active,
            "mfa_enabled": mfa_enabled, "roles": sorted(r.name for r in user.roles),
            "created_at": user.created_at, "last_login_at": user.last_login_at}


def _mfa_enabled(db: Session, user_ids: Iterable[str]) -> set[str]:
    ids = list(user_ids)
    if not ids:
        return set()
    return set(db.scalars(select(MfaSecret.user_id).where(MfaSecret.user_id.in_(ids), MfaSecret.confirmed_at.is_not(None))))


def one_user(db: Session, user: User) -> dict:
    return user_dict(user, user.id in _mfa_enabled(db, [user.id]))


def get_user(db: Session, user_id: str) -> User:
    user = db.get(User, user_id)
    if user is None:
        raise _not_found("User")
    return user


def list_users(db: Session, *, q: Optional[str], active: Optional[bool], role: Optional[str]) -> list[dict]:
    stmt = select(User)
    if q:
        stmt = stmt.where(User.username.icontains(q, autoescape=True) | User.display_name.icontains(q, autoescape=True))
    if active is not None:
        stmt = stmt.where(User.is_active.is_(active))
    if role:
        stmt = stmt.where(User.id.in_(select(UserRole.user_id).join(Role, Role.id == UserRole.role_id).where(Role.name == role)))
    users = list(db.scalars(stmt))
    mfa = _mfa_enabled(db, [u.id for u in users])
    return [user_dict(u, u.id in mfa) for u in users]


def _roles_by_name(db: Session, names: Iterable[str], field: str = "roles") -> list[Role]:
    wanted = list(dict.fromkeys(names))
    found = {r.name: r for r in db.scalars(select(Role).where(Role.name.in_(wanted)))} if wanted else {}
    missing = [n for n in wanted if n not in found]
    if missing:
        raise _invalid(field, "unknown role: " + ", ".join(missing))
    return [found[n] for n in wanted]


def _perms(roles: Iterable[Role]) -> frozenset[str]:
    return frozenset(p.permission_id for r in roles for p in r.permissions if p.permission_id in REGISTRY.permissions)


def _assert_can_grant(actor: CurrentUser, perms: Iterable[str]) -> None:
    missing = sorted(set(perms) - actor.permissions)
    if missing:
        raise _forbid("cannot_grant_permission", "You cannot grant permissions you do not hold yourself.",
                      permissions=missing)


def _assert_can_manage(db: Session, actor: CurrentUser, target: User) -> None:
    if target.id == actor.id:
        return
    if not permissions_for_user(db, target.id) <= actor.permissions:
        raise _forbid("target_has_more_privileges", "You cannot manage a user who holds permissions you do not have.")


def _active_admin_ids(db: Session) -> set[str]:
    return set(db.scalars(select(User.id).join(UserRole, UserRole.user_id == User.id).join(Role, Role.id == UserRole.role_id)
                          .where(Role.name == ADMIN_ROLE, User.is_active.is_(True))))


def _assert_not_last_admin(db: Session, target: User, message: str) -> None:
    ids = _active_admin_ids(db)
    if target.id in ids and ids == {target.id}:
        raise _forbid("last_administrator", message)


def create_user_admin(db: Session, actor: CurrentUser, *, username: str, display_name: str, initial_password: str,
                      roles: list[str]) -> dict:
    validate_user_fields(username=username, display_name=display_name, password=initial_password)
    role_rows = _roles_by_name(db, roles)
    _assert_can_grant(actor, _perms(role_rows))
    user = create_user(db, username=username, display_name=display_name, password=initial_password,
                       role_names=[r.name for r in role_rows], must_change_password=True)      # 409 on a duplicate name
    audit_record(A.USER_CREATE, "user", user.id, "success",
                 {"username": user.username, "roles": sorted(r.name for r in role_rows), "must_change_password": True})
    return one_user(db, user)


def _disable(db: Session, actor: CurrentUser, target: User) -> int:
    if target.id == actor.id:
        raise _forbid("cannot_disable_self", "You cannot disable your own account.")
    _assert_not_last_admin(db, target, "The last active administrator cannot be disabled.")
    target.is_active = False
    db.commit()
    return sessions.revoke_user_sessions(db, target.id, "user_disabled")


def update_user_admin(db: Session, actor: CurrentUser, user_id: str, patch: dict[str, Any]) -> dict:
    target = get_user(db, user_id)
    _assert_can_manage(db, actor, target)
    changed: dict[str, Any] = {}
    disabled_sessions = 0
    disabling = patch.get("active") is False and target.is_active

    if "roles" in patch:
        new_roles = _roles_by_name(db, patch["roles"])
        old_names, new_names = {r.name for r in target.roles}, {r.name for r in new_roles}
        added = sorted(new_names - old_names)
        removed = sorted(old_names - new_names)
        if added:
            _assert_can_grant(actor, _perms(r for r in new_roles if r.name in added))
        if ADMIN_ROLE in removed and target.is_active and not disabling:
            _assert_not_last_admin(db, target, "The last active administrator cannot lose the administrator role.")
        if added or removed:
            target.roles = new_roles
            changed["roles"] = {"added": added, "removed": removed}
    if "display_name" in patch and patch["display_name"].strip() != target.display_name:
        if not patch["display_name"].strip():
            raise _invalid("display_name", "is required")
        target.display_name = patch["display_name"].strip()[:128]
        changed["display_name"] = True
    if patch.get("active") is True and not target.is_active:
        target.is_active = True
        changed["active"] = True
    if disabling:
        if ADMIN_ROLE in {r.name for r in target.roles}:
            _assert_not_last_admin(db, target, "The last active administrator cannot be disabled.")
        db.flush()
        disabled_sessions = _disable(db, actor, target)
    else:
        db.commit()
    db.refresh(target)
    if disabling:
        audit_record(A.USER_DISABLE, "user", target.id, "success", {"sessions_revoked": disabled_sessions, "via": "update"})
    if changed:
        audit_record(A.USER_UPDATE, "user", target.id, "success", {"changed": changed})
    return one_user(db, target)


def disable_user_admin(db: Session, actor: CurrentUser, user_id: str) -> dict:
    target = get_user(db, user_id)
    _assert_can_manage(db, actor, target)
    revoked = _disable(db, actor, target) if target.is_active else 0
    db.refresh(target)
    audit_record(A.USER_DISABLE, "user", target.id, "success", {"sessions_revoked": revoked})
    return one_user(db, target)


def reset_mfa(db: Session, actor: CurrentUser, user_id: str) -> None:
    target = get_user(db, user_id)
    _assert_can_manage(db, actor, target)
    had = db.get(MfaSecret, target.id) is not None
    db.query(RecoveryCode).filter(RecoveryCode.user_id == target.id).delete()
    db.query(MfaSecret).filter(MfaSecret.user_id == target.id).delete()
    db.commit()
    revoked = sessions.revoke_user_sessions(db, target.id, "mfa_reset")
    audit_record(A.AUTH_MFA_RESET, "user", target.id, "success", {"had_mfa": had, "sessions_revoked": revoked})


def list_user_sessions(db: Session, user_id: str) -> list[dict]:
    target = get_user(db, user_id)
    return [sessions.session_out(r) for r in sessions.live_sessions(db, target.id)]


def revoke_user_session(db: Session, actor: CurrentUser, user_id: str, sid: str) -> None:
    target = get_user(db, user_id)
    _assert_can_manage(db, actor, target)
    row = next((r for r in sessions.live_sessions(db, target.id) if r.id == sid), None)
    if row is None:
        raise _not_found("Session")
    sessions.revoke_session(db, row.id, "revoked_by_admin")
    audit_record(A.AUTH_SESSION_REVOKE, "session", row.id, "success", {"user": target.username, "by_admin": True})


# ============================================================================== roles and permissions

def role_dict(role: Role) -> dict:
    # CHANGELOG 1.2.4: a role's id equals its name (a lower-case slug); the database key stays internal.
    return {"id": role.name, "name": role.name, "description": role.description,
            "permissions": sorted(p.permission_id for p in role.permissions), "system": role.is_system}


def list_roles(db: Session) -> list[dict]:
    return [role_dict(r) for r in db.scalars(select(Role).order_by(Role.is_system.desc(), Role.name))]


def permission_list() -> list[dict]:
    out = []
    for p in sorted(REGISTRY.permissions.values(), key=lambda x: x.id):
        d = {"id": p.id, "status": p.status}
        if p.note:
            d["note"] = p.note
        out.append(d)
    return out


def _clean_permissions(perms: list[str]) -> list[str]:
    unique = list(dict.fromkeys(perms))
    unknown = [p for p in unique if p not in REGISTRY.permissions]
    if unknown:
        raise _invalid("permissions", "unknown permission id: " + ", ".join(unknown))
    reserved = [p for p in unique if p in REGISTRY.reserved]
    if reserved:
        raise _invalid("permissions", "reserved permissions cannot be granted yet: " + ", ".join(reserved))
    return sorted(unique)


def _clean_role_name(name: str) -> str:
    name = (name or "").strip()
    if not ROLE_NAME_RE.match(name):
        raise _invalid("name", "must be a lower-case slug: 2 to 64 characters, starting with a letter, then letters, "
                               "digits, '-' or '_'")
    return name


def create_role_admin(db: Session, actor: CurrentUser, *, name: str, description: Optional[str],
                      permissions: list[str]) -> dict:
    name, perms = _clean_role_name(name), _clean_permissions(permissions)
    _assert_can_grant(actor, perms)
    if db.scalar(select(Role.id).where(func.lower(Role.name) == name.lower())):
        raise ApiError("CONFLICT", "A role with this name already exists.", details=[{"field": "name", "reason": "duplicate"}])
    role = Role(name=name, description=(description or "")[:255], is_system=False)
    role.permissions = [RolePermission(permission_id=p) for p in perms]
    db.add(role)
    db.commit()
    audit_record(A.ROLE_UPDATE, "role", role.name, "success", {"operation": "create", "name": name, "permissions": perms})
    return role_dict(role)


def update_role_admin(db: Session, actor: CurrentUser, role_id: str, *, name: str, description: Optional[str],
                      permissions: list[str]) -> dict:
    role = db.scalar(select(Role).where(Role.name == role_id))        # the API id is the role name
    if role is None:
        raise _not_found("Role")
    name, perms = _clean_role_name(name), _clean_permissions(permissions)
    if role.is_system and name != role.name:
        raise _invalid("name", "system roles keep their name")
    if role.name == ADMIN_ROLE and set(perms) != set(REGISTRY.active):
        raise _invalid("permissions", "the administrator role always holds every active permission")
    old = {p.permission_id for p in role.permissions}
    added, removed = sorted(set(perms) - old), sorted(old - set(perms))
    _assert_can_grant(actor, added)
    if name != role.name and db.scalar(select(Role.id).where(func.lower(Role.name) == name.lower(), Role.id != role.id)):
        raise ApiError("CONFLICT", "A role with this name already exists.", details=[{"field": "name", "reason": "duplicate"}])
    before = {"name": role.name, "description": role.description}
    role.name = name
    if description is not None:
        role.description = description[:255]
    role.permissions = [RolePermission(role_id=role.id, permission_id=p) for p in perms]
    db.commit()
    audit_record(A.ROLE_UPDATE, "role", role.name, "success",
                 {"operation": "update", "added": added, "removed": removed,
                  "renamed_from": before["name"] if before["name"] != name else None})
    return role_dict(role)


# ============================================================================== audit

AUDIT_SORT = {"occurred_at": AuditEvent.occurred_at, "action": AuditEvent.action, "outcome": AuditEvent.outcome,
              "actor_username": AuditEvent.actor_username, "resource_type": AuditEvent.resource_type}


def parse_time(value: Optional[str], field: str) -> Optional[datetime]:
    if value is None or value == "":
        return None
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise _invalid(field, "must be an ISO 8601 date-time, for example 2026-12-07T10:00:00Z") from None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def audit_dict(r: AuditEvent) -> dict:
    return {"id": r.id, "occurred_at": r.occurred_at, "actor_id": r.actor_id, "actor_username": r.actor_username,
            "action": r.action, "resource_type": r.resource_type, "resource_id": r.resource_id, "outcome": r.outcome,
            "request_id": r.request_id or "", "source_ip": r.source_ip, "metadata": r.metadata_ or {}}


def query_audit(db: Session, *, actor_id: Optional[str], action: Optional[str], resource_type: Optional[str],
                outcome: Optional[str], time_from: Optional[datetime], time_to: Optional[datetime],
                sort_field: str, descending: bool, offset: int, limit: int) -> tuple[list[dict], int]:
    stmt = select(AuditEvent)
    for col, val in ((AuditEvent.actor_id, actor_id), (AuditEvent.action, action),
                     (AuditEvent.resource_type, resource_type), (AuditEvent.outcome, outcome)):
        if val:
            stmt = stmt.where(col == val)
    if time_from:
        stmt = stmt.where(AuditEvent.occurred_at >= time_from)
    if time_to:
        stmt = stmt.where(AuditEvent.occurred_at <= time_to)
    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    col = AUDIT_SORT[sort_field]
    order = (col.desc(), AuditEvent.id.desc()) if descending else (col.asc(), AuditEvent.id.asc())
    rows = db.scalars(stmt.order_by(*order).offset(offset).limit(limit)).all()
    return [audit_dict(r) for r in rows], total
