"""User and role helpers shared by bootstrap (step B) and the admin endpoints (step C)."""
from __future__ import annotations

import re
from typing import Iterable, Optional

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from ..errors import ApiError
from ..security.permissions import REGISTRY, is_registered
from . import passwords
from .lockout import normalize_username
from .models import Role, RolePermission, User, UserRole

USERNAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{2,63}$")


def _invalid(field: str, reason: str) -> ApiError:
    return ApiError("VALIDATION_ERROR", "Invalid input.", details=[{"field": field, "reason": reason}])


def create_role(db: Session, *, name: str, permissions: Iterable[str], description: str = "",
                is_system: bool = False) -> Role:
    name = (name or "").strip()
    if not 1 <= len(name) <= 64:
        raise _invalid("name", "must be 1 to 64 characters")
    perms = sorted(set(permissions))
    unknown = [p for p in perms if not is_registered(p)]
    if unknown:
        raise _invalid("permissions", "unknown permission id: " + ", ".join(unknown))
    if db.scalar(select(Role.id).where(Role.name == name)):
        raise ApiError("CONFLICT", "A role with this name already exists.",
                       details=[{"field": "name", "reason": "duplicate"}])
    role = Role(name=name, description=description[:255], is_system=is_system)
    role.permissions = [RolePermission(permission_id=p) for p in perms]
    db.add(role)
    db.commit()
    return role


def validate_user_fields(*, username: str, display_name: str, password: str) -> str:
    """Raise VALIDATION_ERROR for bad input; return the normalised username."""
    uname = normalize_username(username)
    if not USERNAME_RE.match(uname):
        raise _invalid("username", "3 to 64 characters: letters, digits, '.', '_' or '-'")
    if not (display_name or "").strip():
        raise _invalid("display_name", "is required")
    problems = passwords.policy_problems(password, uname)
    if problems:
        raise _invalid("password", "; ".join(problems))
    return uname


def create_user(db: Session, *, username: str, display_name: str, password: str, email: Optional[str] = None,
                role_names: Iterable[str] = (), must_change_password: bool = False,
                is_active: bool = True, commit: bool = True) -> User:
    uname = validate_user_fields(username=username, display_name=display_name, password=password)
    roles = []
    for rn in role_names:
        role = db.scalar(select(Role).where(Role.name == rn))
        if role is None:
            raise _invalid("roles", f"unknown role: {rn}")
        roles.append(role)
    user = User(username=uname, display_name=display_name.strip()[:128], email=(email or None),
                password_hash=passwords.hash_password(password), must_change_password=must_change_password,
                is_active=is_active, password_changed_at=None)
    user.roles = roles
    db.add(user)
    try:
        db.commit() if commit else db.flush()
    except IntegrityError as exc:
        db.rollback()
        raise ApiError("CONFLICT", "A user with this username already exists.",
                       details=[{"field": "username", "reason": "duplicate"}]) from exc
    return user


def permissions_for_user(db: Session, user_id: str) -> frozenset[str]:
    """Union of the user's roles' permissions, limited to IDs that exist in the registry."""
    rows = db.scalars(select(RolePermission.permission_id).join(UserRole, UserRole.role_id == RolePermission.role_id)
                      .where(UserRole.user_id == user_id)).all()
    return frozenset(p for p in rows if p in REGISTRY.permissions)
