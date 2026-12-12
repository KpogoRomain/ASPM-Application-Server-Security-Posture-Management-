"""HTTP routes of WP3, step C: users, roles, permissions, sessions of others, audit, settings.
Paths relative to /api/v1; bodies follow openapi.yaml 1.2.2. Every route needs a fully authenticated session and
the permission named in `x-permission`; unsafe methods also need the session's CSRF token.
"""
from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, Depends, Query, Request, Response
from sqlalchemy.orm import Session

from ..envelope import Envelope, ListEnvelope, envelope, list_envelope
from ..errors import ApiError
from ..pagination import paginate, parse_sort, sort_items, validate_page_params
from ..security import audit_actions as A
from ..security.audit import audit_record
from ..security.csrf import CsrfCookieRoute
from ..security.deps import CurrentUser, require_permission
from . import admin, lockout, runtime_settings
from .db import get_db
from .schemas import (AuditEventOut, PermissionOut, RoleOut, RoleWrite, SessionOut, SettingsOut, SettingsUpdate,
                      UserCreate, UserOut, UserUpdate)
from .settings import get_settings

admin_router = APIRouter(route_class=CsrfCookieRoute, tags=["identity-admin"])

USER_SORT = {"username": lambda u: u["username"], "display_name": lambda u: u["display_name"].lower(),
             "created_at": lambda u: u["created_at"], "last_login_at": lambda u: u["last_login_at"],
             "active": lambda u: u["active"]}


# ----------------------------------------------------------------------------- users

@admin_router.get("/users", response_model=ListEnvelope[UserOut])
def list_users(request: Request, page: int = 1, page_size: int = 25, q: Optional[str] = None,
               active: Optional[bool] = None, role: Optional[str] = None, sort: Optional[str] = None,
               _u: CurrentUser = Depends(require_permission("users.read")), db: Session = Depends(get_db)):
    paging = validate_page_params(page, page_size, sort)
    rows = sort_items(admin.list_users(db, q=(q or None), active=active, role=(role or None)), USER_SORT, sort,
                      default="username")
    items, total = paginate(rows, paging)
    return list_envelope(request, items, page=paging.page, page_size=paging.page_size, total=total)


@admin_router.post("/users", status_code=201, response_model=Envelope[UserOut])
def create_user(body: UserCreate, request: Request, actor: CurrentUser = Depends(require_permission("users.manage")),
                db: Session = Depends(get_db)):
    return envelope(request, admin.create_user_admin(db, actor, username=body.username, display_name=body.display_name,
                                                     initial_password=body.initial_password, roles=body.roles))


@admin_router.get("/users/{id}", response_model=Envelope[UserOut])
def get_user(id: str, request: Request, _u: CurrentUser = Depends(require_permission("users.read")),
             db: Session = Depends(get_db)):
    return envelope(request, admin.one_user(db, admin.get_user(db, id)))


@admin_router.patch("/users/{id}", response_model=Envelope[UserOut])
def update_user(id: str, body: UserUpdate, request: Request,
                actor: CurrentUser = Depends(require_permission("users.manage")), db: Session = Depends(get_db)):
    patch = {k: getattr(body, k) for k in body.model_fields_set}
    return envelope(request, admin.update_user_admin(db, actor, id, patch))


@admin_router.post("/users/{id}/disable", response_model=Envelope[UserOut])
def disable_user(id: str, request: Request, actor: CurrentUser = Depends(require_permission("users.manage")),
                 db: Session = Depends(get_db)):
    return envelope(request, admin.disable_user_admin(db, actor, id))


@admin_router.post("/users/{id}/mfa/reset", status_code=204)
def reset_user_mfa(id: str, actor: CurrentUser = Depends(require_permission("users.manage")),
                   db: Session = Depends(get_db)):
    admin.reset_mfa(db, actor, id)
    return Response(status_code=204)


@admin_router.get("/users/{id}/sessions", response_model=Envelope[list[SessionOut]])
def list_sessions_of_user(id: str, request: Request, _u: CurrentUser = Depends(require_permission("users.read")),
                          db: Session = Depends(get_db)):
    return envelope(request, admin.list_user_sessions(db, id))


@admin_router.delete("/users/{id}/sessions/{sid}", status_code=204)
def revoke_session_of_user(id: str, sid: str, actor: CurrentUser = Depends(require_permission("users.manage")),
                           db: Session = Depends(get_db)):
    admin.revoke_user_session(db, actor, id, sid)
    return Response(status_code=204)


# ----------------------------------------------------------------------------- roles and permissions

@admin_router.get("/permissions", response_model=Envelope[list[PermissionOut]])
def list_permissions(request: Request, _u: CurrentUser = Depends(require_permission("roles.read"))):
    return envelope(request, admin.permission_list())


@admin_router.get("/roles", response_model=Envelope[list[RoleOut]])
def list_roles(request: Request, _u: CurrentUser = Depends(require_permission("roles.read")),
               db: Session = Depends(get_db)):
    return envelope(request, admin.list_roles(db))


@admin_router.post("/roles", status_code=201, response_model=Envelope[RoleOut])
def create_role(body: RoleWrite, request: Request, actor: CurrentUser = Depends(require_permission("roles.manage")),
                db: Session = Depends(get_db)):
    return envelope(request, admin.create_role_admin(db, actor, name=body.name, description=body.description,
                                                     permissions=body.permissions))


@admin_router.patch("/roles/{id}", response_model=Envelope[RoleOut])    # {id} is the role name (contract 1.2.4)
def update_role(id: str, body: RoleWrite, request: Request,
                actor: CurrentUser = Depends(require_permission("roles.manage")), db: Session = Depends(get_db)):
    return envelope(request, admin.update_role_admin(db, actor, id, name=body.name, description=body.description,
                                                     permissions=body.permissions))


# ----------------------------------------------------------------------------- audit

@admin_router.get("/audit", response_model=ListEnvelope[AuditEventOut])
def read_audit(request: Request, page: int = 1, page_size: int = 25, actor_id: Optional[str] = None,
               action: Optional[str] = None, resource_type: Optional[str] = None, outcome: Optional[str] = None,
               from_: Optional[str] = Query(default=None, alias="from"), to: Optional[str] = None,
               sort: Optional[str] = None, actor: CurrentUser = Depends(require_permission("audit.read")),
               db: Session = Depends(get_db)):
    """Read-only. There is no route that writes, changes or deletes an audit event, here or anywhere."""
    paging = validate_page_params(page, page_size, sort)
    if outcome and outcome not in ("success", "failure", "denied"):
        raise ApiError("VALIDATION_ERROR", "Invalid input.", details=[{"field": "outcome", "reason": "one of success, failure, denied"}])
    field, desc = parse_sort(sort, list(admin.AUDIT_SORT), default="-occurred_at")
    t_from, t_to = admin.parse_time(from_, "from"), admin.parse_time(to, "to")
    lockout.flush_safely(db)                                 # safety net only: never blocks or fails the read
    items, total = admin.query_audit(db, actor_id=actor_id or None, action=action or None, resource_type=resource_type or None,
                                     outcome=outcome or None, time_from=t_from, time_to=t_to, sort_field=field,
                                     descending=desc, offset=paging.offset, limit=paging.page_size)
    audit_record(A.AUDIT_READ, "audit", None, "success",
                 {"filters": {k: v for k, v in {"actor_id": actor_id, "action": action, "resource_type": resource_type,
                                                 "outcome": outcome, "from": from_, "to": to}.items() if v},
                  "page": paging.page, "returned": len(items)})
    return list_envelope(request, items, page=paging.page, page_size=paging.page_size, total=total)


# ----------------------------------------------------------------------------- settings

@admin_router.get("/settings", response_model=Envelope[SettingsOut])
def read_settings(request: Request, _u: CurrentUser = Depends(require_permission("settings.read")),
                  db: Session = Depends(get_db)):
    runtime_settings.refresh_if_stale(db)
    return envelope(request, runtime_settings.to_api(get_settings()))


@admin_router.patch("/settings", response_model=Envelope[SettingsOut])
def change_settings(body: SettingsUpdate, request: Request,
                    actor: CurrentUser = Depends(require_permission("settings.manage")), db: Session = Depends(get_db)):
    patch = {k: getattr(body, k) for k in body.model_fields_set}
    new, changes = runtime_settings.update(db, patch, actor_id=actor.id)
    audit_record(A.SETTINGS_UPDATE, "settings", None, "success", {"changes": changes})
    return envelope(request, new)
