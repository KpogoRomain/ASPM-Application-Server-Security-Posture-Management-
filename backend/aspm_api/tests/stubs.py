"""TEST ONLY. Temporary stand-in for IF-1 (WP3's require_permission / current_user).

Never imported by application code. Permissions come from the request header X-Test-Permissions
(comma separated). No header -> UNAUTHENTICATED, missing permission -> FORBIDDEN.
"""
from __future__ import annotations

from fastapi import Request

from aspm_api.errors import ApiError
from aspm_api.interfaces import Interfaces


def _granted(request: Request) -> set[str] | None:
    raw = request.headers.get("x-test-permissions")
    return None if raw is None else {p.strip() for p in raw.split(",") if p.strip()}


def stub_interfaces() -> Interfaces:
    def require_permission(perm: str):
        def dependency(request: Request):
            granted = _granted(request)
            if granted is None:
                raise ApiError("UNAUTHENTICATED", "Authentication is required")
            if perm not in granted:
                raise ApiError("FORBIDDEN", "You are not allowed to do this", details=[{"reason": "missing_permission"}])
            return {"id": request.headers.get("x-test-user", "test-user"), "permissions": sorted(granted)}
        return dependency

    def current_user(request: Request):
        granted = _granted(request)
        if granted is None:
            raise ApiError("UNAUTHENTICATED", "Authentication is required")
        return {"id": request.headers.get("x-test-user", "test-user"), "permissions": sorted(granted)}

    calls: list[tuple] = []

    def audit_record(action, resource_type, resource_id, outcome, metadata=None):
        calls.append((action, resource_type, resource_id, outcome, metadata))
    audit_record.calls = calls                      # tests read app.state.interfaces.audit_record.calls

    return Interfaces(require_permission=require_permission, current_user=current_user, audit_record=audit_record)
