"""IF-1: the boundary to WP3 (identity, RBAC, audit).

Assumed contract [VERIFY with WP3; the documents name the exports but not the import path]:

    from aspm_api.security import current_user, require_permission
    require_permission("assets.read")  -> a FastAPI dependency; returns the user, or raises
                                          aspm_api.errors.ApiError("UNAUTHENTICATED" | "FORBIDDEN" | ...)

Routes never import WP3 directly. They receive an `Interfaces` object from the app factory, so tests
can pass a stub and production passes WP3's functions.

Fail closed: if WP3's package is not installed, every protected route answers UNAUTHENTICATED.
There is no "allow everything" fallback and no switch that turns authorization off.
"""
from __future__ import annotations

import importlib
import logging
from dataclasses import dataclass
from typing import Any, Callable

from .contracts import PermissionRegistry
from .errors import ApiError

log = logging.getLogger("aspm_api.interfaces")


def _audit_unavailable(*_a, **_k) -> None:
    """Default audit: refuses. A route that must audit never acts silently when auditing is not wired."""
    raise RuntimeError("audit_record is not available")


@dataclass(frozen=True)
class Interfaces:
    require_permission: Callable[[str], Callable[..., Any]]
    current_user: Callable[..., Any]
    available: bool = True          # False when WP3 is missing (fail-closed provider)
    # audit_record(action, resource_type, resource_id, outcome, metadata) -> None  (WP3, aspm_api.security)
    audit_record: Callable[..., Any] = _audit_unavailable


def _closed_dependency() -> None:
    """A FastAPI dependency without parameters: always refuses."""
    raise ApiError("UNAUTHENTICATED", "Authentication is not available")


def fail_closed_interfaces() -> Interfaces:
    return Interfaces(require_permission=lambda perm: _closed_dependency,
                      current_user=_closed_dependency, available=False)


def load_wp3_interfaces() -> Interfaces:
    """WP3's exports if aspm_api.security is installed; otherwise the fail-closed provider.
    An ImportError *inside* an existing WP3 package is a real bug and is not swallowed."""
    try:
        mod = importlib.import_module("aspm_api.security")
    except ModuleNotFoundError as e:
        if e.name not in ("aspm_api.security", "aspm_api"):
            raise
        log.error("aspm_api.security (WP3) is not installed: every protected route is closed")
        return fail_closed_interfaces()
    return Interfaces(require_permission=mod.require_permission, current_user=mod.current_user,
                      audit_record=getattr(mod, "audit_record", _audit_unavailable))


class PermissionGuard:
    """Wraps require_permission so a route can only use permission IDs defined in permissions.json."""

    def __init__(self, interfaces: Interfaces, registry: PermissionRegistry):
        self._if, self._reg = interfaces, registry
        self.issued: list[tuple[Any, str]] = []   # (dependency, permission id): lets a test see what each route declares

    def __call__(self, perm_id: str):
        self._reg.require_known(perm_id)          # ContractError at start-up, never at request time
        dependency = self._if.require_permission(perm_id)
        self.issued.append((dependency, perm_id))
        return dependency

    def permission_of(self, dependency: Any):
        for dep, perm in self.issued:
            if dep is dependency:
                return perm
        return None
