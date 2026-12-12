"""Permission registry, loaded from contracts/permissions.json and validated at import.

Code checks permission IDs, never role names (CONTRACTS-001 section 3). A malformed registry
stops the application from starting: a silently wrong permission list is a security bug.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

from ._contracts import ContractError, load_json

_ID_RE = re.compile(r"^[a-z][a-z_]*\.[a-z][a-z_]*$")
STATUSES = ("active", "reserved")


class PermissionRegistryError(ContractError):
    pass


@dataclass(frozen=True)
class Permission:
    id: str
    status: str
    note: str | None = None


@dataclass(frozen=True)
class Registry:
    version: str
    permissions: Mapping[str, Permission]
    default_roles: Mapping[str, frozenset[str]]

    @property
    def active(self) -> frozenset[str]:
        return frozenset(p.id for p in self.permissions.values() if p.status == "active")

    @property
    def reserved(self) -> frozenset[str]:
        return frozenset(p.id for p in self.permissions.values() if p.status == "reserved")


def expand_default_roles(spec: Mapping[str, list[str]], permissions: Mapping[str, Permission]
                         ) -> dict[str, frozenset[str]]:
    """Expand '@role' (include another default role) and '*active' (every active permission)."""
    active = frozenset(p.id for p in permissions.values() if p.status == "active")
    out: dict[str, frozenset[str]] = {}

    def resolve(name: str, trail: tuple[str, ...]) -> frozenset[str]:
        if name in out:
            return out[name]
        if name in trail:
            raise PermissionRegistryError(f"default role cycle: {' -> '.join(trail + (name,))}")
        if name not in spec:
            raise PermissionRegistryError(f"default role references unknown role '@{name}'")
        perms: set[str] = set()
        for item in spec[name]:
            if item == "*active":
                perms |= active
            elif item.startswith("@"):
                perms |= resolve(item[1:], trail + (name,))
            elif item in permissions:
                perms.add(item)
            else:
                raise PermissionRegistryError(f"default role '{name}' lists unknown permission '{item}'")
        out[name] = frozenset(perms)
        return out[name]

    for role in spec:
        resolve(role, ())
    return out


def parse_registry(raw: Any) -> Registry:
    if not isinstance(raw, dict):
        raise PermissionRegistryError("permissions.json must be an object")
    version = raw.get("version")
    if not isinstance(version, str) or not re.fullmatch(r"\d+\.\d+\.\d+", version):
        raise PermissionRegistryError("permissions.json needs a semantic 'version'")
    items = raw.get("permissions")
    if not isinstance(items, list) or not items:
        raise PermissionRegistryError("permissions.json needs a non-empty 'permissions' list")
    perms: dict[str, Permission] = {}
    for item in items:
        if not isinstance(item, dict) or not isinstance(item.get("id"), str):
            raise PermissionRegistryError(f"bad permission entry: {item!r}")
        pid, status = item["id"], item.get("status")
        if not _ID_RE.match(pid):
            raise PermissionRegistryError(f"bad permission id: {pid!r}")
        if status not in STATUSES:
            raise PermissionRegistryError(f"permission {pid}: status must be one of {STATUSES}")
        if pid in perms:
            raise PermissionRegistryError(f"duplicate permission id: {pid}")
        perms[pid] = Permission(pid, status, item.get("note"))
    spec = raw.get("default_roles")
    if not isinstance(spec, dict):
        raise PermissionRegistryError("permissions.json needs 'default_roles'")
    for role, lst in spec.items():
        if not isinstance(lst, list) or not all(isinstance(x, str) for x in lst):
            raise PermissionRegistryError(f"default role '{role}' must be a list of strings")
    return Registry(version, perms, expand_default_roles(spec, perms))


def load_registry(directory: Path | None = None) -> Registry:
    return parse_registry(load_json("permissions.json", directory))


REGISTRY: Registry = load_registry()          # validated at import


def is_registered(permission_id: str) -> bool:
    return permission_id in REGISTRY.permissions


def require_registered(permission_id: str) -> str:
    if permission_id not in REGISTRY.permissions:
        raise ValueError(f"unknown permission id {permission_id!r} (not in contracts/permissions.json)")
    return permission_id
