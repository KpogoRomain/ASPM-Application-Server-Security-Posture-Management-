"""Loads the frozen contract files (contracts/errors.json, contracts/permissions.json).

They are the single source of truth for error codes and permission IDs. The API reads them at
start-up and refuses to run if they are missing, so code can never use a code or permission ID that
the contract does not define (CONTRACTS-001 section 12).
"""
from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional


class ContractError(RuntimeError):
    """A contract file is missing or unreadable. The app must not start."""


@dataclass(frozen=True)
class ErrorRegistry:
    http_by_code: dict[str, int]
    scan_policy_details: frozenset[str]
    scan_error_codes: frozenset[str]
    request_rejection_map: dict[str, str]
    version: str = "?"

    def http(self, code: str) -> int:
        try:
            return self.http_by_code[code]
        except KeyError:
            raise ContractError(f"error code {code!r} is not defined in contracts/errors.json") from None


@dataclass(frozen=True)
class PermissionRegistry:
    status_by_id: dict[str, str]          # id -> active | reserved
    default_roles: dict = field(default_factory=dict)
    version: str = "?"

    @property
    def ids(self) -> frozenset[str]:
        return frozenset(self.status_by_id)

    @property
    def active_ids(self) -> frozenset[str]:
        return frozenset(i for i, s in self.status_by_id.items() if s == "active")

    def require_known(self, perm_id: str) -> str:
        if perm_id not in self.status_by_id:
            raise ContractError(f"permission {perm_id!r} is not defined in contracts/permissions.json")
        return perm_id


def default_contracts_dir() -> Path:
    env = os.environ.get("ASPM_API_CONTRACTS_DIR")
    if env:
        return Path(env)
    # backend/aspm_api/contracts.py -> project root is two levels above the backend folder
    return Path(__file__).resolve().parents[2] / "contracts"


def _read_json(path: Path) -> dict:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise ContractError(f"contract file not found: {path} (set ASPM_API_CONTRACTS_DIR or copy "
                            f"the contracts/ folder next to backend/)") from None
    except (OSError, ValueError) as e:
        raise ContractError(f"contract file unreadable: {path}: {e}") from None


def load_error_registry(contracts_dir: Optional[Path] = None) -> ErrorRegistry:
    d = Path(contracts_dir) if contracts_dir else default_contracts_dir()
    data = _read_json(d / "errors.json")
    try:
        http = {e["code"]: int(e["http"]) for e in data["api_errors"]}
        policy = next((e for e in data["api_errors"] if e["code"] == "SCAN_POLICY_VIOLATION"), {})
        return ErrorRegistry(
            http_by_code=http,
            scan_policy_details=frozenset(policy.get("details_codes", [])),
            scan_error_codes=frozenset(data.get("scan_error_codes", [])),
            request_rejection_map=dict(data.get("request_rejection_codes_to_api", {})),
            version=str(data.get("version", "?")))
    except (KeyError, TypeError, ValueError) as e:
        raise ContractError(f"errors.json has an unexpected shape: {e}") from None


def load_permission_registry(contracts_dir: Optional[Path] = None) -> PermissionRegistry:
    d = Path(contracts_dir) if contracts_dir else default_contracts_dir()
    data = _read_json(d / "permissions.json")
    try:
        return PermissionRegistry(
            status_by_id={p["id"]: p.get("status", "active") for p in data["permissions"]},
            default_roles=dict(data.get("default_roles", {})),
            version=str(data.get("version", "?")))
    except (KeyError, TypeError) as e:
        raise ContractError(f"permissions.json has an unexpected shape: {e}") from None


_VERSION_HEADING = re.compile(r"^##\s+(\d+\.\d+\.\d+)\b", re.M)


def read_contract_version(contracts_dir: Optional[Path] = None) -> Optional[str]:
    """Newest version heading of contracts/CHANGELOG.md (the file is newest-first), or None if unreadable."""
    d = Path(contracts_dir) if contracts_dir else default_contracts_dir()
    try:
        text = (d / "CHANGELOG.md").read_text(encoding="utf-8")
    except OSError:
        return None
    m = _VERSION_HEADING.search(text)
    return m.group(1) if m else None
