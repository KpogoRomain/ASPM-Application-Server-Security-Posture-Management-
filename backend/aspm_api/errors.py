"""ApiError: the one exception routes (and WP3/WP4/WP5 code) raise to produce a contract error.

The code must exist in contracts/errors.json; the HTTP status comes from that file, so a route can
neither invent a code nor pick a different status.
"""
from __future__ import annotations

from typing import Any, Optional

from .contracts import ErrorRegistry, load_error_registry

_registry: Optional[ErrorRegistry] = None


def set_registry(registry: ErrorRegistry) -> None:
    global _registry
    _registry = registry


def get_registry() -> ErrorRegistry:
    global _registry
    if _registry is None:
        _registry = load_error_registry()
    return _registry


class ApiError(Exception):
    """Raise with a contract code, a safe message and optional details.

    details: list of dicts, e.g. [{"field": "page_size", "reason": "..."}] or [{"source": "defectdojo"}].
    The message is shown to the client: never put paths, SQL, tokens or stack text in it.
    """

    def __init__(self, code: str, message: str, *, details: Optional[list[dict[str, Any]]] = None,
                 headers: Optional[dict[str, str]] = None):
        super().__init__(message)
        self.code = code
        self.status = get_registry().http(code)          # raises ContractError for an unknown code
        self.message = message
        self.details = details or []
        self.headers = headers or {}


def upstream_unavailable(source: str, message: str) -> ApiError:
    """UPSTREAM_UNAVAILABLE with details[0].source naming the integration (CONTRACTS-001 section 1)."""
    return ApiError("UPSTREAM_UNAVAILABLE", message, details=[{"source": source}])
