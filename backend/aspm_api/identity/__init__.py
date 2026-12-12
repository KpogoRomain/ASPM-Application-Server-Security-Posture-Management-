"""WP3 identity package: users, roles, sessions, MFA, login state machine.

Public names (resolved lazily, so importing aspm_api.security never creates an import cycle with the
router, which itself imports aspm_api.security):

    router               FastAPI router, paths relative to /api/v1 (mounted by WP1's app factory)
    record_scan_link     IF-1 addition for WP5: record_scan_link(scan_id, user_id, api_request_id)
    init_identity / shutdown_identity    start-up hooks for the API process
"""
from __future__ import annotations

from typing import Any

_LAZY = {
    "router": ("api", "router"),               # the submodule is `api`, NOT `router`: a submodule named
    "record_scan_link": ("scan_links", "record_scan_link"),     # `router` would replace the attribute
    "init_identity": ("lifecycle", "init_identity"),
    "shutdown_identity": ("lifecycle", "shutdown_identity"),
}
__all__ = sorted(_LAZY)


def __getattr__(name: str) -> Any:
    if name in _LAZY:
        import importlib
        module, attr = _LAZY[name]
        value = getattr(importlib.import_module(f"{__name__}.{module}"), attr)
        globals()[name] = value
        return value
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
