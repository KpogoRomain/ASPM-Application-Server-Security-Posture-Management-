"""Dependencies of the scans router, and the seams to the other work packages.

* Permissions come from WP3 (`aspm_api.security.require_permission`). If WP3 is not importable the
  dependency FAILS CLOSED (500) instead of letting anybody in.
* The scan service is built from the orchestrator runtime; tests replace it with dependency_overrides.
* Audit (`audit.record`) and the user link (IF-1) come from WP3; without them POST /scans refuses to run.
"""
from __future__ import annotations

import logging
import threading
from typing import Optional

from fastapi import Depends

from .errors import ScanApiError
from .redaction import Redactor
from .runtime import OrchestratorRuntime, default_runtime
from .service import AuditSink, ScanLinkRecorder, ScanService

log = logging.getLogger(__name__)


def _permission(permission_id: str):
    try:
        from aspm_api.security import require_permission          # WP3
        return require_permission(permission_id)
    except ImportError:
        def _auth_unavailable():                                   # distinct object per permission
            raise ScanApiError("INTERNAL_ERROR", "authorization is not available")
        _auth_unavailable.__name__ = f"auth_unavailable_{permission_id.replace('.', '_')}"
        return _auth_unavailable


scans_read = _permission("scans.read")
scans_launch = _permission("scans.launch")
scans_cancel = _permission("scans.cancel")          # reserved: the route answers FEATURE_DISABLED


def _resolve_current_user():
    try:
        from aspm_api.security import current_user as wp3_current_user      # WP3
        return wp3_current_user
    except ImportError:
        return None


_wp3_user = _resolve_current_user()
if _wp3_user is not None:
    get_current_user = _wp3_user
else:
    def get_current_user():                                   # fails closed when WP3 is not importable
        raise ScanApiError("INTERNAL_ERROR", "authentication is not available")


class _FunctionAudit:
    def __init__(self, fn):
        self._fn = fn

    def record(self, action: str, resource_type: str, resource_id: Optional[str], outcome: str, metadata: dict) -> None:
        self._fn(action, resource_type, resource_id, outcome, metadata)


def _load_audit() -> Optional[AuditSink]:
    try:
        from aspm_api.security import audit_record                  # WP3 IF-1: (action, resource_type, resource_id, outcome, metadata)
        return _FunctionAudit(audit_record)
    except ImportError:
        return None


class _FunctionLinks:
    def __init__(self, fn):
        self._fn = fn

    def record_scan_link(self, scan_id: str, user_id: str, api_request_id: str) -> None:
        self._fn(scan_id, user_id, api_request_id)


def _load_links() -> Optional[ScanLinkRecorder]:
    try:
        from aspm_api.identity import record_scan_link                # WP3 IF-1 [PROPOSED name]
        return _FunctionLinks(record_scan_link)
    except ImportError:
        return None


_service: Optional[ScanService] = None
_lock = threading.Lock()


def get_scan_service() -> ScanService:
    """Read-only service (GET routes). The write dependencies are checked in get_scan_writer."""
    global _service
    with _lock:
        if _service is None:
            rt: OrchestratorRuntime = default_runtime()
            _service = ScanService(connect=rt.connect, assets=rt.assets, manifests=rt.manifests,
                                   audit=_load_audit(), links=_load_links(),
                                   redact=Redactor(rt.secret_values),
                                   runs_dir=rt.runs_dir, raw_retention_days=rt.raw_retention_days)
        return _service


def get_scan_writer(service: ScanService = Depends(get_scan_service)) -> ScanService:
    """POST /scans needs audit and the user link: without them it refuses instead of running unaudited."""
    if service._audit is None or service._links is None:
        raise ScanApiError("INTERNAL_ERROR", "audit or user-link service is not available")
    return service


def get_stream_settings():
    """SSE timings (env ASPM_API_SSE_*); tests override this dependency."""
    from .stream import StreamSettings
    return StreamSettings.from_env()


_limiter = None


def get_stream_limiter():
    """One limiter per API process; tests override this dependency."""
    global _limiter
    with _lock:
        if _limiter is None:
            from .limits import StreamLimiter, limit_from_env
            _limiter = StreamLimiter(limit_from_env())
        return _limiter
