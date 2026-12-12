"""GET /system/health (unauthenticated liveness) and GET /system/info (dashboard.read)."""
from __future__ import annotations

from fastapi import APIRouter, Depends, Request

from .. import __version__
from ..envelope import Envelope, envelope
from ..schemas.system import HealthData, SystemInfo


def build_router(permission) -> APIRouter:
    router = APIRouter(tags=["system"])

    @router.get("/system/health", response_model=Envelope[HealthData])
    def health(request: Request):
        # Liveness only: no dependency is touched, so it answers even when Dojo or state.db is down.
        return envelope(request, {"status": "ok"})

    @router.get("/system/info", response_model=Envelope[SystemInfo],
                dependencies=[Depends(permission("dashboard.read"))])
    def info(request: Request):
        reader = request.app.state.reader
        # Nothing else: no paths, hostnames, upstream versions or secrets (CHANGELOG 1.1.1 item 1).
        return envelope(request, {
            "api_version": __version__,
            "contract_version": request.app.state.contract_version,
            "orchestrator_schema_version": reader.schema_version(),
            "timezone": reader.timezone,
            "features": {"scan_cancel": False, "findings_triage": False, "reports_send": False},
        })

    return router
