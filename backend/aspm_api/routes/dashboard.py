"""GET /dashboard/summary (dashboard.read)."""
from __future__ import annotations

from fastapi import APIRouter, Depends, Request

from ..deps import get_reader
from ..envelope import Envelope, envelope, sources_meta
from ..schemas.dashboard import DashboardSummary
from ..services.dashboard import build_summary


def _upstream_errors(services) -> tuple:
    """WP4's UpstreamUnavailable, imported only when a WP4 service exists (otherwise nothing can raise it)."""
    if getattr(services, "findings", None) is None and getattr(services, "health", None) is None:
        return ()
    from ..adapters.interfaces import UpstreamUnavailable
    return (UpstreamUnavailable,)


def build_router(permission, services) -> APIRouter:
    router = APIRouter(tags=["dashboard"])

    @router.get("/dashboard/summary", response_model=Envelope[DashboardSummary],
                dependencies=[Depends(permission("dashboard.read"))])
    def summary(request: Request, reader=Depends(get_reader)):
        data, errors, aggregation = build_summary(reader, services, reader.clock(), _upstream_errors(services))
        meta = sources_meta(errors)
        if aggregation:
            meta["aggregation"] = aggregation
        return envelope(request, data, **meta)

    return router
