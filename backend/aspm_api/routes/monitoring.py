"""Wazuh monitoring (monitoring.read) over WP4's MonitoringService. Alerts, FIM and SCA arrive in contract 1.3."""
from __future__ import annotations

from typing import Literal, Optional

from fastapi import APIRouter, Depends, Request

from ..deps import page_params
from ..envelope import Envelope, ListEnvelope, envelope, list_envelope, sources_meta
from ..pagination import PageParams
from ..schemas.monitoring import MonitoringAgent, MonitoringSummary, MonitoringVulnerability
from ..services.integrations import dump


def build_router(permission, monitoring) -> APIRouter:
    router = APIRouter(tags=["monitoring"])
    guard = [Depends(permission("monitoring.read"))]

    @router.get("/monitoring/summary", response_model=Envelope[MonitoringSummary], dependencies=guard)
    def summary(request: Request):
        data = dump(monitoring.summary())                # UpstreamUnavailable (both sources down) -> 502
        missing = [k for k in ("agents", "vulnerabilities") if data.get(k) is None]
        error = f"Wazuh {' and '.join(missing)} unavailable" if missing else None
        return envelope(request, data, **sources_meta({"wazuh": error}))

    @router.get("/monitoring/agents", response_model=ListEnvelope[MonitoringAgent], dependencies=guard)
    def agents(request: Request, paging: PageParams = Depends(page_params)):
        page = monitoring.agents(page=paging.page, page_size=paging.page_size)
        return list_envelope(request, [dump(i) for i in page.items], page=paging.page, page_size=paging.page_size,
                             total=page.total)

    @router.get("/monitoring/vulnerabilities", response_model=ListEnvelope[MonitoringVulnerability], dependencies=guard)
    def vulnerabilities(request: Request, paging: PageParams = Depends(page_params),
                        severity: Optional[Literal["critical", "high", "medium", "low", "info"]] = None,
                        agent: Optional[str] = None):
        page = monitoring.vulnerabilities(severity=severity, agent=agent, page=paging.page, page_size=paging.page_size)
        return list_envelope(request, [dump(i) for i in page.items], page=paging.page, page_size=paging.page_size,
                             total=page.total)

    return router
