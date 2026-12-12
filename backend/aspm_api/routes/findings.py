"""Findings routes over WP4's FindingsService (IF-2). Reads are mounted only when that service exists.
The reserved triage route needs no upstream and is always mounted: FEATURE_DISABLED (501)."""
from __future__ import annotations

from typing import Literal, Optional

from fastapi import APIRouter, Depends, Request

from ..deps import get_reader, page_params
from ..envelope import Envelope, ListEnvelope, envelope, list_envelope
from ..errors import ApiError
from ..pagination import PageParams, parse_sort
from ..schemas.findings import Finding

FINDING_SORT_FIELDS = ("priority", "severity", "epss_score", "first_seen")      # same set as WP4's FINDING_SORT_FIELDS
Severity = Literal["critical", "high", "medium", "low", "info"]
FindingStatus = Literal["active", "mitigated", "false_positive", "risk_accepted", "out_of_scope", "duplicate"]


def _dump(model) -> dict:
    return model.model_dump(mode="json", by_alias=True)


def build_router(permission, findings) -> APIRouter:
    router = APIRouter(tags=["findings"])

    @router.post("/findings/{id}/triage", dependencies=[Depends(permission("findings.triage"))])
    def triage(id: str):
        raise ApiError("FEATURE_DISABLED", "Finding triage is not available in this version")

    if findings is None:
        return router

    from ..adapters.interfaces import FindingFilters       # WP4 exists: safe to import now

    def _page(request: Request, result, paging: PageParams):
        # Never a plain sum across origins: the dashboard aggregation is separate, lists are per origin.
        return list_envelope(request, [_dump(i) for i in result.items], page=paging.page,
                             page_size=paging.page_size, total=result.total, aggregation="per_origin")

    @router.get("/findings", response_model=ListEnvelope[Finding], dependencies=[Depends(permission("findings.read"))])
    def list_findings(request: Request, paging: PageParams = Depends(page_params), asset: Optional[str] = None,
                      priority: Optional[Literal["p1", "p2", "p3", "p4", "p5"]] = None,
                      severity: Optional[Severity] = None, status: Optional[FindingStatus] = None,
                      origin: Optional[str] = None,
                      environment: Optional[Literal["production", "preproduction"]] = None,
                      cve: Optional[str] = None, kev: Optional[bool] = None, q: Optional[str] = None,
                      sort: Optional[str] = None):
        parse_sort(sort, FINDING_SORT_FIELDS)              # reject unknown fields before asking WP4
        filters = FindingFilters(asset=asset, priority=priority, severity=severity, status=status, origin=origin,
                                 environment=environment, cve=cve, kev=kev, q=q)
        result = findings.list(filters, page=paging.page, page_size=paging.page_size, sort=sort)
        return _page(request, result, paging)

    @router.get("/findings/{id}", response_model=Envelope[Finding],
                dependencies=[Depends(permission("findings.read"))])
    def get_finding(id: str, request: Request):
        return envelope(request, _dump(findings.get(id)))          # NotFound -> 404 via the adapter handler

    @router.get("/assets/{id}/findings", response_model=ListEnvelope[Finding],
                dependencies=[Depends(permission("findings.read"))])
    def asset_findings(id: str, request: Request, paging: PageParams = Depends(page_params),
                       reader=Depends(get_reader)):
        if not reader.has_asset(id):                # AssetCacheUnavailable -> 502 (source defectdojo)
            raise ApiError("NOT_FOUND", "Asset not found")
        result = findings.list(FindingFilters(asset=id), page=paging.page, page_size=paging.page_size)
        return _page(request, result, paging)

    return router
