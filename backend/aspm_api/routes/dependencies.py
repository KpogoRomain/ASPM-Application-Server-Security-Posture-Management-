"""Dependency-Track routes over WP4's DependencyService (IF-2). Mounted only when that service exists."""
from __future__ import annotations

from typing import Literal, Optional

from fastapi import APIRouter, Depends, Request

from ..deps import page_params
from ..envelope import Envelope, ListEnvelope, envelope, list_envelope
from ..pagination import PageParams
from ..schemas.dependencies import DependencyComponent, DependencyProject, DependencyVulnerability


def _dump(model) -> dict:
    return model.model_dump(mode="json", by_alias=True)


def build_router(permission, deps) -> APIRouter:
    router = APIRouter(tags=["dependencies"])
    guard = [Depends(permission("dependencies.read"))]

    def _page(request: Request, result, paging: PageParams):
        return list_envelope(request, [_dump(i) for i in result.items], page=paging.page,
                             page_size=paging.page_size, total=result.total)

    @router.get("/dependencies/projects", response_model=ListEnvelope[DependencyProject], dependencies=guard)
    def list_projects(request: Request, paging: PageParams = Depends(page_params), q: Optional[str] = None,
                      asset: Optional[str] = None):
        return _page(request, deps.projects(q=q, asset=asset, page=paging.page, page_size=paging.page_size), paging)

    @router.get("/dependencies/projects/{uuid}", response_model=Envelope[DependencyProject], dependencies=guard)
    def get_project(uuid: str, request: Request):
        return envelope(request, _dump(deps.project(uuid)))        # NotFound -> 404 via the adapter handler

    @router.get("/dependencies/projects/{uuid}/components", response_model=ListEnvelope[DependencyComponent],
                dependencies=guard)
    def list_components(uuid: str, request: Request, paging: PageParams = Depends(page_params)):
        return _page(request, deps.components(uuid, page=paging.page, page_size=paging.page_size), paging)

    @router.get("/dependencies/projects/{uuid}/vulnerabilities",
                response_model=ListEnvelope[DependencyVulnerability], dependencies=guard)
    def list_vulnerabilities(uuid: str, request: Request, paging: PageParams = Depends(page_params),
                             severity: Optional[Literal["critical", "high", "medium", "low", "info", "unassigned"]] = None):
        return _page(request, deps.vulnerabilities(uuid, severity=severity, page=paging.page,
                                                   page_size=paging.page_size), paging)

    return router
