"""Asset reads (assets.read, scans.read). Writes (POST/PATCH/pause/resume/tags/sync) belong to wave 3 with WP4's
asset write module and are not mounted here."""
from __future__ import annotations

from typing import Literal, Optional

from fastapi import APIRouter, Depends, Query, Request

from ..deps import get_reader, page_params
from ..envelope import ListEnvelope, Envelope, envelope, list_envelope, sources_meta
from ..errors import ApiError
from ..pagination import PageParams, paginate
from ..schemas.assets import Asset
from ..schemas.scans import Scan
from ..services.assets import filter_assets, sort_assets


def build_router(permission) -> APIRouter:
    router = APIRouter(tags=["assets"])

    @router.get("/assets", response_model=ListEnvelope[Asset], dependencies=[Depends(permission("assets.read"))])
    def list_assets(request: Request, paging: PageParams = Depends(page_params), q: Optional[str] = None,
                    status: Optional[Literal["active", "paused", "invalid"]] = None,
                    type_: Optional[Literal["application", "server"]] = Query(None, alias="type"),
                    criticality: Optional[str] = None, sort: Optional[str] = None, reader=Depends(get_reader)):
        items, info = reader.assets()             # AssetCacheUnavailable -> 502 UPSTREAM_UNAVAILABLE (source defectdojo)
        statuses: dict[str, Optional[str]] = {"defectdojo": None, "state_db": info["state_db"]}
        rows = sort_assets(filter_assets(items, q=q, status=status, type_=type_, criticality=criticality), sort)
        page, total = paginate(rows, paging)
        return list_envelope(request, page, page=paging.page, page_size=paging.page_size, total=total,
                             **sources_meta(statuses))

    @router.get("/assets/{id}", response_model=Envelope[Asset], dependencies=[Depends(permission("assets.read"))])
    def get_asset(id: str, request: Request, reader=Depends(get_reader)):
        found = reader.asset(id)                  # AssetCacheUnavailable -> 502 UPSTREAM_UNAVAILABLE
        if found is None:
            raise ApiError("NOT_FOUND", "Asset not found")
        asset, info = found
        return envelope(request, asset, **sources_meta({"defectdojo": None, "state_db": info["state_db"]}))

    @router.get("/assets/{id}/scans", response_model=ListEnvelope[Scan],
                dependencies=[Depends(permission("scans.read"))])
    def asset_scans(id: str, request: Request, paging: PageParams = Depends(page_params),
                    reader=Depends(get_reader)):
        if not reader.has_asset(id):
            raise ApiError("NOT_FOUND", "Asset not found")
        # Runs only. User requests that the daemon has not claimed yet have no run row; WP5's GET /scans lists them.
        scans, total = reader.runs(asset=id, sort="-id", limit=paging.page_size, offset=paging.offset)
        return list_envelope(request, scans, page=paging.page, page_size=paging.page_size, total=total,
                             **sources_meta({"defectdojo": None, "state_db": None}))

    return router
