"""Asset write routes (assets.manage, schedules.manage) over WP4's AssetWriteService, plus POST /assets/sync.

WP4's service writes through the SEPARATE DefectDojo write credential and records the audit event of every action
itself (asset.create, asset.update, asset.pause, asset.resume, asset.scans.update), so these routes do not audit
again. Its results carry null `last_scan_at` / `next_scan_at`: WP1 fills them from the orchestrator (state.db and the
scheduler). The asset cache is refreshed by the daemon's sync, so only those two dates are taken from it.
"""
from __future__ import annotations

from typing import Any, Optional

from fastapi import APIRouter, Depends, Request

from ..deps import get_reader
from ..envelope import Envelope, envelope
from ..errors import ApiError
from ..orchestrator.reader import AssetCacheUnavailable
from ..orchestrator.runs import StateDbUnavailable
from ..schemas.asset_writes import (AssetCreateRequest, AssetScanTagsRequest, AssetUpdateRequest,
                                    ScheduleUpdateRequest)
from ..schemas.assets import Asset
from ..schemas.commands import CommandRun
from ..services.integrations import dump
from .commands import user_id, user_permissions


def _with_scan_dates(model, reader) -> dict[str, Any]:
    data = dump(model)
    try:
        found = reader.asset(data["id"])
    except (AssetCacheUnavailable, StateDbUnavailable):
        found = None
    if found is not None:                                # a brand new asset is not in the cache yet: dates stay null
        data["last_scan_at"], data["next_scan_at"] = found[0]["last_scan_at"], found[0]["next_scan_at"]
    return data


def _given(body) -> dict[str, Any]:
    """Fields the client sent with a value. An explicit null means 'leave alone' (WP4's AssetUpdate), except inside
    `cadence`, where tool -> null removes that override and must reach WP4 untouched."""
    return {k: v for k, v in body.model_dump().items() if v is not None}


def build_router(permission, reader, assets) -> APIRouter:
    """`assets` is WP4's AssetWriteService. Mounted only when it exists."""
    from ..adapters.interfaces import AssetCreate, AssetScanTags, AssetUpdate      # WP4 exists: safe to import now

    router = APIRouter(tags=["assets"])
    manage = [Depends(permission("assets.manage"))]

    @router.post("/assets", response_model=Envelope[Asset], status_code=201, dependencies=manage)
    def create_asset(body: AssetCreateRequest, request: Request, reader=Depends(get_reader)):
        return envelope(request, _with_scan_dates(assets.create(AssetCreate(**_given(body))), reader))

    @router.patch("/assets/{id}", response_model=Envelope[Asset], dependencies=manage)
    def update_asset(id: str, body: AssetUpdateRequest, request: Request, reader=Depends(get_reader)):
        return envelope(request, _with_scan_dates(assets.update(id, AssetUpdate(**_given(body))), reader))

    @router.post("/assets/{id}/pause", response_model=Envelope[Asset], dependencies=manage)
    def pause_asset(id: str, request: Request, reader=Depends(get_reader)):
        return envelope(request, _with_scan_dates(assets.pause(id), reader))

    @router.post("/assets/{id}/resume", response_model=Envelope[Asset], dependencies=manage)
    def resume_asset(id: str, request: Request, reader=Depends(get_reader)):
        return envelope(request, _with_scan_dates(assets.resume(id), reader))

    @router.put("/assets/{id}/scans", response_model=Envelope[Asset], dependencies=manage)
    def set_scans(id: str, body: AssetScanTagsRequest, request: Request, reader=Depends(get_reader)):
        return envelope(request, _with_scan_dates(assets.set_scans(id, AssetScanTags(add=body.add, remove=body.remove)),
                                                  reader))

    @router.patch("/schedules/{asset_id}/{tool}", response_model=Envelope[Asset],
                  dependencies=[Depends(permission("schedules.manage"))])
    def update_schedule(asset_id: str, tool: str, body: ScheduleUpdateRequest, request: Request,
                        reader=Depends(get_reader)):
        manifests, _ = reader.manifests()
        if tool not in manifests:                        # a typo must not create a junk override
            raise ApiError("NOT_FOUND", "Scanner not found")
        # A cadence override is an asset edit (permissions.json: schedules.manage). null removes the override.
        updated = assets.update(asset_id, AssetUpdate(cadence={tool: body.every}))
        return envelope(request, _with_scan_dates(updated, reader))

    return router


def build_sync_router(permission, interfaces, service) -> APIRouter:
    """POST /assets/sync runs the `assets.sync` command (reads DefectDojo, rewrites data/assets.json)."""
    router = APIRouter(tags=["assets"])

    @router.post("/assets/sync", response_model=Envelope[CommandRun], status_code=202,
                 dependencies=[Depends(permission("assets.manage"))])
    def sync_assets(request: Request, user=Depends(interfaces.current_user)):
        run = service.execute("assets.sync", None, user_id=user_id(user), user_permissions=user_permissions(user),
                              request_id=getattr(request.state, "request_id", None), audit=interfaces.audit_record)
        return envelope(request, run)

    return router
