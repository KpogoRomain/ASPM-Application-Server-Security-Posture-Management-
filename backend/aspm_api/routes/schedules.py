"""Derived schedule (schedules.read). The PATCH override is an asset edit (wave 3, WP4) and is not mounted."""
from __future__ import annotations

from typing import Literal, Optional

from fastapi import APIRouter, Depends, Request

from ..deps import get_reader, page_params
from ..envelope import ListEnvelope, list_envelope, sources_meta
from ..pagination import PageParams, paginate
from ..schemas.schedules import ScheduleEntry


def _order(e: dict) -> tuple:
    return (e["asset_id"], e["tool"], e["profile"], e["target"])


def build_router(permission) -> APIRouter:
    router = APIRouter(tags=["schedules"])
    ok = sources_meta({"defectdojo": None, "state_db": None})

    @router.get("/schedules", response_model=ListEnvelope[ScheduleEntry],
                dependencies=[Depends(permission("schedules.read"))])
    def list_schedules(request: Request, paging: PageParams = Depends(page_params), asset: Optional[str] = None,
                       tool: Optional[str] = None, decision: Optional[Literal["run", "wait", "skip"]] = None,
                       reader=Depends(get_reader)):
        # Needs both sources (asset cache + state.db): without either the schedule cannot be derived -> 502.
        entries = sorted(reader.schedule(asset=asset, tool=tool, decision=decision), key=_order)
        page, total = paginate(entries, paging)
        return list_envelope(request, page, page=paging.page, page_size=paging.page_size, total=total, **ok)

    @router.get("/schedules/due", response_model=ListEnvelope[ScheduleEntry],
                dependencies=[Depends(permission("schedules.read"))])
    def due_schedules(request: Request, paging: PageParams = Depends(page_params), reader=Depends(get_reader)):
        entries = sorted(reader.schedule(decision="run"), key=_order)
        page, total = paginate(entries, paging)
        return list_envelope(request, page, page=paging.page, page_size=paging.page_size, total=total, **ok)

    return router
