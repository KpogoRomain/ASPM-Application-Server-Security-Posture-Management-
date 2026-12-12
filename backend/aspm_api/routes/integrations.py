"""Integration health (integrations.read) over WP4's HealthService. Mounted only when that service exists."""
from __future__ import annotations

from fastapi import APIRouter, Depends, Request

from ..deps import get_reader
from ..envelope import Envelope, envelope
from ..errors import ApiError
from ..schemas.dashboard import IntegrationHealth
from ..services.integrations import INTEGRATION_ORDER, dump, merge_health


def build_router(permission, health) -> APIRouter:
    router = APIRouter(tags=["integrations"])
    guard = [Depends(permission("integrations.read"))]

    @router.get("/integrations", response_model=Envelope[list[IntegrationHealth]], dependencies=guard)
    def list_integrations(request: Request, reader=Depends(get_reader)):
        return envelope(request, merge_health(health.check_all(), reader))

    @router.post("/integrations/{id}/check", response_model=Envelope[IntegrationHealth], dependencies=guard)
    def check_integration(id: str, request: Request):
        if id not in INTEGRATION_ORDER:                 # the id is matched against the fixed list, never passed on as text
            raise ApiError("NOT_FOUND", "Integration not found")
        return envelope(request, dump(health.check(id)))

    return router
