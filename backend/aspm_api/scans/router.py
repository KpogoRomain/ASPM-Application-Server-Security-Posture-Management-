"""Scans API router (WP5). WP1 mounts `router` under /api/v1.

Routes raise ScanApiError; the route class below turns it into the contract error envelope, so the
router works the same whether or not WP1 installed its own handlers.
"""
from __future__ import annotations

import json
from typing import Awaitable, Callable

from fastapi import APIRouter, Depends, Request, Response
from fastapi.concurrency import run_in_threadpool
from fastapi.routing import APIRoute
from pydantic import ValidationError

from starlette.responses import StreamingResponse

from starlette.background import BackgroundTask

from .deps import (get_current_user, get_scan_service, get_scan_writer, get_stream_limiter, get_stream_settings,
                   scans_cancel, scans_launch, scans_read)
from .limits import RETRY_AFTER_SECONDS, StreamLimiter
from .errors import ScanApiError, error_response, ok_response, request_id_of
from .schemas import ScanRequestIn
from .service import MAX_PAGE_SIZE, DEFAULT_SORT, ScanService
from .stream import StreamSettings, event_stream, parse_last_event_id


class _EnvelopeRoute(APIRoute):
    def get_route_handler(self) -> Callable[[Request], Awaitable[Response]]:
        original = super().get_route_handler()

        async def handler(request: Request) -> Response:
            request_id_of(request)
            try:
                return await original(request)
            except ScanApiError as e:                       # also raised by dependencies (fail-closed auth)
                return error_response(request, e)
        return handler


router = APIRouter(route_class=_EnvelopeRoute)

_LIST_PARAMS = {"page", "page_size", "sort", "asset", "scanner", "status", "trigger"}


def _user_id(user) -> str:
    uid = user.get("id") if isinstance(user, dict) else getattr(user, "id", None)
    if not uid:
        raise ScanApiError("INTERNAL_ERROR", "the authenticated user has no id")
    return str(uid)


def _int_param(raw: str, name: str, lo: int, hi: int) -> int:
    try:
        v = int(raw)
    except (TypeError, ValueError):
        v = None
    if v is None or not lo <= v <= hi:
        raise ScanApiError("VALIDATION_ERROR", f"invalid {name}",
                           [{"field": name, "reason": f"must be an integer from {lo} to {hi}"}])
    return v


@router.post("/scans", status_code=202)
async def create_scan(request: Request, _perm=Depends(scans_launch), user=Depends(get_current_user),
                      service: ScanService = Depends(get_scan_writer)):
    """Request a scan (permission scans.launch). The daemon, not the API, starts it."""
    try:
        raw = json.loads((await request.body()) or b"null")
    except ValueError:
        raise ScanApiError("VALIDATION_ERROR", "the request body is not valid JSON",
                           [{"field": "body", "reason": "invalid JSON"}])
    if not isinstance(raw, dict):
        raise ScanApiError("VALIDATION_ERROR", "the request body must be a JSON object",
                           [{"field": "body", "reason": "expected an object"}])
    try:
        body = ScanRequestIn(**raw)
    except ValidationError as e:
        raise ScanApiError("VALIDATION_ERROR", "invalid scan request",
                           [{"field": ".".join(str(x) for x in err["loc"]) or "body", "reason": err["msg"]}
                            for err in e.errors()])
    scan = await run_in_threadpool(
        service.create, asset_id=body.asset_id, scanner=body.scanner, profile=body.profile,
        target=body.target, user_id=_user_id(user), api_request_id=request_id_of(request))
    return ok_response(request, scan, status=202)


@router.get("/scans")
def list_scans(request: Request, _perm=Depends(scans_read), service: ScanService = Depends(get_scan_service)):
    """Scan history: user requests and scheduler/CLI runs (permission scans.read)."""
    q = request.query_params
    unknown = sorted(set(q.keys()) - _LIST_PARAMS)
    if unknown:
        raise ScanApiError("VALIDATION_ERROR", "unknown query parameter",
                           [{"field": k, "reason": "not supported"} for k in unknown])
    page = _int_param(q.get("page", "1"), "page", 1, 1_000_000)
    size = _int_param(q.get("page_size", "25"), "page_size", 1, MAX_PAGE_SIZE)
    items, total = service.list_scans(page=page, page_size=size, sort=q.get("sort", DEFAULT_SORT),
                                      asset_id=q.get("asset"), scanner=q.get("scanner"),
                                      status=q.get("status"), trigger=q.get("trigger"))
    return ok_response(request, items, meta={"page": page, "page_size": size, "total": total})


@router.get("/scans/tools")
def list_scan_tools(request: Request, _perm=Depends(scans_read), service: ScanService = Depends(get_scan_service)):
    """Scanners and profiles from the manifests (permission scans.read). Declared before /scans/{id}."""
    return ok_response(request, service.tools())


@router.get("/scans/{id}")
def get_scan(id: str, request: Request, _perm=Depends(scans_read),            # noqa: A002 - the contract names it {id}
             service: ScanService = Depends(get_scan_service)):
    """One scan by req-<n> or run-<n> (permission scans.read)."""
    return ok_response(request, service.get(id))


@router.get("/scans/{id}/logs")
def get_scan_logs(id: str, request: Request, _perm=Depends(scans_read),       # noqa: A002
                  service: ScanService = Depends(get_scan_service)):
    """Redacted log text from a byte offset (permission scans.read). Poll with next_offset until complete."""
    q = request.query_params
    unknown = sorted(set(q.keys()) - {"offset"})
    if unknown:
        raise ScanApiError("VALIDATION_ERROR", "unknown query parameter",
                           [{"field": k, "reason": "not supported"} for k in unknown])
    offset = _int_param(q.get("offset", "0"), "offset", 0, 2**53)
    return ok_response(request, service.read_log(id, offset))


async def _guarded(body, release):
    """Yield the stream and free the user's slot however it ends (finished, disconnected, cancelled)."""
    try:
        async for chunk in body:
            yield chunk
    finally:
        try:
            await body.aclose()
        finally:
            release()


@router.get("/jobs/{id}/events")
async def job_events(id: str, request: Request, _perm=Depends(scans_read),                # noqa: A002
                     user=Depends(get_current_user), service: ScanService = Depends(get_scan_service),
                     settings: StreamSettings = Depends(get_stream_settings),
                     limiter: StreamLimiter = Depends(get_stream_limiter)):
    """Server-Sent Events of one scan; resume with Last-Event-ID (permission scans.read).
    At most 5 concurrent streams per user (the sixth gets 429 RATE_LIMITED with Retry-After)."""
    after = parse_last_event_id(request.headers.get("last-event-id"))
    await run_in_threadpool(service.stream_key, id)                  # NOT_FOUND / VALIDATION before a slot is used
    release = limiter.acquire(_user_id(user), settings.max_seconds + 30)
    if release is None:
        raise ScanApiError("RATE_LIMITED", "too many open event streams: close one and retry",
                           [{"reason": "too_many_streams", "limit": limiter.limit}],
                           headers={"Retry-After": str(RETRY_AFTER_SECONDS)})
    body = _guarded(event_stream(request, lambda seq: service.events_after(id, seq), after, settings), release)
    return StreamingResponse(body, media_type="text/event-stream", background=BackgroundTask(release), headers={
        "Cache-Control": "no-cache, no-transform", "X-Accel-Buffering": "no", "Connection": "keep-alive"})


@router.post("/scans/{id}/cancel")
def cancel_scan(id: str, _perm=Depends(scans_cancel)):                             # noqa: A002
    """Reserved (permission scans.cancel): the orchestrator has no cancel mechanism, so this is always
    FEATURE_DISABLED. It touches nothing: no database read, no audit row, no scan lookup."""
    raise ScanApiError("FEATURE_DISABLED", "Scan cancellation is not available in this version")
