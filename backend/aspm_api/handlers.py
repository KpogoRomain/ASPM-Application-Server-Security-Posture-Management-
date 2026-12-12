"""Exception handlers: every failure leaves as {"error": {code, message, details, request_id}}.

Never a stack trace, SQL, token or filesystem path in a response. Unexpected exceptions are logged
server-side (with the request id) and answered with INTERNAL_ERROR.
Only codes defined in contracts/errors.json are used.
"""
from __future__ import annotations

import logging
from typing import Any, Optional

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from .envelope import request_id_of
from .errors import ApiError, get_registry
from .orchestrator.reader import AssetCacheUnavailable
from .orchestrator.runs import StateDbUnavailable

log = logging.getLogger("aspm_api.errors")

# Framework status -> contract code. Unlisted routes and methods "do not exist" (CONTRACTS-001 section 7).
_STATUS_TO_CODE = {400: "VALIDATION_ERROR", 401: "UNAUTHENTICATED", 403: "FORBIDDEN", 404: "NOT_FOUND",
                   405: "NOT_FOUND", 409: "CONFLICT", 422: "VALIDATION_ERROR", 429: "RATE_LIMITED",
                   501: "FEATURE_DISABLED"}
_GENERIC_MESSAGES = {"VALIDATION_ERROR": "The request is not valid", "UNAUTHENTICATED": "Authentication is required",
                     "FORBIDDEN": "You are not allowed to do this", "NOT_FOUND": "Resource not found",
                     "CONFLICT": "The request conflicts with the current state",
                     "RATE_LIMITED": "Too many requests", "FEATURE_DISABLED": "This feature is not available",
                     "INTERNAL_ERROR": "An internal error occurred"}


def error_body(request: Request, code: str, message: str, details: Optional[list[dict[str, Any]]] = None) -> dict:
    return {"error": {"code": code, "message": message, "details": details or [],
                      "request_id": request_id_of(request)}}


def error_response(request: Request, code: str, message: str, details: Optional[list[dict[str, Any]]] = None,
                   headers: Optional[dict[str, str]] = None) -> JSONResponse:
    status = get_registry().http(code)
    hdrs = dict(headers or {})
    hdrs["X-Request-ID"] = request_id_of(request)          # also set here: the 500 handler sits outside the middleware
    return JSONResponse(error_body(request, code, message, details), status_code=status, headers=hdrs)


def _field_name(loc: tuple) -> str:
    parts = [str(p) for p in loc if p not in ("body", "query", "path", "header", "cookie")]
    return ".".join(parts) or "request"


async def _api_error(request: Request, exc: ApiError) -> JSONResponse:
    return error_response(request, exc.code, exc.message, exc.details, exc.headers)


async def _validation_error(request: Request, exc: RequestValidationError) -> JSONResponse:
    # Field and reason only. The offending input is never echoed (it may be a password or a token).
    details = [{"field": _field_name(tuple(e.get("loc", ()))), "reason": str(e.get("msg", "invalid value"))}
               for e in exc.errors()]
    return error_response(request, "VALIDATION_ERROR", "The request is not valid", details)


async def _http_exception(request: Request, exc: StarletteHTTPException) -> JSONResponse:
    code = _STATUS_TO_CODE.get(exc.status_code)
    if code is None:
        code = "VALIDATION_ERROR" if 400 <= exc.status_code < 500 else "INTERNAL_ERROR"
    headers = {k: v for k, v in (exc.headers or {}).items() if k.lower() == "retry-after"}
    return error_response(request, code, _GENERIC_MESSAGES[code], headers=headers or None)


async def _state_db_unavailable(request: Request, exc: StateDbUnavailable) -> JSONResponse:
    return error_response(request, "UPSTREAM_UNAVAILABLE", str(exc), [{"source": "state_db"}])


async def _asset_cache_unavailable(request: Request, exc: AssetCacheUnavailable) -> JSONResponse:
    return error_response(request, "UPSTREAM_UNAVAILABLE", str(exc), [{"source": "defectdojo"}])


async def _unexpected(request: Request, exc: Exception) -> JSONResponse:
    log.error("unhandled %s on %s %s request_id=%s", type(exc).__name__, request.method, request.url.path,
              request_id_of(request), exc_info=exc)
    return error_response(request, "INTERNAL_ERROR", _GENERIC_MESSAGES["INTERNAL_ERROR"])


def install_handlers(app: FastAPI) -> None:
    app.add_exception_handler(ApiError, _api_error)
    app.add_exception_handler(RequestValidationError, _validation_error)
    app.add_exception_handler(StarletteHTTPException, _http_exception)
    app.add_exception_handler(StateDbUnavailable, _state_db_unavailable)
    app.add_exception_handler(AssetCacheUnavailable, _asset_cache_unavailable)
    app.add_exception_handler(Exception, _unexpected)


def install_adapter_handlers(app: FastAPI) -> bool:
    """Map WP4's adapter errors (aspm_api/adapters/interfaces.py) to contract errors. Returns False if WP4 is absent.

    UpstreamUnavailable -> UPSTREAM_UNAVAILABLE (details[0].source), NotFound -> NOT_FOUND,
    AlreadyExists -> CONFLICT, ValidationFailed -> VALIDATION_ERROR. Messages are the generic ones: nothing from an
    adapter exception text reaches the client except the integration id.
    """
    try:
        from .adapters import interfaces as wp4
    except ModuleNotFoundError as e:
        if e.name not in ("aspm_api.adapters", "aspm_api.adapters.interfaces", "aspm_api"):
            raise
        return False

    async def upstream(request: Request, exc) -> JSONResponse:
        return error_response(request, "UPSTREAM_UNAVAILABLE", f"{exc.source} is unavailable", [{"source": exc.source}])

    async def not_found(request: Request, exc) -> JSONResponse:
        return error_response(request, "NOT_FOUND", _GENERIC_MESSAGES["NOT_FOUND"])

    async def exists(request: Request, exc) -> JSONResponse:
        return error_response(request, "CONFLICT", _GENERIC_MESSAGES["CONFLICT"])

    async def invalid(request: Request, exc) -> JSONResponse:
        details = [{"field": d.field or "request", "reason": d.reason} for d in exc.details]
        return error_response(request, "VALIDATION_ERROR", _GENERIC_MESSAGES["VALIDATION_ERROR"], details)

    app.add_exception_handler(wp4.UpstreamUnavailable, upstream)
    app.add_exception_handler(wp4.NotFound, not_found)
    app.add_exception_handler(wp4.AlreadyExists, exists)
    app.add_exception_handler(wp4.ValidationFailed, invalid)
    return True
