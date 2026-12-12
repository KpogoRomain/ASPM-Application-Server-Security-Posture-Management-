"""Contract error envelope for the scans package (CONTRACTS-001 section 1, errors.json)."""
from __future__ import annotations

import uuid
from typing import Any, Optional

from fastapi import Request
from fastapi.responses import JSONResponse

# http status per error code, copied from contracts/errors.json (a test keeps them in sync)
HTTP_STATUS = {
    "VALIDATION_ERROR": 422, "UNAUTHENTICATED": 401, "MFA_REQUIRED": 401, "FORBIDDEN": 403,
    "NOT_FOUND": 404, "CONFLICT": 409, "SCAN_POLICY_VIOLATION": 422, "RATE_LIMITED": 429,
    "UPSTREAM_UNAVAILABLE": 502, "FEATURE_DISABLED": 501, "INTERNAL_ERROR": 500,
}


class ScanApiError(Exception):
    """Raised anywhere in the scans package; the router turns it into the contract envelope."""

    def __init__(self, code: str, message: str, details: Optional[list] = None, headers: Optional[dict] = None):
        super().__init__(message)
        assert code in HTTP_STATUS, f"unknown error code {code}"
        self.code, self.message, self.details = code, message, details or []
        self.headers = headers or {}

    @property
    def http(self) -> int:
        return HTTP_STATUS[self.code]


def request_id_of(request: Request) -> str:
    """The id WP1's middleware set, else one generated here (and remembered for this request)."""
    rid = getattr(request.state, "request_id", None)
    if not rid:
        rid = uuid.uuid4().hex
        request.state.request_id = rid
        request.state.request_id_generated_by_scans = True
    return rid


def _headers(request: Request) -> dict:
    # only add the header when this package generated the id; WP1's middleware sets it otherwise
    if getattr(request.state, "request_id_generated_by_scans", False):
        return {"X-Request-ID": request.state.request_id}
    return {}


def error_response(request: Request, err: ScanApiError) -> JSONResponse:
    body = {"error": {"code": err.code, "message": err.message, "details": err.details,
                      "request_id": request_id_of(request)}}
    return JSONResponse(body, status_code=err.http, headers={**_headers(request), **err.headers})


def ok_response(request: Request, data: Any, *, status: int = 200, meta: Optional[dict] = None) -> JSONResponse:
    m = {"request_id": request_id_of(request)}
    if meta:
        m.update(meta)
    return JSONResponse({"data": data, "meta": m}, status_code=status, headers=_headers(request))
