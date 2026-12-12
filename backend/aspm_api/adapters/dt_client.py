"""Read-only Dependency-Track client for the API process.

It IS the orchestrator's `DTrackClient` (session, X-Api-Key header, TLS, timeout) plus one GET helper that returns
the JSON body together with the response headers (the total is in `X-Total-Count`) and raises the typed adapter
errors with no URL, body or key in the message. Upload and property writes are disabled.
The key needs the DT permissions VIEW_PORTFOLIO and VIEW_VULNERABILITY (nothing else).
"""
from __future__ import annotations

from typing import Any, Mapping

import requests
from aspm.dtrack import DTrackClient

from .interfaces import NotFound, UpstreamUnavailable

SRC = "dependency_track"


class ReadDTrackClient(DTrackClient):
    def read(self, path: str, **params: Any) -> tuple[Any, Mapping[str, str]]:
        try:
            r = self.s.get(self.base + path, params=params, timeout=self.timeout)
        except requests.Timeout:
            raise UpstreamUnavailable(SRC, "timeout") from None
        except requests.RequestException:
            raise UpstreamUnavailable(SRC, "unreachable") from None
        code = r.status_code
        if code == 404:
            raise NotFound("dependency-track resource")
        if code == 401:
            raise UpstreamUnavailable(SRC, "unauthorized")
        if code == 403:
            raise UpstreamUnavailable(SRC, "forbidden")
        if code >= 400:
            raise UpstreamUnavailable(SRC, "error")
        try:
            body = r.json()
        except ValueError:
            raise UpstreamUnavailable(SRC, "malformed") from None
        return body, r.headers

    def _refuse(self, *a: Any, **k: Any):
        raise RuntimeError("this Dependency-Track client is read-only")

    upload_bom = ensure_property = _refuse


class MissingDTClient:
    """Dependency-Track is not configured (no dtrack block or no key): every call says so."""

    def read(self, path: str, **params: Any):
        raise UpstreamUnavailable(SRC, "not_configured")
