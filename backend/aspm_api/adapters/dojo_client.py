"""Read-only DefectDojo client for the API process.

It IS the orchestrator's `DojoClient` (session, token header, TLS, `paged`, `ping`), with two changes needed
by a web API, kept to the minimum:

* `get` raises the typed adapter errors instead of `DojoError`, and never puts a URL, a response body or a token
  into an exception message. (The orchestrator's messages are written for a terminal.)
* every write method is disabled: the read credential must never be able to change DefectDojo. Asset writes
  (step D) use a different object built with the separate ASPM_DOJO_WRITE_TOKEN.
"""
from __future__ import annotations

import re
from typing import Any

import requests
from aspm.dojo import DojoClient

from .interfaces import NotFound, UpstreamUnavailable


class TypedDojoClient(DojoClient):
    """The orchestrator's DojoClient whose GET raises the typed adapter errors (shared by the read and write clients)."""

    def get(self, path: str, **params: Any) -> dict:
        try:
            r = self.s.get(self.base + path, params=params, timeout=self.timeout)
        except requests.Timeout:
            raise UpstreamUnavailable("defectdojo", "timeout") from None
        except requests.RequestException:
            raise UpstreamUnavailable("defectdojo", "unreachable") from None
        code = r.status_code
        if code == 404:
            raise NotFound("defectdojo resource")
        if code == 401:
            raise UpstreamUnavailable("defectdojo", "unauthorized")
        if code == 403:
            raise UpstreamUnavailable("defectdojo", "forbidden")
        if code >= 400:
            raise UpstreamUnavailable("defectdojo", "error")
        try:
            data = r.json()
        except ValueError:
            raise UpstreamUnavailable("defectdojo", "malformed") from None
        if not isinstance(data, dict):
            raise UpstreamUnavailable("defectdojo", "malformed")
        return data


class ReadDojoClient(TypedDojoClient):
    # ---- read-only guarantee -------------------------------------------------------------------------------
    def _refuse(self, *a: Any, **k: Any):
        raise RuntimeError("this DefectDojo client is read-only")

    post_file = patch_finding = post_json = _write = create_product = update_product = _refuse
    ensure_cicd_engagement = product_type_id = _refuse


_PRODUCT_WRITE = re.compile(r"^/api/v2/products/([0-9]+/)?$")


class WriteDojoClient(TypedDojoClient):
    """Client for asset writes, built with the SEPARATE ASPM_DOJO_WRITE_TOKEN (never the read token).

    It can create and patch PRODUCTS and nothing else: every other write method is disabled and `_write` only accepts
    POST /api/v2/products/ and PATCH /api/v2/products/<id>/. Failures are typed and carry no upstream text.
    """

    def _write(self, method: str, path: str, body: dict) -> dict:
        allowed = (method == "POST" and path == "/api/v2/products/") or (
            method == "PATCH" and bool(_PRODUCT_WRITE.match(path)) and path != "/api/v2/products/")
        if not allowed:
            raise RuntimeError("this DefectDojo client may only create or patch products")
        try:
            r = self.s.request(method, self.base + path, json=body, timeout=self.timeout)
        except requests.Timeout:
            raise UpstreamUnavailable("defectdojo", "timeout") from None
        except requests.RequestException:
            raise UpstreamUnavailable("defectdojo", "unreachable") from None
        if r.status_code == 404:
            raise NotFound("defectdojo resource")
        if r.status_code == 401:
            raise UpstreamUnavailable("defectdojo", "unauthorized")
        if r.status_code == 403:
            raise UpstreamUnavailable("defectdojo", "forbidden")
        if r.status_code >= 400:
            raise UpstreamUnavailable("defectdojo", "error")
        try:
            data = r.json()
        except ValueError:
            raise UpstreamUnavailable("defectdojo", "malformed") from None
        if not isinstance(data, dict):
            raise UpstreamUnavailable("defectdojo", "malformed")
        return data

    def _refuse(self, *a: Any, **k: Any):
        raise RuntimeError("this DefectDojo client may only create or patch products")

    post_file = patch_finding = post_json = ensure_cicd_engagement = _refuse


class MissingCredentialClient:
    """Stands in when a token is not configured: every call says so, the process still starts."""

    def __getattr__(self, name: str):
        def refuse(*a: Any, **k: Any):
            raise UpstreamUnavailable("defectdojo", "not_configured")
        if name.startswith("__"):
            raise AttributeError(name)
        return refuse

