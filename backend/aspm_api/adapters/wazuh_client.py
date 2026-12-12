"""Read-only Wazuh clients for the API process.

* `ReadWazuhIndexer`: the OpenSearch-based Wazuh indexer. The only request it can make is a search
  (`POST <index>/_search`, the search API is a read; the orchestrator's pull.py does the same). Every other path is refused.
* `ReadWazuhManagerAPI`: the Wazuh manager API (port 55000), for agents. GET only, plus the one POST that exchanges the
  user name and password for a short-lived token.

Both raise the typed adapter errors with no URL, host, body, token or password in the message.
"""
from __future__ import annotations

import re
import threading
import time
from typing import Any, Callable, Optional

import requests

from .interfaces import NotFound, UpstreamUnavailable

SRC = "wazuh"
_INDEX = re.compile(r"^[A-Za-z0-9_.*,-]+$")
TOKEN_LIFETIME = 600.0                      # seconds; the manager's default token lives 900


def _raise_for(code: int) -> None:
    if code == 401:
        raise UpstreamUnavailable(SRC, "unauthorized")
    if code == 403:
        raise UpstreamUnavailable(SRC, "forbidden")
    if code >= 400:
        raise UpstreamUnavailable(SRC, "error")


class ReadWazuhIndexer:
    def __init__(self, url: str, user: str, password: str, verify: Any = True, timeout: int = 30, session: Any = None):
        self.base = url.rstrip("/")
        self.timeout = timeout
        self.s = session or requests.Session()
        self.s.auth, self.s.verify = (user, password), verify

    def search(self, index: str, body: dict) -> dict:
        if not _INDEX.match(index or ""):
            raise ValueError("invalid index name")
        try:
            r = self.s.post(f"{self.base}/{index}/_search", json=body, timeout=self.timeout)
        except requests.Timeout:
            raise UpstreamUnavailable(SRC, "timeout") from None
        except requests.RequestException:
            raise UpstreamUnavailable(SRC, "unreachable") from None
        _raise_for(r.status_code)
        try:
            data = r.json()
        except ValueError:
            raise UpstreamUnavailable(SRC, "malformed") from None
        if not isinstance(data, dict):
            raise UpstreamUnavailable(SRC, "malformed")
        return data

    def ping(self, index: str) -> int:
        hits = (self.search(index, {"size": 0, "track_total_hits": True}).get("hits") or {})
        total = (hits.get("total") or {}).get("value")
        if not isinstance(total, int):
            raise UpstreamUnavailable(SRC, "malformed")
        return total


class ReadWazuhManagerAPI:
    def __init__(self, url: str, user: str, password: str, verify: Any = True, timeout: int = 30, session: Any = None,
                 mono: Callable[[], float] = time.monotonic):
        self.base = url.rstrip("/")
        self.timeout, self._mono = timeout, mono
        self.s = session or requests.Session()
        self.s.verify = verify
        self._cred = (user, password)
        self._token: Optional[str] = None
        self._token_at = 0.0
        self._lock = threading.Lock()

    def _authenticate(self) -> str:
        try:
            r = self.s.post(f"{self.base}/security/user/authenticate", params={"raw": "true"}, auth=self._cred,
                            timeout=self.timeout)
        except requests.Timeout:
            raise UpstreamUnavailable(SRC, "timeout") from None
        except requests.RequestException:
            raise UpstreamUnavailable(SRC, "unreachable") from None
        _raise_for(r.status_code)
        token = (r.text or "").strip()
        if token.startswith("{"):                                   # without raw=true the token is inside JSON
            try:
                token = r.json()["data"]["token"]
            except (ValueError, KeyError, TypeError):
                raise UpstreamUnavailable(SRC, "malformed") from None
        if not token or " " in token:
            raise UpstreamUnavailable(SRC, "malformed")
        return token

    def _bearer(self, force: bool = False) -> str:
        with self._lock:
            if force or not self._token or self._mono() - self._token_at > TOKEN_LIFETIME:
                self._token, self._token_at = self._authenticate(), self._mono()
            return self._token

    def get(self, path: str, **params: Any) -> dict:
        """GET `path`; returns the `data` object of the manager's answer. One silent re-login when the token expired."""
        for attempt in (0, 1):
            try:
                r = self.s.get(f"{self.base}{path}", params=params, timeout=self.timeout,
                               headers={"Authorization": f"Bearer {self._bearer(force=attempt == 1)}"})
            except requests.Timeout:
                raise UpstreamUnavailable(SRC, "timeout") from None
            except requests.RequestException:
                raise UpstreamUnavailable(SRC, "unreachable") from None
            if r.status_code == 401 and attempt == 0:
                continue
            if r.status_code == 404:
                raise NotFound("wazuh resource")
            _raise_for(r.status_code)
            break
        try:
            body = r.json()
        except ValueError:
            raise UpstreamUnavailable(SRC, "malformed") from None
        data = body.get("data") if isinstance(body, dict) else None
        if not isinstance(data, dict):
            raise UpstreamUnavailable(SRC, "malformed")
        return data


class MissingWazuhClient:
    """Stands in for a part of Wazuh that is not configured."""

    def search(self, index: str, body: dict):
        raise UpstreamUnavailable(SRC, "not_configured")

    def ping(self, index: str):
        raise UpstreamUnavailable(SRC, "not_configured")

    def get(self, path: str, **params: Any):
        raise UpstreamUnavailable(SRC, "not_configured")
