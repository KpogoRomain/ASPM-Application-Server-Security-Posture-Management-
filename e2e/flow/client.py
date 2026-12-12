"""A small HTTP client for the real ASPM stack, standard library only.
 - cookies are kept per client (one client = one browser session); the CSRF header is sent on every write
 - TLS is verified against a CA file you name (`aspm-web proxy-ca`), or the system store; there is no way to switch verification off
 - `connect` ("127.0.0.1:443") connects there while the URL name is still used for the TLS name and the Host header
 - nothing is logged: callers see status, headers and the parsed body, and decide what to show"""
from __future__ import annotations

import http.client
import json
import socket
import ssl
import time
from dataclasses import dataclass, field
from http.cookies import SimpleCookie
from typing import Iterator, Optional
from urllib.parse import urlsplit

LOOPBACK = ("127.0.0.1", "localhost", "::1")


@dataclass(repr=False)
class Response:
    status: int
    headers: dict
    raw: bytes
    set_cookies: list = field(default_factory=list)

    def __repr__(self) -> str:                                   # failure reports must never print a body, cookie or secret
        return f"<Response {self.status}>"

    def json(self):
        return json.loads(self.raw.decode() or "null")

    @property
    def data(self):
        return self.json()["data"]

    @property
    def error(self) -> dict:
        return self.json()["error"]


class Api:
    def __init__(self, base_url: str, *, ca_file: Optional[str] = None, connect: Optional[str] = None, allow_http: bool = False, timeout: float = 30.0):
        u = urlsplit(base_url)
        if u.scheme not in ("http", "https") or not u.hostname:
            raise ValueError("base URL must look like https://host[:port]")
        if u.scheme == "http" and not (allow_http and (u.hostname in LOOPBACK)):
            raise ValueError("plain http is allowed only for a loopback address and ASPM_E2E_ALLOW_HTTP=1")
        self.scheme, self.host, self.port = u.scheme, u.hostname, u.port or (443 if u.scheme == "https" else 80)
        self.prefix = u.path.rstrip("/")
        self.connect = connect
        self.timeout = timeout
        self.cookies: dict[str, str] = {}
        self.ctx = ssl.create_default_context(cafile=ca_file) if u.scheme == "https" else None

    def __repr__(self) -> str:
        return f"<Api {self.scheme}://{self.host}:{self.port}>"

    # ---- connection -------------------------------------------------------------------------------------------------------------------------------
    def _conn(self, scheme=None, port=None, timeout=None):
        scheme = scheme or self.scheme
        port = port or (self.port if scheme == self.scheme else (443 if scheme == "https" else 80))
        timeout = timeout or self.timeout
        host, cport = self.host, port
        if self.connect:
            ch, _, cp = self.connect.rpartition(":")
            host, cport = ch, int(cp) if (scheme == self.scheme) else port
        if scheme == "https":
            conn = http.client.HTTPSConnection(self.host, port, timeout=timeout, context=self.ctx)
            sock = socket.create_connection((host, cport), timeout=timeout)
            conn.sock = self.ctx.wrap_socket(sock, server_hostname=self.host)       # name checked against the certificate
            return conn
        conn = http.client.HTTPConnection(host, cport, timeout=timeout)
        return conn

    def _headers(self, method: str, extra: Optional[dict], body: Optional[bytes]) -> dict:
        h = {"Host": self.host if self.port in (80, 443) else f"{self.host}:{self.port}", "Accept": "application/json", "User-Agent": "aspm-e2e/1"}
        if self.cookies:
            h["Cookie"] = "; ".join(f"{k}={v}" for k, v in self.cookies.items())
        if method not in ("GET", "HEAD", "OPTIONS") and "aspm_csrf" in self.cookies:
            h["X-CSRF-Token"] = self.cookies["aspm_csrf"]
        if body is not None:
            h["Content-Type"] = "application/json"
        h.update(extra or {})
        return h

    def _absorb(self, resp: http.client.HTTPResponse) -> list:
        raws = resp.headers.get_all("Set-Cookie") or []
        for raw in raws:
            c = SimpleCookie()
            c.load(raw)
            for k, m in c.items():
                if m.value == "" or m["max-age"] == "0":
                    self.cookies.pop(k, None)
                else:
                    self.cookies[k] = m.value
        return raws

    # ---- requests ---------------------------------------------------------------------------------------------------------------------------------
    def request(self, method: str, path: str, body=None, *, headers: Optional[dict] = None, raw_body: Optional[bytes] = None, csrf: bool = True) -> Response:
        data = raw_body if raw_body is not None else (json.dumps(body).encode() if body is not None else None)
        h = self._headers(method, headers, data)
        if not csrf:
            h.pop("X-CSRF-Token", None)
        conn = self._conn()
        try:
            conn.request(method, self.prefix + path, body=data, headers=h)
            resp = conn.getresponse()
            payload = resp.read()
            raws = self._absorb(resp)
            return Response(resp.status, {k.lower(): v for k, v in resp.getheaders()}, payload, raws)
        finally:
            conn.close()

    def get(self, path, **kw): return self.request("GET", path, **kw)
    def post(self, path, body=None, **kw): return self.request("POST", path, body, **kw)
    def patch(self, path, body=None, **kw): return self.request("PATCH", path, body, **kw)
    def put(self, path, body=None, **kw): return self.request("PUT", path, body, **kw)
    def delete(self, path, **kw): return self.request("DELETE", path, **kw)

    def plain_http(self, path: str, port: int = 80) -> Response:
        """One request on the cleartext port (to see the redirect). No cookies, no redirect following."""
        conn = self._conn(scheme="http", port=port)
        try:
            conn.request("GET", path, headers={"Host": self.host, "User-Agent": "aspm-e2e/1"})
            r = conn.getresponse()
            return Response(r.status, {k.lower(): v for k, v in r.getheaders()}, r.read())
        finally:
            conn.close()

    def sse(self, path: str, *, last_event_id: Optional[int] = None, overall_timeout: float = 60.0, stop_after: Optional[callable] = None) -> Iterator[tuple[Optional[str], dict, float]]:
        """Yield (id, parsed data, seconds since the request) for every event as it ARRIVES. Stops when the stream closes, when
        `stop_after(data)` is true for an event (after yielding it) or after `overall_timeout` seconds."""
        extra = {"Accept": "text/event-stream"}
        if last_event_id is not None:
            extra["Last-Event-ID"] = str(last_event_id)
        h = self._headers("GET", extra, None)
        t0 = time.monotonic()
        conn = self._conn(timeout=min(30.0, overall_timeout))
        try:
            conn.request("GET", self.prefix + path, headers=h)
            resp = conn.getresponse()
            self._absorb(resp)
            if resp.status != 200:
                body = resp.read()
                raise SseRefused(resp.status, body)
            ev_id, lines = None, []
            while time.monotonic() - t0 < overall_timeout:
                try:
                    line = resp.fp.readline()
                except (socket.timeout, TimeoutError):
                    continue                                                   # quiet stream: keep waiting until the overall timeout
                if not line:
                    return
                line = line.decode("utf-8", "replace").rstrip("\r\n")
                if line == "":
                    if lines:
                        data = json.loads("\n".join(lines))
                        yield ev_id, data, time.monotonic() - t0
                        if stop_after and stop_after(data):
                            return
                    ev_id, lines = None, []
                elif line.startswith(":"):
                    continue                                                   # comment / keep-alive
                elif line.startswith("id:"):
                    ev_id = line[3:].strip()
                elif line.startswith("data:"):
                    lines.append(line[5:].lstrip())
        finally:
            conn.close()


class SseRefused(Exception):
    def __init__(self, status: int, body: bytes):
        super().__init__(f"event stream answered {status}")
        self.status, self.body = status, body
