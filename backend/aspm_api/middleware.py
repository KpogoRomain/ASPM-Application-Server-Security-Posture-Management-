"""Request and correlation IDs, access log, no-store caching.

Pure ASGI (not BaseHTTPMiddleware) so streaming responses such as SSE are never buffered.
  - Every request gets a server-generated request id (scope state + X-Request-ID response header).
  - A client X-Correlation-ID is echoed if it is short and made of safe characters; otherwise ignored.
  - The access log has method, path (no query string), status, duration and ids. Nothing else.
"""
from __future__ import annotations

import logging
import re
import time
import uuid

from starlette.types import ASGIApp, Message, Receive, Scope, Send

log = logging.getLogger("aspm_api.access")
_SAFE_CORRELATION = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")


def new_request_id() -> str:
    return str(uuid.uuid4())


class RequestContextMiddleware:
    def __init__(self, app: ASGIApp):
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        headers = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope.get("headers", [])}
        request_id = new_request_id()
        corr = headers.get("x-correlation-id")
        corr = corr if corr and _SAFE_CORRELATION.match(corr) else None
        scope.setdefault("state", {})
        scope["state"]["request_id"] = request_id
        scope["state"]["correlation_id"] = corr
        started = time.monotonic()
        status_holder = {"status": 0}

        async def send_wrapper(message: Message) -> None:
            if message["type"] == "http.response.start":
                status_holder["status"] = message["status"]
                out = [(k, v) for k, v in message.get("headers", [])
                       if k.lower() not in (b"x-request-id", b"x-correlation-id", b"cache-control")]
                out.append((b"x-request-id", request_id.encode()))
                if corr:
                    out.append((b"x-correlation-id", corr.encode()))
                out.append((b"cache-control", b"no-store"))
                message = {**message, "headers": out}
            await send(message)

        try:
            await self.app(scope, receive, send_wrapper)
        finally:
            log.info("%s %s -> %s in %.0f ms request_id=%s%s", scope.get("method", "-"), scope.get("path", "-"),
                     status_holder["status"], (time.monotonic() - started) * 1000, request_id,
                     f" correlation_id={corr}" if corr else "")
