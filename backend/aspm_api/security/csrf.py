"""CSRF cookie issuance (CHANGELOG 1.1.1 item 4): the server sets `aspm_csrf` on any response when the
browser has none, including the 401 of an anonymous GET /auth/me.

Two ways to get it, and they do not double up:
  * CsrfCookieMiddleware: pure ASGI, covers every route of the app. WP1 adds it in create_app.
  * CsrfCookieRoute: route class used by the identity router, so identity works on its own, and so an
    ApiError raised by a handler still carries the cookie (the error handler builds a fresh response).
Both skip the cookie when the browser already has one or the response already sets one.
"""
from __future__ import annotations

from typing import Callable

from fastapi import Request, Response
from fastapi.routing import APIRoute
from starlette.requests import Request as StarletteRequest

from ..errors import ApiError
from ..identity.constants import CSRF_COOKIE
from ..identity.sessions import new_anonymous_csrf
from .cookies import csrf_set_cookie_header


def _sets_csrf(raw_headers) -> bool:
    prefix = f"{CSRF_COOKIE}=".encode()
    return any(k.lower() == b"set-cookie" and v.startswith(prefix) for k, v in raw_headers)


class CsrfCookieMiddleware:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or CSRF_COOKIE in StarletteRequest(scope).cookies:
            await self.app(scope, receive, send)
            return
        value = csrf_set_cookie_header(new_anonymous_csrf()).encode()

        async def send_with_cookie(message):
            if message["type"] == "http.response.start":
                headers = list(message.get("headers", []))
                if not _sets_csrf(headers):
                    headers.append((b"set-cookie", value))
                message = {**message, "headers": headers}
            await send(message)

        await self.app(scope, receive, send_with_cookie)


class CsrfCookieRoute(APIRoute):
    def get_route_handler(self) -> Callable:
        original = super().get_route_handler()

        async def handler(request: Request) -> Response:
            needs_cookie = CSRF_COOKIE not in request.cookies
            value = csrf_set_cookie_header(new_anonymous_csrf()) if needs_cookie else None
            try:
                response = await original(request)
            except ApiError as exc:
                if value and "set-cookie" not in {k.lower() for k in exc.headers}:
                    exc.headers = {**exc.headers, "Set-Cookie": value}
                raise
            if value and not _sets_csrf(response.raw_headers):
                response.headers.append("set-cookie", value)
            return response

        return handler
