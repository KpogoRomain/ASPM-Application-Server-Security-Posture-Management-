"""Session and CSRF cookies (CONTRACTS-001 section 2)."""
from __future__ import annotations

from fastapi import Response

from ..identity.constants import CSRF_COOKIE, SESSION_COOKIE
from ..identity.sessions import IssuedSession
from ..identity.settings import get_settings


def set_auth_cookies(response: Response, issued: IssuedSession) -> None:
    s = get_settings()
    max_age = s.session_absolute_seconds
    # aspm_session: HttpOnly, Secure, SameSite=Lax, Path=/
    response.set_cookie(SESSION_COOKIE, issued.token, max_age=max_age, path="/", secure=s.cookie_secure,
                        httponly=True, samesite="lax")
    # aspm_csrf: readable by script (double-submit), same other attributes
    response.set_cookie(CSRF_COOKIE, issued.csrf, max_age=max_age, path="/", secure=s.cookie_secure,
                        httponly=False, samesite="lax")


def clear_auth_cookies(response: Response) -> None:
    s = get_settings()
    response.delete_cookie(SESSION_COOKIE, path="/", secure=s.cookie_secure, httponly=True, samesite="lax")
    response.delete_cookie(CSRF_COOKIE, path="/", secure=s.cookie_secure, httponly=False, samesite="lax")


def csrf_set_cookie_header(token: str) -> str:
    """A ready 'Set-Cookie' value for aspm_csrf. Used where a response is built from an ApiError
    (for example the 401 of an anonymous GET /auth/me must still hand the browser a CSRF cookie)."""
    s = get_settings()
    parts = [f"{CSRF_COOKIE}={token}", "Path=/", "SameSite=lax", f"Max-Age={s.session_absolute_seconds}"]
    if s.cookie_secure:
        parts.append("Secure")
    return "; ".join(parts)
