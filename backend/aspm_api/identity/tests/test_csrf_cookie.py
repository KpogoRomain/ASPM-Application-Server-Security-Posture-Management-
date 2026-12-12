"""CHANGELOG 1.1.1 item 4: aspm_csrf is set on any response when the browser has none."""
from fastapi import APIRouter, FastAPI
from fastapi.testclient import TestClient

from aspm_api.errors import ApiError
from aspm_api.handlers import install_handlers
from aspm_api.middleware import RequestContextMiddleware
from aspm_api.security.csrf import CsrfCookieMiddleware, CsrfCookieRoute


def cookies_of(r):
    return [v for k, v in r.headers.multi_items() if k.lower() == "set-cookie" and v.startswith("aspm_csrf=")]


def _app(middleware=False, route_class=False):
    app = FastAPI()
    if middleware:
        app.add_middleware(CsrfCookieMiddleware)
    app.add_middleware(RequestContextMiddleware)
    install_handlers(app)
    r = APIRouter(route_class=CsrfCookieRoute) if route_class else APIRouter()

    @r.get("/ok")
    def ok():
        return {"ok": True}

    @r.get("/denied")
    def denied():
        raise ApiError("UNAUTHENTICATED", "Authentication is required")

    @r.get("/invalid")
    def invalid(n: int):
        return {}

    app.include_router(r)
    return app


def test_middleware_covers_every_response_including_errors_and_404(settings):
    c = TestClient(_app(middleware=True), base_url="https://testserver")
    for path in ("/ok", "/denied", "/nope", "/invalid"):
        c.cookies.clear()                                   # a browser that has no cookie yet
        r = c.get(path)
        assert len(cookies_of(r)) == 1, path
    c.cookies.clear()
    sc = cookies_of(c.get("/ok"))[0].lower()
    assert "secure" in sc and "samesite=lax" in sc and "path=/" in sc and "httponly" not in sc


def test_nothing_is_added_when_the_browser_already_has_the_cookie(settings):
    c = TestClient(_app(middleware=True), base_url="https://testserver")
    c.get("/ok")
    assert cookies_of(c.get("/ok")) == []


def test_route_class_alone_covers_success_and_api_errors(settings):
    c = TestClient(_app(route_class=True), base_url="https://testserver")
    assert len(cookies_of(c.get("/ok"))) == 1
    c2 = TestClient(_app(route_class=True), base_url="https://testserver")
    r = c2.get("/denied")
    assert r.status_code == 401 and len(cookies_of(r)) == 1


def test_both_together_never_duplicate(settings):
    c = TestClient(_app(middleware=True, route_class=True), base_url="https://testserver")
    for path in ("/ok", "/denied"):
        c.cookies.clear()
        assert len(cookies_of(c.get(path))) == 1, path


def test_each_new_browser_gets_a_different_token(settings):
    a = cookies_of(TestClient(_app(middleware=True), base_url="https://testserver").get("/ok"))[0]
    b = cookies_of(TestClient(_app(middleware=True), base_url="https://testserver").get("/ok"))[0]
    assert a.split(";")[0] != b.split(";")[0]


def test_insecure_flag_is_configurable_for_http_development(db_url, make_settings):
    from aspm_api.identity.settings import set_settings
    set_settings(make_settings(db_url, cookie_secure=False))
    r = TestClient(_app(middleware=True)).get("/ok")
    assert "secure" not in cookies_of(r)[0].lower()
    set_settings(None)
