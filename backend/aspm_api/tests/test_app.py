"""App factory, envelope, error handlers, request ids, IF-1 wiring.
Needs fastapi + httpx (see backend/pyproject.toml)."""
import importlib
import sys
import types
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient
from pydantic import BaseModel

from aspm_api import CONTRACT_VERSION
from aspm_api.app import create_app
from aspm_api.contracts import ContractError, load_permission_registry, read_contract_version
from aspm_api.errors import ApiError
from aspm_api.interfaces import PermissionGuard, fail_closed_interfaces, load_wp3_interfaces
from aspm_api.orchestrator.reader import AssetCacheUnavailable
from aspm_api.orchestrator.runs import StateDbUnavailable
from aspm_api.services.registry import Services
from aspm_api.schemas import StrictModel
from aspm_api.settings import ApiSettings
from aspm_api.tests.conftest import CONTRACTS
from aspm_api.tests.factories import FakeReader
from aspm_api.tests.openapi_check import assert_conforms
from aspm_api.tests.stubs import stub_interfaces

H = "/api/v1/system/health"
INFO = "/api/v1/system/info"


@pytest.fixture
def api_settings(tmp_path, contracts_dir):
    return ApiSettings(orchestrator_config=tmp_path / "aspm.yml", contracts_dir=contracts_dir)


@pytest.fixture
def app(api_settings):
    return create_app(api_settings, interfaces=stub_interfaces(), reader=FakeReader(), services=Services())


@pytest.fixture
def client(app):
    return TestClient(app, raise_server_exceptions=False)


def perms(*p):
    return {"X-Test-Permissions": ",".join(p)}


# ------------------------------------------------------------------ envelope and ids
def test_health_is_unauthenticated_liveness_only(client):
    r = client.get(H)
    assert r.status_code == 200
    body = r.json()
    assert body["data"] == {"status": "ok"}
    assert set(body["meta"]) == {"request_id"}
    assert r.headers["X-Request-ID"] == body["meta"]["request_id"]
    assert r.headers["Cache-Control"] == "no-store"


def test_request_ids_are_unique(client):
    assert client.get(H).headers["X-Request-ID"] != client.get(H).headers["X-Request-ID"]


def test_correlation_id_is_echoed_when_safe_and_ignored_otherwise(client):
    assert client.get(H, headers={"X-Correlation-ID": "web-7f3a.1"}).headers["X-Correlation-ID"] == "web-7f3a.1"
    assert "X-Correlation-ID" not in client.get(H, headers={"X-Correlation-ID": "bad id!"}).headers
    assert "X-Correlation-ID" not in client.get(H, headers={"X-Correlation-ID": "x" * 200}).headers


# ------------------------------------------------------------------ authorization wiring (stubbed IF-1, tests only)
def test_info_requires_authentication_then_permission(client):
    r = client.get(INFO)
    assert r.status_code == 401 and r.json()["error"]["code"] == "UNAUTHENTICATED"
    r = client.get(INFO, headers=perms("assets.read"))
    assert r.status_code == 403 and r.json()["error"]["code"] == "FORBIDDEN"
    r = client.get(INFO, headers=perms("dashboard.read"))
    assert r.status_code == 200
    assert_conforms(r.json(), "SystemInfoResponse")
    assert r.json()["data"] == {"api_version": "0.1.0", "contract_version": read_contract_version(CONTRACTS),
                                "orchestrator_schema_version": 3, "timezone": "Africa/Lome",
                                "features": {"scan_cancel": False, "findings_triage": False, "reports_send": False}}


def test_error_body_shape_and_request_id(client):
    r = client.get(INFO)
    err = r.json()["error"]
    assert set(err) == {"code", "message", "details", "request_id"}
    assert err["request_id"] == r.headers["X-Request-ID"] and err["details"] == []


def test_fail_closed_when_identity_is_missing(api_settings):
    c = TestClient(create_app(api_settings, interfaces=fail_closed_interfaces(), reader=FakeReader(), services=Services()),
                   raise_server_exceptions=False)
    assert c.get(H).status_code == 200
    r = c.get(INFO, headers=perms("dashboard.read"))      # even a "granted" header cannot open it
    assert r.status_code == 401 and r.json()["error"]["code"] == "UNAUTHENTICATED"


def test_wp3_loader_fails_closed_only_when_the_package_is_absent(monkeypatch):
    def missing(name):
        raise ModuleNotFoundError("No module named 'aspm_api.security'", name="aspm_api.security")
    monkeypatch.setattr("aspm_api.interfaces.importlib", SimpleNamespace(import_module=missing))
    assert load_wp3_interfaces().available is False

    def broken(name):
        raise ModuleNotFoundError("No module named 'argon2'", name="argon2")
    monkeypatch.setattr("aspm_api.interfaces.importlib", SimpleNamespace(import_module=broken))
    with pytest.raises(ModuleNotFoundError):
        load_wp3_interfaces()


def test_routes_can_only_use_permission_ids_from_the_contract(contracts_dir):
    guard = PermissionGuard(stub_interfaces(), load_permission_registry(contracts_dir))
    assert callable(guard("dashboard.read"))
    with pytest.raises(ContractError):
        guard("dashboard.destroy")


# ------------------------------------------------------------------ unlisted paths do not exist
def test_unknown_paths_methods_and_docs_are_not_found(client):
    for method, path in (("get", "/api/v1/nothing"), ("post", H), ("get", "/docs"), ("get", "/redoc"),
                         ("get", "/openapi.json"), ("get", "/api/v1/openapi.json")):
        r = getattr(client, method)(path)
        assert r.status_code == 404, (method, path)
        assert r.json()["error"]["code"] == "NOT_FOUND"


# ------------------------------------------------------------------ handlers (test-only routes)
class _Body(StrictModel):
    name: str


class _Loose(BaseModel):
    name: str


@pytest.fixture
def probe(app):
    def page(page: int):
        return {"page": page}

    def boom():
        raise RuntimeError("secret token=abc /etc/passwd SELECT * FROM users")

    def state_down():
        raise StateDbUnavailable("the orchestrator state database was not found")

    def cache_down():
        raise AssetCacheUnavailable("the asset cache has not been created yet")

    def conflict():
        raise ApiError("CONFLICT", "same scan already pending", details=[{"field": "target", "reason": "duplicate"}])

    def post_strict(body: _Body):
        return {"ok": True}

    app.add_api_route("/api/v1/_probe/page", page, methods=["GET"])
    app.add_api_route("/api/v1/_probe/boom", boom, methods=["GET"])
    app.add_api_route("/api/v1/_probe/state", state_down, methods=["GET"])
    app.add_api_route("/api/v1/_probe/cache", cache_down, methods=["GET"])
    app.add_api_route("/api/v1/_probe/conflict", conflict, methods=["GET"])
    app.add_api_route("/api/v1/_probe/strict", post_strict, methods=["POST"])
    return app


def test_validation_error_lists_field_and_reason_and_never_echoes_input(client, probe):
    r = client.get("/api/v1/_probe/page?page=hunter2")
    assert r.status_code == 422
    err = r.json()["error"]
    assert err["code"] == "VALIDATION_ERROR"
    assert err["details"][0]["field"] == "page" and err["details"][0]["reason"]
    assert "hunter2" not in r.text


def test_unknown_request_fields_are_rejected(client, probe):
    r = client.post("/api/v1/_probe/strict", json={"name": "x", "environment": "production"})
    assert r.status_code == 422 and r.json()["error"]["code"] == "VALIDATION_ERROR"
    assert client.post("/api/v1/_probe/strict", json={"name": "x"}).status_code == 200


def test_unexpected_exception_is_a_generic_500_with_ids(client, probe):
    r = client.get("/api/v1/_probe/boom")
    assert r.status_code == 500
    err = r.json()["error"]
    assert err["code"] == "INTERNAL_ERROR"
    for leaked in ("passwd", "SELECT", "token=abc", "RuntimeError", "Traceback"):
        assert leaked not in r.text
    assert r.headers["X-Request-ID"] == err["request_id"]


def test_missing_sources_become_upstream_unavailable_naming_the_source(client, probe):
    r = client.get("/api/v1/_probe/state")
    assert r.status_code == 502 and r.json()["error"]["details"] == [{"source": "state_db"}]
    r = client.get("/api/v1/_probe/cache")
    assert r.status_code == 502 and r.json()["error"]["details"] == [{"source": "defectdojo"}]


def test_api_error_uses_contract_status_and_details(client, probe):
    r = client.get("/api/v1/_probe/conflict")
    assert r.status_code == 409
    assert r.json()["error"]["details"] == [{"field": "target", "reason": "duplicate"}]


# ------------------------------------------------------------------ start-up and mounting
def test_app_refuses_to_start_without_contract_files(tmp_path):
    bad = ApiSettings(orchestrator_config=tmp_path / "aspm.yml", contracts_dir=tmp_path)
    with pytest.raises(ContractError):
        create_app(bad, interfaces=stub_interfaces(), reader=FakeReader(), services=Services())


def test_optional_routers_are_mounted_when_present_and_skipped_when_absent(api_settings, monkeypatch):
    from fastapi import APIRouter
    fake = types.ModuleType("wp_fake_router")
    router = APIRouter()
    router.add_api_route("/fake-ping", lambda: {"pong": True}, methods=["GET"])
    fake.router = router
    monkeypatch.setitem(sys.modules, "wp_fake_router", fake)
    monkeypatch.setattr("aspm_api.app.OPTIONAL_ROUTER_MODULES", ("wp_fake_router", "wp_not_installed_yet"))
    app = create_app(api_settings, interfaces=stub_interfaces(), reader=FakeReader(), services=Services())
    assert app.state.mounted_routers == ["wp_fake_router"]
    assert TestClient(app).get("/api/v1/fake-ping").json() == {"pong": True}


def test_a_broken_optional_package_is_not_hidden(api_settings, monkeypatch):
    real = importlib.import_module

    def fake_import(name, *a, **k):
        if name == "aspm_api.scans.router":
            raise ModuleNotFoundError("No module named 'sse_starlette'", name="sse_starlette")
        return real(name, *a, **k)
    monkeypatch.setattr("aspm_api.app.importlib", SimpleNamespace(import_module=fake_import))
    with pytest.raises(ModuleNotFoundError):
        create_app(api_settings, interfaces=stub_interfaces(), reader=FakeReader(), services=Services())


def test_info_reports_null_schema_version_when_state_db_is_missing(api_settings):
    c = TestClient(create_app(api_settings, interfaces=stub_interfaces(), reader=FakeReader(schema=None),
                              services=Services()))
    r = c.get(INFO, headers=perms("dashboard.read"))
    assert r.json()["data"]["orchestrator_schema_version"] is None
    assert_conforms(r.json(), "SystemInfoResponse")


def test_health_matches_the_contract(client):
    body = client.get(H).json()
    assert set(body) == {"data", "meta"} and body["data"] == {"status": "ok"}


def test_only_identity_and_scans_are_optional_router_modules():
    from aspm_api.app import OPTIONAL_ROUTER_MODULES
    assert OPTIONAL_ROUTER_MODULES == ("aspm_api.identity", "aspm_api.scans.router")


def test_a_missing_optional_package_is_skipped_by_prefix(api_settings, monkeypatch):
    # the package that holds the router is absent: the first missing name is "aspm_api.not_delivered"
    monkeypatch.setattr("aspm_api.app.OPTIONAL_ROUTER_MODULES", ("aspm_api.not_delivered.router",))
    app = create_app(api_settings, interfaces=stub_interfaces(), reader=FakeReader(), services=Services())
    assert app.state.mounted_routers == []


def test_contract_version_comes_from_the_changelog(app):
    assert app.state.contract_version == read_contract_version(CONTRACTS)       # read at run time, never pinned in a test


# ------------------------------------------------------------------ identity start-up and CSRF cookie (B.2)
def _fake_identity(monkeypatch, calls, fail=False):
    mod = types.ModuleType("aspm_api.identity")

    def init_identity(**kw):
        calls.append("init")
        if fail:
            raise RuntimeError("identity database is not migrated")

    mod.init_identity = init_identity
    mod.shutdown_identity = lambda: calls.append("shutdown")
    mod.router = __import__("fastapi").APIRouter()
    monkeypatch.setitem(sys.modules, "aspm_api.identity", mod)


def test_identity_is_started_with_the_app_and_stopped_with_it(api_settings, monkeypatch):
    calls = []
    _fake_identity(monkeypatch, calls)
    app = create_app(api_settings, interfaces=stub_interfaces(), reader=FakeReader(), services=Services(),
                     start_identity=True)
    assert calls == []                                   # nothing happens at construction
    with TestClient(app) as c:                           # entering the client runs the lifespan
        assert calls == ["init"]
        assert c.get(H).status_code == 200
    assert calls == ["init", "shutdown"]


def test_identity_start_up_failure_stops_the_app(api_settings, monkeypatch):
    calls = []
    _fake_identity(monkeypatch, calls, fail=True)
    app = create_app(api_settings, interfaces=stub_interfaces(), reader=FakeReader(), services=Services(),
                     start_identity=True)
    with pytest.raises(RuntimeError):
        with TestClient(app):
            pass
    assert "shutdown" not in calls                      # it never started, so there is nothing to close


def test_identity_is_not_started_when_a_test_injects_its_own_interfaces(api_settings, monkeypatch):
    calls = []
    _fake_identity(monkeypatch, calls)
    app = create_app(api_settings, interfaces=stub_interfaces(), reader=FakeReader(), services=Services())
    with TestClient(app):
        pass
    assert calls == [] and app.state.identity_enabled is False


def test_production_path_starts_identity_only_when_its_router_is_mounted(api_settings, monkeypatch):
    calls = []
    _fake_identity(monkeypatch, calls)
    monkeypatch.setattr("aspm_api.app.load_wp3_interfaces", lambda: stub_interfaces())
    app = create_app(api_settings, reader=FakeReader(), services=Services(), csrf_cookie=False)
    assert "aspm_api.identity" in app.state.mounted_routers and app.state.identity_enabled is True
    monkeypatch.setattr("aspm_api.app.OPTIONAL_ROUTER_MODULES", ("aspm_api.scans.router",))
    app = create_app(api_settings, reader=FakeReader(), services=Services(), csrf_cookie=False)
    assert app.state.identity_enabled is False


def test_csrf_cookie_middleware_is_installed_and_covers_every_route(api_settings, monkeypatch):
    class Marker:                                        # stands in for WP3's CsrfCookieMiddleware
        def __init__(self, app):
            self.app = app

        async def __call__(self, scope, receive, send):
            async def send2(message):
                if message["type"] == "http.response.start":
                    message = {**message, "headers": [*message["headers"], (b"set-cookie", b"aspm_csrf=x; Path=/")]}
                await send(message)
            await self.app(scope, receive, send2 if scope["type"] == "http" else send)

    mod = types.ModuleType("aspm_api.security.csrf")
    mod.CsrfCookieMiddleware = Marker
    monkeypatch.setitem(sys.modules, "aspm_api.security.csrf", mod)
    app = create_app(api_settings, interfaces=stub_interfaces(), reader=FakeReader(), services=Services(),
                     csrf_cookie=True)
    assert app.state.csrf_cookie_enabled is True
    c = TestClient(app, raise_server_exceptions=False)
    for path in (H, INFO, "/api/v1/nothing"):            # 200, 401 and 404 alike (/system/health included)
        assert "aspm_csrf=" in c.get(path).headers.get("set-cookie", ""), path


def test_csrf_cookie_is_off_by_default_when_interfaces_are_injected(app):
    assert app.state.csrf_cookie_enabled is False


def test_csrf_cookie_explicitly_required_but_wp3_missing_is_an_error(api_settings, monkeypatch):
    real = importlib.import_module

    def missing(name, *a, **k):
        if name == "aspm_api.security.csrf":
            raise ModuleNotFoundError("No module named 'aspm_api.security'", name="aspm_api.security")
        return real(name, *a, **k)
    monkeypatch.setattr("aspm_api.app.importlib", SimpleNamespace(import_module=missing))
    with pytest.raises(ModuleNotFoundError):
        create_app(api_settings, interfaces=stub_interfaces(), reader=FakeReader(), services=Services(),
                   csrf_cookie=True)
    app = create_app(api_settings, interfaces=stub_interfaces(), reader=FakeReader(), services=Services(),
                     csrf_cookie=None)                    # automatic: skipped quietly
    assert app.state.csrf_cookie_enabled is False


def test_the_fallback_version_is_used_only_when_the_changelog_is_missing(api_settings, tmp_path):
    import shutil
    d = tmp_path / "contracts-without-changelog"
    d.mkdir()
    for name in ("errors.json", "permissions.json"):
        shutil.copy(api_settings.contracts_dir / name, d / name)
    app = create_app(ApiSettings(orchestrator_config=api_settings.orchestrator_config, contracts_dir=d),
                     interfaces=stub_interfaces(), reader=FakeReader(), services=Services())
    assert app.state.contract_version == CONTRACT_VERSION
