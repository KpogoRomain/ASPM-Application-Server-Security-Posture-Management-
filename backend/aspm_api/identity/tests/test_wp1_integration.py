"""WP3 against the real WP1 code: error type, import path, router mounting, contract versions."""
import re
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

import aspm_api.security as security
from aspm_api.app import create_app
from aspm_api.contracts import load_error_registry, load_permission_registry
from aspm_api.errors import ApiError
from aspm_api.interfaces import load_wp3_interfaces
from aspm_api.security import deps
from aspm_api.security.permissions import REGISTRY, load_registry
from aspm_api.settings import ApiSettings

ROOT = Path(__file__).resolve().parents[4]          # backend/aspm_api/identity/tests -> project root
PKG = ROOT / "backend" / "aspm_api"


def test_if1_import_path_reexports_the_same_objects():
    assert security.current_user is deps.current_user and security.require_permission is deps.require_permission
    from aspm_api.security.audit import audit_record
    assert security.audit_record is audit_record


def test_wp1_finds_wp3_and_does_not_fall_back_to_fail_closed():
    interfaces = load_wp3_interfaces()
    assert interfaces.available is True
    assert interfaces.current_user is deps.current_user and interfaces.require_permission is deps.require_permission


def test_every_api_error_code_in_wp3_source_exists_in_errors_json():
    known = set(load_error_registry(ROOT / "contracts").http_by_code)
    used = set()
    for sub in ("identity", "security"):
        for f in (PKG / sub).glob("*.py"):
            used |= set(re.findall(r'ApiError\(\s*"([A-Z_]+)"', f.read_text()))
    assert used, "no ApiError usage found: the scan itself is broken"
    assert used <= known, used - known


def test_wp3_registry_and_wp1_registry_agree():
    wp1 = load_permission_registry(ROOT / "contracts")
    assert set(wp1.ids) == set(REGISTRY.permissions) and wp1.version == REGISTRY.version


def test_no_error_class_of_our_own_is_left():
    assert not (PKG / "security" / "errors.py").exists()


def test_app_factory_mounts_the_identity_router(settings, db, tmp_path):
    api = ApiSettings(orchestrator_config=tmp_path / "aspm.yml", contracts_dir=ROOT / "contracts")
    app = create_app(api, interfaces=load_wp3_interfaces(), reader=SimpleNamespace())
    assert "aspm_api.identity" in app.state.mounted_routers
    c = TestClient(app, raise_server_exceptions=False)
    r = c.get("/api/v1/system/health")
    assert r.status_code == 200


def test_protected_wp1_route_uses_wp3_for_401_403_and_pass_through(settings, db, kit, tmp_path):
    api = ApiSettings(orchestrator_config=tmp_path / "aspm.yml", contracts_dir=ROOT / "contracts")
    app = create_app(api, interfaces=load_wp3_interfaces(), reader=SimpleNamespace())
    c = TestClient(app, base_url="https://testserver", raise_server_exceptions=False)
    url = "/api/v1/system/info"                                   # WP1 route guarded by dashboard.read

    r = c.get(url)
    assert r.status_code == 401 and r.json()["error"]["code"] == "UNAUTHENTICATED"

    def cookie(iss):
        return {"Cookie": f"aspm_session={iss.token}; aspm_csrf={iss.csrf}"}

    from aspm_api.identity.users import create_user
    kit.role("assets_only", {"assets.read"})
    u = create_user(db, username="limited", display_name="Limited", password="correct horse battery staple",
                    role_names=["assets_only"])
    r = c.get(url, headers=cookie(kit.full_login(u)))
    assert r.status_code == 403 and r.json()["error"]["details"] == [{"reason": "missing_permission"}]

    ok = kit.user("viewer1", role="viewer")
    r = c.get(url, headers=cookie(kit.full_login(ok)))
    assert r.status_code not in (401, 403)                         # authorised: whatever WP1 returns after that


def test_router_attribute_is_an_api_router_even_after_the_submodule_was_imported():
    import importlib
    from fastapi import APIRouter
    import aspm_api.identity as ident
    importlib.import_module("aspm_api.identity.api")
    assert isinstance(ident.router, APIRouter) and isinstance(getattr(ident, "router"), APIRouter)


def test_an_error_response_can_carry_the_anonymous_csrf_cookie(settings):
    """CHANGELOG 1.1.1 item 4: even the 401 of an anonymous GET /auth/me must hand out aspm_csrf."""
    from fastapi import FastAPI
    from aspm_api.handlers import install_handlers
    from aspm_api.identity import sessions
    from aspm_api.security.cookies import csrf_set_cookie_header
    app = FastAPI()
    install_handlers(app)
    token = sessions.new_anonymous_csrf()

    @app.get("/anon")
    def anon():
        raise ApiError("UNAUTHENTICATED", "Authentication is required",
                       headers={"Set-Cookie": csrf_set_cookie_header(token)})

    r = TestClient(app, base_url="https://testserver").get("/anon")
    assert r.status_code == 401
    sc = r.headers["set-cookie"].lower()
    assert f"aspm_csrf={token}".lower() in sc and "secure" in sc and "samesite=lax" in sc and "path=/" in sc
    assert "httponly" not in sc                                       # the page script must read it
    assert sessions.anonymous_csrf_valid(token, token)
    assert not sessions.anonymous_csrf_valid(token, "other") and not sessions.anonymous_csrf_valid(None, token)
    assert not sessions.anonymous_csrf_valid(token, None) and not sessions.anonymous_csrf_valid("", "")


def test_auth_routes_are_served_by_wp1s_app_factory(settings, db, tmp_path):
    """The identity router mounted by create_app: anonymous /auth/me is a contract 401 that carries the CSRF cookie."""
    api = ApiSettings(orchestrator_config=tmp_path / "aspm.yml", contracts_dir=ROOT / "contracts")
    app = create_app(api, interfaces=load_wp3_interfaces(), reader=SimpleNamespace())
    c = TestClient(app, base_url="https://testserver", raise_server_exceptions=False)
    r = c.get("/api/v1/auth/me")
    assert r.status_code == 401 and r.json()["error"]["code"] == "UNAUTHENTICATED"
    assert c.cookies.get("aspm_csrf")
    r = c.post("/api/v1/auth/login", json={"username": "x", "password": "y"})          # CSRF header missing
    assert r.status_code == 403 and r.json()["error"]["details"] == [{"reason": "csrf"}]
    r = c.post("/api/v1/auth/login", json={"username": "x", "password": "y"}, headers={"X-CSRF-Token": c.cookies.get("aspm_csrf")})
    assert r.status_code == 401 and r.json()["error"]["message"] == "Invalid username or password."


def test_every_identity_route_is_in_the_contract():
    """Compare through the generated OpenAPI: works with nested routers on every FastAPI version."""
    import yaml
    from fastapi import FastAPI
    spec = yaml.safe_load((ROOT / "contracts" / "openapi.yaml").read_text())
    documented = {(p, m) for p, item in spec["paths"].items() for m in item if m in ("get", "post", "put", "patch", "delete")}
    from aspm_api.identity import router
    app = FastAPI()
    app.include_router(router)
    ours = {(p, m) for p, item in app.openapi()["paths"].items() for m in item}
    assert len(ours) >= 25, ours                       # setup + auth (10) and admin (15)
    assert ours <= documented, ours - documented
