"""Routes versus contracts/openapi.yaml: every implemented route must be documented (with the exact path
parameter names) and declare the permission the contract says. Needs fastapi.

Route enumeration walks lazily included routers (current FastAPI keeps `include_router` results lazy, so
`app.routes` alone can be empty) and asserts that it found routes: an empty list must never pass silently."""
import importlib.util

import pytest
import yaml
from fastapi.routing import APIRoute

from aspm_api import API_PREFIX
from aspm_api.app import create_app
from aspm_api.commands.service import CommandService
from aspm_api.services.registry import Services
from aspm_api.settings import ApiSettings
from aspm_api.tests.conftest import CONTRACTS, ORCH_TEST_CONFIG
from aspm_api.tests.factories import (FakeAssetWrite, FakeDeps, FakeFindings, FakeHealth, FakeMonitoring, FakeReader,
                                      FakeRunner, InMemoryCommandStore)
from aspm_api.tests.openapi_check import load_openapi
from aspm_api.tests.stubs import stub_interfaces


@pytest.fixture(scope="module")
def app(tmp_path_factory, contracts_dir):
    cfg = ApiSettings(orchestrator_config=tmp_path_factory.mktemp("c") / "aspm.yml", contracts_dir=contracts_dir)
    services = Services(findings=FakeFindings(), dependencies=FakeDeps(), health=FakeHealth(),
                        monitoring=FakeMonitoring(), asset_write=FakeAssetWrite())
    commands = CommandService(InMemoryCommandStore(), config_path=cfg.orchestrator_config, runner=FakeRunner(), env={})
    return create_app(cfg, interfaces=stub_interfaces(), reader=FakeReader(), services=services, commands=commands)


def _walk(routes, prefix=""):
    for r in routes:
        if isinstance(r, APIRoute):
            yield prefix + r.path, r
        elif hasattr(r, "original_router"):               # lazily included router (current FastAPI)
            ctx_prefix = getattr(getattr(r, "include_context", None), "prefix", "") or ""
            yield from _walk(r.original_router.routes, prefix + ctx_prefix)
        elif hasattr(r, "routes"):                         # Mount / older nested routers
            yield from _walk(r.routes, prefix + (getattr(r, "path", "") or ""))


def implemented(app):
    out = {}
    for path, route in _walk(app.routes):
        if path.startswith(API_PREFIX):
            for method in route.methods - {"HEAD", "OPTIONS"}:
                out[(method.lower(), path[len(API_PREFIX):])] = route
    assert out, "no routes found: the route enumeration is broken"
    return out


def documented():
    doc = load_openapi()
    return {(m, p): op for p, item in doc["paths"].items() for m, op in item.items()
            if m in ("get", "post", "put", "patch", "delete")}


def test_enumeration_finds_the_routes(app):
    assert len(implemented(app)) >= 36


def test_every_implemented_route_is_in_the_contract(app):
    missing = sorted(set(implemented(app)) - set(documented()))
    assert not missing, f"implemented but not in the contract: {missing}"


AUTH_DEPENDENCIES = {"current_user", "current_session", "pending_session"}


def _calls(dependant):
    """Every dependency callable of a route, at any depth (route-level `dependencies=` and parameter defaults)."""
    for sub in dependant.dependencies:
        yield sub.call
        yield from _calls(sub)


def declared(route, guard, names_to_permission):
    """(permission ids, auth dependencies) a route declares. A permission dependency is recognised either because
    WP1's guard issued it or because WP3's require_permission named it `require_<id with dots as underscores>`."""
    perms, auth = set(), set()
    for call in _calls(route.dependant):
        name = getattr(call, "__name__", "")
        perm = guard.permission_of(call) or names_to_permission.get(name)
        if perm:
            perms.add(perm)
        if name in AUTH_DEPENDENCIES:
            auth.add(name)
    return perms, auth


def test_permission_of_every_route_matches_the_contract(app):
    docs, guard = documented(), app.state.guard
    names = {"require_" + p.replace(".", "_"): p for p in app.state.permissions.ids}
    wrong = []
    for key, route in implemented(app).items():
        op = docs[key]
        perms, auth = declared(route, guard, names)
        access = op["x-access"]
        if access == "public":                      # no permission and no session/auth dependency at all
            if perms or auth:
                wrong.append((key, "public", perms, auth))
        elif access == "session":                   # a session is enough: it must NOT demand a permission
            if perms:
                wrong.append((key, "session", perms))
        elif access == "permission":
            if perms != {op["x-permission"]}:
                wrong.append((key, op["x-permission"], perms))
        else:
            wrong.append((key, f"unknown x-access {access!r}"))
    assert not wrong, wrong


def test_the_checker_itself_catches_a_wrong_permission(app):
    """Guards against a checker that passes without checking: ask it about a route with a deliberately wrong claim."""
    guard = app.state.guard
    names = {"require_" + p.replace(".", "_"): p for p in app.state.permissions.ids}
    route = implemented(app)[("get", "/assets")]
    perms, _ = declared(route, guard, names)
    assert perms == {"assets.read"} and perms != {"assets.manage"}


def test_step_b_scope_is_implemented(app):
    have = set(implemented(app))
    for key in [("get", "/assets"), ("get", "/assets/{id}"), ("get", "/assets/{id}/scans"),
                ("get", "/assets/{id}/findings"), ("get", "/schedules"), ("get", "/schedules/due"),
                ("get", "/dashboard/summary"), ("get", "/findings"), ("get", "/findings/{id}"),
                ("post", "/findings/{id}/triage"), ("get", "/dependencies/projects"),
                ("get", "/dependencies/projects/{uuid}"), ("get", "/dependencies/projects/{uuid}/components"),
                ("get", "/dependencies/projects/{uuid}/vulnerabilities"), ("get", "/system/health"),
                ("get", "/system/info")]:
        assert key in have, key


def test_step_c_scope_is_implemented(app):
    have = set(implemented(app))
    for key in [("get", "/reports"), ("get", "/reports/{id}"), ("get", "/reports/{id}/download"), ("post", "/reports"),
                ("get", "/commands"), ("get", "/commands/{id}"), ("get", "/commands/runs/{run_id}"),
                ("post", "/commands/{id}/execute")]:
        assert key in have, key


def test_step_d_scope_is_implemented(app):
    have = set(implemented(app))
    for key in [("get", "/integrations"), ("post", "/integrations/{id}/check"), ("get", "/monitoring/summary"),
                ("get", "/monitoring/agents"), ("get", "/monitoring/vulnerabilities"), ("post", "/assets"),
                ("patch", "/assets/{id}"), ("post", "/assets/{id}/pause"), ("post", "/assets/{id}/resume"),
                ("put", "/assets/{id}/scans"), ("post", "/assets/sync"), ("patch", "/schedules/{asset_id}/{tool}")]:
        assert key in have, key


# Routes that other packages own (WP3: identity, settings, audit; WP5: scans). In a tree without them they are the only
# documented routes allowed to be missing; with them installed this list must be empty too.
OTHER_PACKAGES = ("auth", "setup", "users", "roles", "sessions", "audit", "settings", "scans")


def test_every_documented_route_of_wp1_exists_the_in_repo_version_of_check_conformance_strict(app):
    missing = sorted((m, p) for (m, p) in set(documented()) - set(implemented(app))
                     if p.strip("/").split("/")[0] not in OTHER_PACKAGES)
    assert not missing, f"documented but not implemented by WP1: {missing}"


def test_response_schemas_follow_the_contract_names(app):
    from fastapi.openapi.utils import get_openapi
    generated = get_openapi(title="t", version="0", routes=app.routes)
    contract = load_openapi()["components"]["schemas"]
    schemas = generated["components"]["schemas"]
    for ours, theirs in (("Asset", "Asset"), ("ScheduleEntry", "ScheduleEntry"), ("Scan", "Scan"),
                         ("Finding", "Finding"), ("SystemInfo", "SystemInfo"),
                         ("DependencyProject", "DependencyProject"), ("DashboardSummary", "DashboardSummary"),
                         ("ReportFile", "ReportFile"), ("CommandRun", "CommandRun"),
                         ("CommandDefinition", "CommandDefinition"), ("CommandParameter", "CommandParameter"),
                         ("MonitoringSummary", "MonitoringSummary"), ("MonitoringAgent", "MonitoringAgent"),
                         ("MonitoringVulnerability", "MonitoringVulnerability"), ("IntegrationHealth", "IntegrationHealth")):
        assert set(schemas[ours]["properties"]) == set(contract[theirs]["properties"]), ours
        assert set(schemas[ours]["required"]) == set(contract[theirs]["required"]), ours


def test_the_coordinators_check_conformance_app_part_passes(monkeypatch):
    """Runs contracts/check_conformance.py's route check (same code the coordinator runs, without its file checks,
    whose version-label rule needs WP0's relabelled errors/permissions)."""
    path = CONTRACTS / "check_conformance.py"
    assert path.is_file(), "contracts/check_conformance.py is missing (WP0 file)"
    monkeypatch.setenv("ASPM_CONFIG", str(ORCH_TEST_CONFIG))
    spec_mod = importlib.util.spec_from_file_location("check_conformance", path)
    cc = importlib.util.module_from_spec(spec_mod)
    spec_mod.loader.exec_module(cc)
    cc.failures.clear()
    cc.check_app(yaml.safe_load((CONTRACTS / "openapi.yaml").read_text()), strict=False)
    assert cc.failures == [], cc.failures
