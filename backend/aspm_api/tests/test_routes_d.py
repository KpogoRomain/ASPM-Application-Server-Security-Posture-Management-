"""Step D routes over HTTP: integrations, monitoring, asset writes, schedule override, asset sync.
Fakes implement WP4's Protocols and return its real models. Every 2xx body is validated against openapi.yaml.
Needs fastapi + httpx and WP4's aspm_api/adapters/interfaces.py."""
import threading
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from aspm_api.app import create_app
from aspm_api.commands.service import CommandService
from aspm_api.services.registry import Services
from aspm_api.settings import ApiSettings
from aspm_api.tests.factories import (AlreadyExists, ErrorDetail, FakeAssetWrite, FakeHealth, FakeMonitoring, FakeReader,
                                      FakeRunner, InMemoryCommandStore, NotFound, UpstreamUnavailable, ValidationFailed)
from aspm_api.tests.openapi_check import assert_conforms
from aspm_api.tests.stubs import stub_interfaces

P = "/api/v1"


def perms(*p):
    return {"X-Test-Permissions": ",".join(p)}


ALL = perms("integrations.read", "monitoring.read", "assets.manage", "schedules.manage", "assets.read", "commands.read")


@pytest.fixture
def settings(tmp_path, contracts_dir):
    return ApiSettings(orchestrator_config=tmp_path / "aspm.yml", contracts_dir=contracts_dir)


def build(settings, **svc):
    runner = FakeRunner(gate=svc.pop("gate", None))
    store = InMemoryCommandStore()
    commands = None if svc.pop("no_commands", False) else CommandService(
        store, config_path=Path("/cfg/aspm.yml"), runner=runner, env={}, docker_check=lambda: True)
    app = create_app(settings, interfaces=stub_interfaces(), reader=FakeReader(), services=Services(**svc), commands=commands)
    c = TestClient(app, raise_server_exceptions=False)
    c.store, c.runner, c.audit = store, runner, app.state.interfaces.audit_record.calls
    return c


@pytest.fixture
def full(settings):
    c = build(settings, health=FakeHealth(), monitoring=FakeMonitoring(), asset_write=FakeAssetWrite())
    c.health, c.monitoring, c.writes = c.app.state.services.health, c.app.state.services.monitoring, c.app.state.services.asset_write
    return c


GUARDED = [("get", "/integrations", "integrations.read"), ("post", "/integrations/defectdojo/check", "integrations.read"),
           ("get", "/monitoring/summary", "monitoring.read"), ("get", "/monitoring/agents", "monitoring.read"),
           ("get", "/monitoring/vulnerabilities", "monitoring.read"), ("post", "/assets", "assets.manage"),
           ("patch", "/assets/billing-portal", "assets.manage"), ("post", "/assets/billing-portal/pause", "assets.manage"),
           ("post", "/assets/billing-portal/resume", "assets.manage"), ("put", "/assets/billing-portal/scans", "assets.manage"),
           ("patch", "/schedules/billing-portal/nuclei", "schedules.manage"), ("post", "/assets/sync", "assets.manage")]


@pytest.mark.parametrize("method,path,perm", GUARDED)
def test_every_route_needs_authentication_and_its_permission(full, method, path, perm):
    call = getattr(full, method)
    assert call(P + path).status_code == 401
    r = call(P + path, headers=perms("users.read"))
    assert r.status_code == 403 and r.json()["error"]["code"] == "FORBIDDEN"
    assert not full.writes.calls                                     # nothing was written by a refused request


# ------------------------------------------------------------------ integrations
def test_integrations_list_merges_state_db_in_the_fixed_order(full):
    r = full.get(P + "/integrations", headers=ALL)
    assert r.status_code == 200
    assert_conforms(r.json(), "IntegrationHealthArrayResponse")
    assert [i["id"] for i in r.json()["data"]] == ["defectdojo", "docker", "state_db"]


def test_integration_check_calls_wp4_and_unknown_ids_are_404(full):
    r = full.post(P + "/integrations/docker/check", headers=ALL)
    assert r.status_code == 200 and r.json()["data"]["id"] == "docker"
    assert_conforms(r.json(), "IntegrationHealthResponse")
    for bad in ("nope", "DEFECTDOJO", "..", "defectdojo%20", "%2e%2e"):
        r = full.post(P + f"/integrations/{bad}/check", headers=ALL)
        assert r.status_code == 404 and r.json()["error"]["code"] == "NOT_FOUND", bad


def test_integrations_are_absent_without_wp4s_health_service(settings):
    c = build(settings)
    assert c.get(P + "/integrations", headers=ALL).status_code == 404
    assert c.post(P + "/integrations/docker/check", headers=ALL).status_code == 404


# ------------------------------------------------------------------ monitoring
def test_monitoring_summary_agents_vulnerabilities(full):
    s = full.get(P + "/monitoring/summary", headers=ALL)
    assert s.status_code == 200
    assert_conforms(s.json(), "MonitoringSummaryResponse")
    assert s.json()["meta"]["partial"] is False and s.json()["data"]["agents"]["total"] == 3
    a = full.get(P + "/monitoring/agents?page_size=1&page=2", headers=ALL)
    assert_conforms(a.json(), "MonitoringAgentListResponse")
    assert full.monitoring.calls[-1] == ("agents", {"page": 2, "page_size": 1}) and a.json()["meta"]["total"] == 2
    v = full.get(P + "/monitoring/vulnerabilities?severity=high&agent=001", headers=ALL)
    assert_conforms(v.json(), "MonitoringVulnerabilityListResponse")
    assert full.monitoring.calls[-1] == ("vulnerabilities", {"severity": "high", "agent": "001", "page": 1, "page_size": 25})


def test_a_half_available_summary_keeps_the_other_half_and_says_so(settings):
    half = {"agents": None, "vulnerabilities": {"critical": 0, "high": 1, "medium": 0, "low": 0}}
    c = build(settings, monitoring=FakeMonitoring(summary=half))
    r = c.get(P + "/monitoring/summary", headers=ALL)
    assert r.status_code == 200
    assert_conforms(r.json(), "MonitoringSummaryResponse")
    assert r.json()["data"]["agents"] is None and r.json()["data"]["vulnerabilities"]["high"] == 1
    m = r.json()["meta"]
    assert m["partial"] is True and m["sources"]["wazuh"]["status"] == "unavailable"


@pytest.mark.parametrize("query", ["severity=urgent", "page=0", "page_size=201", "page=abc"])
def test_monitoring_rejects_bad_query_values(full, query):
    assert full.get(P + "/monitoring/vulnerabilities?" + query, headers=ALL).status_code == 422
    assert not full.monitoring.calls


def test_wazuh_down_is_502_naming_the_source(settings):
    c = build(settings, monitoring=FakeMonitoring(fail=True))
    for path in ("/monitoring/summary", "/monitoring/agents", "/monitoring/vulnerabilities"):
        r = c.get(P + path, headers=ALL)
        assert r.status_code == 502 and r.json()["error"]["details"] == [{"source": "wazuh"}], path
        assert "unreachable" not in r.text


# ------------------------------------------------------------------ asset writes
def test_create_asset_is_201_and_passes_a_validated_body_to_wp4(full):
    body = {"name": "new-site", "kind": "app", "criticality": "high", "prod_url": "https://new.example.com",
            "images": ["registry/new:1"], "scans": ["nuclei"]}
    r = full.post(P + "/assets", headers=ALL, json=body)
    assert r.status_code == 201
    assert_conforms(r.json(), "AssetResponse")
    assert full.writes.calls == [("create", {"name": "new-site", "kind": "app", "criticality": "high",
                                             "prod_url": "https://new.example.com", "images": ["registry/new:1"],
                                             "scans": ["nuclei"]})]
    assert r.json()["data"]["last_scan_at"] is None and r.json()["data"]["next_scan_at"] is None   # not in the cache yet


@pytest.mark.parametrize("body", [{}, {"name": "x", "kind": "app"}, {"name": 1, "kind": "app", "criticality": "high"},
                                  {"name": "x", "kind": "laptop", "criticality": "high"},
                                  {"name": "x", "kind": "app", "criticality": "none"},
                                  {"name": "x", "kind": "app", "criticality": "High"},
                                  {"name": "x", "kind": "app", "criticality": "high", "images": "a"},
                                  {"name": "x", "kind": "app", "criticality": "high", "images": [1]},
                                  {"name": "x", "kind": "app", "criticality": "high", "scans": "nuclei"},
                                  {"name": "x", "kind": "app", "criticality": "high", "credential_ref": "c1"},
                                  {"name": "x", "kind": "app", "criticality": "high", "tags": ["scan:off"]}])
def test_create_rejects_missing_untyped_and_unknown_fields(full, body):
    r = full.post(P + "/assets", headers=ALL, json=body)
    assert r.status_code == 422 and r.json()["error"]["code"] == "VALIDATION_ERROR"
    assert not full.writes.calls


def test_update_fills_the_scan_dates_from_the_orchestrator_and_keeps_cadence_nulls(full):
    r = full.patch(P + "/assets/billing-portal", headers=ALL,
                   json={"prod_url": "https://b.example.com", "add_images": ["r/b:2"], "repo": None,
                         "cadence": {"nuclei": "12h", "trivy": None}})
    assert r.status_code == 200
    assert_conforms(r.json(), "AssetResponse")
    (call,) = full.writes.calls
    assert call == ("update", "billing-portal", {"prod_url": "https://b.example.com", "add_images": ["r/b:2"],
                                                 "cadence": {"nuclei": "12h", "trivy": None}})      # null removes an override
    d = r.json()["data"]                                     # the fake reader knows billing-portal: its dates are filled in
    assert d["last_scan_at"] == "2026-12-01T00:00:00Z" and d["next_scan_at"] == "2026-12-04T00:00:00Z"


def test_update_can_blank_a_scalar_with_an_empty_string(full):
    assert full.patch(P + "/assets/billing-portal", headers=ALL, json={"preprod_url": ""}).status_code == 200
    assert full.writes.calls[-1] == ("update", "billing-portal", {"preprod_url": ""})


@pytest.mark.parametrize("body", [{"prod_url": 1}, {"add_images": "x"}, {"cadence": {"nuclei": "weekly"}},
                                  {"cadence": {"nuclei": "7 days"}}, {"cadence": {"nuclei": 7}}, {"cadence": {"nuclei": "0d"}},
                                  {"cadence": ["nuclei"]}, {"credential_ref": "c"}, {"name": "renamed"}])
def test_update_rejects_untyped_and_unknown_fields_and_bad_cadences(full, body):
    r = full.patch(P + "/assets/billing-portal", headers=ALL, json=body)
    assert r.status_code == 422 and r.json()["error"]["code"] == "VALIDATION_ERROR" and not full.writes.calls


def test_pause_resume_and_scans(full):
    p = full.post(P + "/assets/billing-portal/pause", headers=ALL)
    assert p.status_code == 200 and "scan:off" in p.json()["data"]["tags"] and p.json()["data"]["status"] == "paused"
    assert_conforms(p.json(), "AssetResponse")
    assert_conforms(full.post(P + "/assets/billing-portal/resume", headers=ALL).json(), "AssetResponse")
    s = full.put(P + "/assets/billing-portal/scans", headers=ALL, json={"add": ["trivy"], "remove": ["nuclei"]})
    assert s.status_code == 200
    assert_conforms(s.json(), "AssetResponse")
    assert [c[0] for c in full.writes.calls] == ["pause", "resume", "set_scans"]
    assert full.writes.calls[-1] == ("set_scans", "billing-portal", {"add": ["trivy"], "remove": ["nuclei"]})
    assert full.put(P + "/assets/billing-portal/scans", headers=ALL, json={}).status_code == 200      # a no-op delta is fine


@pytest.mark.parametrize("body", [{"add": "trivy"}, {"add": [1]}, {"remove": None}, {"tags": ["scan:zap"]}, {"add": ["a"], "x": 1}])
def test_scans_body_is_strict(full, body):
    assert full.put(P + "/assets/billing-portal/scans", headers=ALL, json=body).status_code == 422


@pytest.mark.parametrize("exc,status,code", [(NotFound("asset"), 404, "NOT_FOUND"), (AlreadyExists("asset"), 409, "CONFLICT"),
                                             (UpstreamUnavailable("defectdojo", "timeout"), 502, "UPSTREAM_UNAVAILABLE"),
                                             (ValidationFailed([ErrorDetail("prod_url", "must be https")]), 422, "VALIDATION_ERROR")])
def test_wp4_errors_become_contract_errors_on_every_write(settings, exc, status, code):
    c = build(settings, asset_write=FakeAssetWrite(raises=exc))
    for method, path, body in (("post", "/assets", {"name": "x", "kind": "app", "criticality": "low"}),
                               ("patch", "/assets/x", {"prod_url": "https://x.example.com"}),
                               ("post", "/assets/x/pause", None), ("post", "/assets/x/resume", None),
                               ("put", "/assets/x/scans", {"add": ["nuclei"]}),
                               ("patch", "/schedules/x/nuclei", {"every": "1d"})):
        r = getattr(c, method)(P + path, headers=ALL, **({"json": body} if body is not None else {}))
        assert r.status_code == status and r.json()["error"]["code"] == code, (method, path)
    assert "timeout" not in r.text


def test_asset_writes_are_absent_without_wp4s_write_service(settings):
    c = build(settings)
    for method, path in (("post", "/assets"), ("patch", "/assets/x"), ("post", "/assets/x/pause"), ("put", "/assets/x/scans"),
                         ("patch", "/schedules/x/nuclei")):
        assert getattr(c, method)(P + path, headers=ALL, json={}).status_code == 404, path


# ------------------------------------------------------------------ schedule override
def test_schedule_patch_sets_and_removes_an_override(full):
    r = full.patch(P + "/schedules/billing-portal/nuclei", headers=ALL, json={"every": "12h"})
    assert r.status_code == 200
    assert_conforms(r.json(), "AssetResponse")
    assert full.writes.calls[-1] == ("update", "billing-portal", {"cadence": {"nuclei": "12h"}})
    r = full.patch(P + "/schedules/billing-portal/nuclei", headers=ALL, json={"every": None})
    assert r.status_code == 200 and full.writes.calls[-1] == ("update", "billing-portal", {"cadence": {"nuclei": None}})


@pytest.mark.parametrize("body", [{}, {"every": 12}, {"every": "weekly"}, {"every": "7 days"}, {"every": "0h"},
                                  {"every": "12h", "tool": "zap"}, {"every": ["12h"]}])
def test_schedule_patch_is_strict(full, body):
    r = full.patch(P + "/schedules/billing-portal/nuclei", headers=ALL, json=body)
    assert r.status_code == 422 and not full.writes.calls


def test_schedule_patch_for_an_unknown_tool_is_404_and_never_reaches_wp4(full):
    r = full.patch(P + "/schedules/billing-portal/not-a-scanner", headers=ALL, json={"every": "1d"})
    assert r.status_code == 404 and r.json()["error"]["code"] == "NOT_FOUND" and not full.writes.calls


# ------------------------------------------------------------------ POST /assets/sync (a command run)
def test_asset_sync_is_a_202_command_run_audited_as_command_execute(full):
    r = full.post(P + "/assets/sync", headers=ALL)
    assert r.status_code == 202
    assert_conforms(r.json(), "CommandRunResponse")
    run = r.json()["data"]
    assert run["command_id"] == "assets.sync" and run["status"] == "queued"
    for _ in range(200):
        if full.store.rows[run["id"]]["status"] == "succeeded":
            break
        time.sleep(0.02)
    assert full.runner.calls[0]["argv"][-2:] == ["assets", "sync"]
    assert full.audit[-1][:4] == ("command.execute", "command", "assets.sync", "success")


def test_asset_sync_is_single_flight_and_needs_the_command_layer(settings):
    gate = threading.Event()
    c = build(settings, health=FakeHealth(), gate=gate)
    first = c.post(P + "/assets/sync", headers=ALL)
    second = c.post(P + "/assets/sync", headers=ALL)
    assert first.status_code == 202 and second.status_code == 409
    assert second.json()["error"]["details"][0]["run_id"] == first.json()["data"]["id"]
    gate.set()
    assert build(settings, no_commands=True).post(P + "/assets/sync", headers=ALL).status_code == 404
