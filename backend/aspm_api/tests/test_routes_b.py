"""Step B routes over HTTP with a fake reader and fake WP4 services (test doubles live in factories.py).
Every 200 body is validated against contracts/openapi.yaml. Needs fastapi + httpx."""
import pytest
from fastapi.testclient import TestClient

from aspm_api.app import create_app
from aspm_api.services.registry import Services
from aspm_api.settings import ApiSettings
from aspm_api.tests.factories import (UUID, FakeDeps, FakeFindings, FakeHealth, FakeReader, entry,
                                      sample_scan)
from aspm_api.tests.openapi_check import assert_conforms
from aspm_api.tests.stubs import stub_interfaces

P = "/api/v1"


def perms(*p):
    return {"X-Test-Permissions": ",".join(p)}


READ = perms("dashboard.read", "assets.read", "scans.read", "schedules.read", "findings.read",
             "dependencies.read", "findings.triage")


@pytest.fixture
def settings(tmp_path, contracts_dir):
    return ApiSettings(orchestrator_config=tmp_path / "aspm.yml", contracts_dir=contracts_dir)


def make_client(settings, reader=None, services=None):
    app = create_app(settings, interfaces=stub_interfaces(), reader=reader or FakeReader(), services=services or Services())
    return TestClient(app, raise_server_exceptions=False)


@pytest.fixture
def reader():
    return FakeReader(entries=[entry(), entry(asset="old-site", decision="run", last=None, reason="never run"),
                               entry(asset="db-01", decision="skip", last=None, reason="runner not implemented")],
                      scans=[sample_scan(n=3), sample_scan(n=2), sample_scan(n=1),
                             sample_scan(asset="db-01", n=9)])


@pytest.fixture
def client(settings, reader):
    return make_client(settings, reader)


@pytest.fixture
def full(settings, reader):
    findings, deps = FakeFindings(), FakeDeps()
    c = make_client(settings, reader, Services(findings=findings, dependencies=deps, health=FakeHealth()))
    c.findings, c.deps = findings, deps
    return c


# ------------------------------------------------------------------ authorization on every route
GUARDED = [("/assets", "assets.read"), ("/assets/billing-portal", "assets.read"),
           ("/assets/billing-portal/scans", "scans.read"), ("/schedules", "schedules.read"),
           ("/schedules/due", "schedules.read"), ("/dashboard/summary", "dashboard.read"),
           ("/findings", "findings.read"), ("/findings/dojo-1", "findings.read"),
           ("/assets/billing-portal/findings", "findings.read"), ("/dependencies/projects", "dependencies.read"),
           (f"/dependencies/projects/{UUID}", "dependencies.read"),
           (f"/dependencies/projects/{UUID}/components", "dependencies.read"),
           (f"/dependencies/projects/{UUID}/vulnerabilities", "dependencies.read")]


@pytest.mark.parametrize("path,perm", GUARDED)
def test_every_route_needs_authentication_and_its_permission(full, path, perm):
    assert full.get(P + path).status_code == 401
    other = "users.read"
    r = full.get(P + path, headers=perms(other))
    assert r.status_code == 403 and r.json()["error"]["code"] == "FORBIDDEN"
    assert full.get(P + path, headers=perms(perm)).status_code == 200


# ------------------------------------------------------------------ assets
def test_assets_list_matches_contract_and_defaults(client):
    r = client.get(P + "/assets", headers=READ)
    assert r.status_code == 200
    assert_conforms(r.json(), "AssetListResponse")
    body = r.json()
    assert [a["name"] for a in body["data"]] == ["billing-portal", "db-01", "old-site"]      # default: name
    assert body["meta"]["page"] == 1 and body["meta"]["page_size"] == 25 and body["meta"]["total"] == 3
    assert body["meta"]["partial"] is False
    assert body["meta"]["sources"] == {"defectdojo": {"status": "ok"}, "state_db": {"status": "ok"}}
    assert "aggregation" not in body["meta"]


def test_assets_pagination_filters_and_sort(client):
    r = client.get(P + "/assets?page_size=2&page=2", headers=READ).json()
    assert [a["name"] for a in r["data"]] == ["old-site"] and r["meta"]["total"] == 3
    assert [a["name"] for a in client.get(P + "/assets?status=paused", headers=READ).json()["data"]] == ["old-site"]
    assert [a["name"] for a in client.get(P + "/assets?type=server", headers=READ).json()["data"]] == ["db-01"]
    assert [a["name"] for a in client.get(P + "/assets?criticality=low", headers=READ).json()["data"]] == ["old-site"]
    assert [a["name"] for a in client.get(P + "/assets?q=payments", headers=READ).json()["data"]] == ["billing-portal"]
    assert [a["name"] for a in client.get(P + "/assets?sort=-criticality_weight", headers=READ).json()["data"]][0] == "db-01"


@pytest.mark.parametrize("query", ["page=0", "page_size=201", "page_size=0", "status=exploded", "type=laptop",
                                   "sort=password", "sort=--name", "page=abc"])
def test_assets_invalid_query_is_a_validation_error(client, query):
    r = client.get(P + "/assets?" + query, headers=READ)
    assert r.status_code == 422 and r.json()["error"]["code"] == "VALIDATION_ERROR"
    assert r.json()["error"]["details"]


def test_assets_without_asset_cache_is_502_naming_defectdojo(settings):
    c = make_client(settings, FakeReader(cache_error="the asset cache has not been created yet"))
    for path in ("/assets", "/assets/billing-portal", "/assets/billing-portal/scans"):
        r = c.get(P + path, headers=READ)
        assert r.status_code == 502, path
        assert r.json()["error"]["code"] == "UPSTREAM_UNAVAILABLE"
        assert r.json()["error"]["details"][0]["source"] == "defectdojo"


def test_assets_without_state_db_keep_assets_with_null_dates(settings):
    c = make_client(settings, FakeReader(state_error="the orchestrator state database was not found"))
    r = c.get(P + "/assets", headers=READ)
    assert r.status_code == 200
    assert_conforms(r.json(), "AssetListResponse")
    m = r.json()["meta"]
    assert m["partial"] is True and m["sources"]["defectdojo"]["status"] == "ok"
    assert m["sources"]["state_db"]["status"] == "unavailable"
    assert len(r.json()["data"]) == 3


def test_asset_detail_and_404(client):
    r = client.get(P + "/assets/billing-portal", headers=READ)
    assert r.status_code == 200
    assert_conforms(r.json(), "AssetResponse")
    assert r.json()["data"]["authorization"] is None            # present, null
    r = client.get(P + "/assets/nope", headers=READ)
    assert r.status_code == 404 and r.json()["error"]["code"] == "NOT_FOUND"


def test_asset_scans_paging_and_unknown_asset(client, reader):
    r = client.get(P + "/assets/billing-portal/scans?page_size=2", headers=READ)
    assert r.status_code == 200
    assert_conforms(r.json(), "ScanListResponse")
    assert [s["id"] for s in r.json()["data"]] == ["run-3", "run-2"] and r.json()["meta"]["total"] == 3
    assert reader.runs_calls[-1] == {"asset": "billing-portal", "sort": "-id", "limit": 2, "offset": 0}
    page2 = client.get(P + "/assets/billing-portal/scans?page_size=2&page=2", headers=READ).json()
    assert [s["id"] for s in page2["data"]] == ["run-1"] and reader.runs_calls[-1]["offset"] == 2
    assert client.get(P + "/assets/nope/scans", headers=READ).status_code == 404


def test_asset_scans_without_state_db_is_502_state_db(settings):
    c = make_client(settings, FakeReader(state_error="the orchestrator state database was not found"))
    r = c.get(P + "/assets/billing-portal/scans", headers=READ)
    assert r.status_code == 502 and r.json()["error"]["details"] == [{"source": "state_db"}]


# ------------------------------------------------------------------ schedules
def test_schedules_list_filters_and_due(client):
    r = client.get(P + "/schedules", headers=READ)
    assert r.status_code == 200
    assert_conforms(r.json(), "ScheduleEntryListResponse")
    assert [e["asset_id"] for e in r.json()["data"]] == ["billing-portal", "db-01", "old-site"]
    assert [e["asset_id"] for e in client.get(P + "/schedules?decision=skip", headers=READ).json()["data"]] == ["db-01"]
    assert [e["asset_id"] for e in client.get(P + "/schedules?asset=old-site", headers=READ).json()["data"]] == ["old-site"]
    due = client.get(P + "/schedules/due", headers=READ)
    assert_conforms(due.json(), "ScheduleEntryListResponse")
    assert [e["asset_id"] for e in due.json()["data"]] == ["old-site"] and due.json()["meta"]["total"] == 1
    assert client.get(P + "/schedules?decision=maybe", headers=READ).status_code == 422


def test_schedules_without_a_source_is_502_naming_it(settings):
    c = make_client(settings, FakeReader(state_error="the orchestrator state database was not found"))
    for path in ("/schedules", "/schedules/due"):
        r = c.get(P + path, headers=READ)
        assert r.status_code == 502 and r.json()["error"]["details"] == [{"source": "state_db"}]
    c = make_client(settings, FakeReader(cache_error="the asset cache has not been created yet"))
    for path in ("/schedules", "/schedules/due"):
        r = c.get(P + path, headers=READ)
        assert r.status_code == 502 and r.json()["error"]["details"][0]["source"] == "defectdojo"


# ------------------------------------------------------------------ dashboard
def test_dashboard_with_wp4_present(full):
    r = full.get(P + "/dashboard/summary", headers=READ)
    assert r.status_code == 200
    assert_conforms(r.json(), "DashboardSummaryResponse")
    m, d = r.json()["meta"], r.json()["data"]
    assert m["partial"] is False and m["aggregation"] == "unique_cve_per_asset"
    assert d["findings"]["open_total"] == 7 and "aggregation" not in d["findings"]
    assert {i["id"] for i in d["integrations"]} == {"defectdojo", "docker", "state_db"}


def test_dashboard_without_wp4_has_null_findings_and_is_partial(client):
    r = client.get(P + "/dashboard/summary", headers=READ)
    assert r.status_code == 200
    assert_conforms(r.json(), "DashboardSummaryResponse")
    m, d = r.json()["meta"], r.json()["data"]
    assert d["findings"] is None                                  # null, never zeros
    assert m["partial"] is True and m["sources"]["defectdojo"]["status"] == "unavailable"
    assert m["sources"]["state_db"]["status"] == "ok" and "aggregation" not in m
    assert d["assets"]["total"] == 3 and d["scans_7d"]["completed"] == 4


def test_dashboard_when_dojo_fails_keeps_other_sources(settings, reader):
    c = make_client(settings, reader, Services(findings=FakeFindings(fail=True)))
    r = c.get(P + "/dashboard/summary", headers=READ)
    assert r.status_code == 200
    assert_conforms(r.json(), "DashboardSummaryResponse")
    assert r.json()["data"]["findings"] is None and r.json()["data"]["assets"]["total"] == 3
    assert "defectdojo unavailable" in r.json()["meta"]["sources"]["defectdojo"]["error"]


# ------------------------------------------------------------------ findings (WP4 present)
def test_findings_list_filters_and_aggregation(full):
    r = full.get(P + "/findings?priority=p2&severity=high&kev=true&environment=production&cve=CVE-2026-0001"
                 "&origin=nuclei&status=active&q=admin&asset=billing-portal&sort=-epss_score&page_size=10",
                 headers=READ)
    assert r.status_code == 200
    assert_conforms(r.json(), "FindingListResponse")
    assert r.json()["meta"]["aggregation"] == "per_origin"
    call = full.findings.calls[-1]
    assert call["filters"] == {"asset": "billing-portal", "priority": "p2", "severity": "high", "status": "active",
                               "origin": "nuclei", "environment": "production", "cve": "CVE-2026-0001",
                               "kev": True, "q": "admin"}
    assert (call["page"], call["page_size"], call["sort"]) == (1, 10, "-epss_score")


@pytest.mark.parametrize("query", ["sort=title", "priority=p9", "severity=urgent", "environment=dev", "kev=maybe",
                                   "status=archived"])
def test_findings_invalid_query_is_422_and_never_reaches_wp4(full, query):
    n = len(full.findings.calls)
    r = full.get(P + "/findings?" + query, headers=READ)
    assert r.status_code == 422 and len(full.findings.calls) == n


def test_finding_detail_404_and_upstream_failure(full, settings, reader):
    assert_conforms(full.get(P + "/findings/dojo-1", headers=READ).json(), "FindingResponse")
    r = full.get(P + "/findings/dojo-999", headers=READ)
    assert r.status_code == 404 and r.json()["error"]["code"] == "NOT_FOUND"
    c = make_client(settings, reader, Services(findings=FakeFindings(fail=True)))
    r = c.get(P + "/findings", headers=READ)
    assert r.status_code == 502 and r.json()["error"]["details"] == [{"source": "defectdojo"}]
    assert "timeout" not in r.text                                 # only the integration id reaches the client


def test_asset_findings_checks_the_asset_first(full):
    r = full.get(P + "/assets/billing-portal/findings?page_size=5", headers=READ)
    assert r.status_code == 200
    assert_conforms(r.json(), "FindingListResponse")
    call = full.findings.calls[-1]
    assert call["filters"] == {"asset": "billing-portal"} and (call["page"], call["page_size"]) == (1, 5)
    n = len(full.findings.calls)
    assert full.get(P + "/assets/nope/findings", headers=READ).status_code == 404 and len(full.findings.calls) == n


# ------------------------------------------------------------------ findings and dependencies absent without WP4
def test_without_wp4_the_read_routes_are_not_mounted_but_triage_is_reserved(client):
    for path in ("/findings", "/findings/dojo-1", "/assets/billing-portal/findings", "/dependencies/projects",
                 f"/dependencies/projects/{UUID}"):
        r = client.get(P + path, headers=READ)
        assert r.status_code == 404 and r.json()["error"]["code"] == "NOT_FOUND", path
    r = client.post(P + "/findings/f-1/triage", headers=READ)
    assert r.status_code == 501 and r.json()["error"]["code"] == "FEATURE_DISABLED"
    assert client.post(P + "/findings/f-1/triage", headers=perms("findings.read")).status_code == 403
    assert client.post(P + "/findings/f-1/triage").status_code == 401


# ------------------------------------------------------------------ dependencies (WP4 present)
def test_dependency_routes(full):
    r = full.get(P + "/dependencies/projects?q=bill&asset=billing-portal", headers=READ)
    assert r.status_code == 200
    assert_conforms(r.json(), "DependencyProjectListResponse")
    assert full.deps.calls[-1] == ("projects", {"q": "bill", "asset": "billing-portal", "page": 1, "page_size": 25})
    assert_conforms(full.get(P + f"/dependencies/projects/{UUID}", headers=READ).json(), "DependencyProjectResponse")
    assert_conforms(full.get(P + f"/dependencies/projects/{UUID}/components", headers=READ).json(),
                    "DependencyComponentListResponse")
    v = full.get(P + f"/dependencies/projects/{UUID}/vulnerabilities?severity=high", headers=READ)
    assert_conforms(v.json(), "DependencyVulnerabilityListResponse")
    assert full.deps.calls[-1] == ("vulnerabilities", {"severity": "high", "page": 1, "page_size": 25})
    for suffix in ("", "/components", "/vulnerabilities"):
        r = full.get(P + f"/dependencies/projects/nope{suffix}", headers=READ)
        assert r.status_code == 404 and r.json()["error"]["code"] == "NOT_FOUND"
    assert full.get(P + f"/dependencies/projects/{UUID}/vulnerabilities?severity=bad", headers=READ).status_code == 422
    u = full.get(P + f"/dependencies/projects/{UUID}/vulnerabilities?severity=unassigned", headers=READ)
    assert u.status_code == 200 and full.deps.calls[-1][1]["severity"] == "unassigned"      # contract 1.2.2


# ------------------------------------------------------------------ WP4 adapter errors -> contract errors (one handler group)
def test_adapter_errors_are_mapped_to_contract_errors(settings):
    from aspm_api.adapters import interfaces as wp4
    app = create_app(settings, interfaces=stub_interfaces(), reader=FakeReader(), services=Services())

    def raiser(exc):
        def endpoint():
            raise exc
        return endpoint
    cases = {"up": wp4.UpstreamUnavailable("dependency_track", "timeout"), "nf": wp4.NotFound("asset"),
             "dup": wp4.AlreadyExists("asset"),
             "bad": wp4.ValidationFailed([wp4.ErrorDetail("prod_url", "must be https"), wp4.ErrorDetail(None, "bad")])}
    for name, exc in cases.items():
        app.add_api_route(f"/api/v1/_probe/{name}", raiser(exc), methods=["GET"])
    c = TestClient(app, raise_server_exceptions=False)
    r = c.get(P + "/_probe/up")
    assert (r.status_code, r.json()["error"]["code"], r.json()["error"]["details"]) == (
        502, "UPSTREAM_UNAVAILABLE", [{"source": "dependency_track"}])
    assert "timeout" not in r.text
    assert c.get(P + "/_probe/nf").status_code == 404
    assert c.get(P + "/_probe/dup").json()["error"]["code"] == "CONFLICT"
    r = c.get(P + "/_probe/bad")
    assert r.status_code == 422 and r.json()["error"]["details"] == [
        {"field": "prod_url", "reason": "must be https"}, {"field": "request", "reason": "bad"}]
