"""Step A.1: conformance with contracts/openapi.yaml 1.2.0, filters, sorts and GET /scans/tools."""
import pytest
import yaml

from aspm.scan_requests import expire_requests, link_run, mark_claimed, reject_request, set_queued
from aspm.state import append_event, insert_run, now_iso, update_run

from .conftest import find_contract_file
from .test_step_a_mapping import new_request, start_run

try:
    import jsonschema
except ImportError:                                           # pragma: no cover
    jsonschema = None

pytestmark = pytest.mark.skipif(find_contract_file("openapi.yaml") is None or jsonschema is None,
                                reason="contracts/openapi.yaml or jsonschema not available")


def load_schemas():
    return yaml.safe_load(find_contract_file("openapi.yaml").read_text())["components"]["schemas"]


def to_jsonschema(node, schemas):
    """OpenAPI 3.0 schema -> plain JSON Schema (inline $ref, nullable)."""
    if isinstance(node, list):
        return [to_jsonschema(x, schemas) for x in node]
    if not isinstance(node, dict):
        return node
    if "$ref" in node:
        return to_jsonschema(schemas[node["$ref"].rsplit("/", 1)[-1]], schemas)
    out = {k: to_jsonschema(v, schemas) for k, v in node.items() if k != "nullable"}
    if node.get("nullable"):
        if "enum" in out:
            out["enum"] = [*out["enum"], None]
        if "type" in out:
            out["type"] = [out["type"], "null"]
    return out


def validate(instance, name):
    schemas = load_schemas()
    jsonschema.Draft202012Validator(to_jsonschema(schemas[name], schemas),
                                    format_checker=jsonschema.FormatChecker()).validate(instance)


def populate(conn):
    """Seven scans: req-1..req-5, run-3 (scheduler) and run-4 (legacy). req-4 and req-5 own run-1 and run-2."""
    new_request(conn)                                                              # req-1 requested
    r2 = new_request(conn, profile="standard")                                     # req-2 queued
    set_queued(conn, r2["id"], "global concurrency limit reached")
    r3 = new_request(conn, asset="prod-only", api_request_id="x3")                 # req-3 rejected by the daemon
    reject_request(conn, r3["id"], "ASSET_PAUSED", "asset prod-only is paused (scan:off)")
    r4 = new_request(conn, asset="prod-only", api_request_id="x4")                 # req-4 running (run-1)
    start_run(conn, r4, stage="importing", env="prod")
    r5 = new_request(conn, asset="zap-auth", tool="zap", profile="baseline", api_request_id="x5")
    run2 = start_run(conn, r5, env="preprod", stage="running")                     # req-5 failed (run-2)
    update_run(conn, run2, status="failed", finished=now_iso(), error="boom")
    append_event(conn, f"req-{r5['id']}", "scan.failed", {"status": "failed", "stage": "running",
                                                          "error_code": "STEP_FAILED", "error": "boom"})
    insert_run(conn, asset="billing-portal", tool="nuclei", profile="passive", env="prod",     # run-3 scheduler
               target="https://app.example.com", status="success", started="2026-12-01T10:00:00+00:00",
               finished="2026-12-01T10:05:00+00:00", trigger_kind="scheduler", stage="enriching",
               dojo_test_id=77, findings_total=3)
    insert_run(conn, asset="x", tool="trivy", profile="image", env="preprod", target="t",      # run-4 legacy
               status="timeout", started="2026-11-01T10:00:00", finished="2026-11-01T11:00:00", error="limit")


def test_every_kind_of_scan_validates_against_the_contract(client, conn):
    populate(conn)
    body = client.get("/api/v1/scans?page_size=200").json()
    assert body["meta"]["total"] == len(body["data"]) == 7
    validate(body, "ScanListResponse")
    for s in body["data"]:
        validate({"data": s, "meta": {"request_id": "x"}}, "ScanResponse")
    assert {s["status"] for s in body["data"]} == {"requested", "queued", "running", "completed", "failed"}


def test_a_launch_response_and_error_bodies_validate(client, conn):
    r = client.post("/api/v1/scans", json={"asset_id": "billing-portal", "scanner": "nuclei", "profile": "passive"})
    validate(r.json(), "ScanResponse")
    for bad in (client.get("/api/v1/scans/req-99"), client.get("/api/v1/scans?page=0"),
                client.post("/api/v1/scans", json={"asset_id": "prod-only", "scanner": "nuclei", "profile": "standard"}),
                client.post("/api/v1/scans", json={"asset_id": "billing-portal", "scanner": "nuclei", "profile": "passive"})):
        validate(bad.json(), "Error")


def test_tools_list(client):
    r = client.get("/api/v1/scans/tools")
    assert r.status_code == 200
    validate(r.json(), "ScanToolArrayResponse")
    tools = {t["tool"]: t for t in r.json()["data"]}
    assert list(tools) == ["nuclei", "zap"] and tools["nuclei"]["runner"] == "docker"
    assert tools["nuclei"]["profiles"] == [
        {"name": "passive", "environment": "production", "applies_to": "prod_url"},
        {"name": "standard", "environment": "preproduction", "applies_to": "preprod_url"}]


def test_tools_route_is_not_shadowed_by_the_scan_id_route(client):
    assert client.get("/api/v1/scans/tools").json()["data"][0]["tool"] == "nuclei"


def ids(client, qs):
    r = client.get(f"/api/v1/scans?{qs}")
    assert r.status_code == 200, r.text
    return [s["id"] for s in r.json()["data"]], r.json()["meta"]["total"]


def test_filters(client, conn):
    populate(conn)
    assert ids(client, "asset=prod-only") == (["req-4", "req-3"], 2)
    assert ids(client, "scanner=zap")[0] == ["req-5"]
    assert ids(client, "status=queued")[0] == ["req-2"]
    assert ids(client, "status=running")[0] == ["req-4"]
    assert ids(client, "status=completed")[0] == ["run-3"]
    assert ids(client, "status=failed")[1] == 3
    assert ids(client, "status=cancelled") == ([], 0)           # never produced in v1
    assert ids(client, "trigger=scheduler")[0] == ["run-3"]
    assert ids(client, "trigger=cli")[0] == ["run-4"]
    assert ids(client, "trigger=user")[1] == 5
    assert ids(client, "trigger=user&status=failed&scanner=zap")[0] == ["req-5"]


def test_sorting_by_started_and_finished_puts_empty_values_last(client, conn):
    populate(conn)
    started_desc = [s["started_at"] for s in client.get("/api/v1/scans?sort=-started_at&page_size=200").json()["data"]]
    nonnull = [x for x in started_desc if x]
    assert nonnull == sorted(nonnull, reverse=True) and started_desc[-1] is None
    fin = [s["finished_at"] for s in client.get("/api/v1/scans?sort=finished_at&page_size=200").json()["data"]]
    nn = [x for x in fin if x]
    assert nn == sorted(nn) and fin[-1] is None


def test_the_asset_filter_is_what_assets_id_scans_will_use(service, conn):
    populate(conn)
    items, total = service.list_scans(asset_id="billing-portal")
    assert total == len(items) and {s["asset_id"] for s in items} == {"billing-portal"}


def test_sql_status_agrees_with_the_mapping_for_every_row(client, conn, service):
    populate(conn)
    for status in ("requested", "queued", "running", "completed", "failed"):
        for s in client.get(f"/api/v1/scans?status={status}&page_size=200").json()["data"]:
            assert s["status"] == status
