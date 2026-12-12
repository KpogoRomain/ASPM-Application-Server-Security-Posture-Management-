"""Step A0: the interface models must match contracts/openapi.yaml exactly, and behave as documented.

Run from the `backend` folder:  python -m pytest aspm_api/adapters/tests -q
The contract is looked up in <project root>/contracts/openapi.yaml, or in $ASPM_CONTRACTS_DIR.
"""
from __future__ import annotations

import os
import typing
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

import jsonschema
import pytest
import yaml
from pydantic import ValidationError

from aspm_api.adapters import interfaces as I


# ----------------------------------------------------------------------------- contract loading
def _contract_path() -> Path:
    base = os.environ.get("ASPM_CONTRACTS_DIR")
    p = Path(base) / "openapi.yaml" if base else Path(__file__).resolve().parents[4] / "contracts" / "openapi.yaml"
    return p


@pytest.fixture(scope="module")
def schemas() -> dict:
    p = _contract_path()
    if not p.exists():
        pytest.fail(f"contract file not found: {p} (copy contracts/openapi.yaml or set ASPM_CONTRACTS_DIR)")
    return yaml.safe_load(p.read_text())["components"]["schemas"]


def _jsonschema(node):
    """OpenAPI 3.0 schema -> JSON Schema (nullable handling only; these schemas have no $ref inside)."""
    if isinstance(node, list):
        return [_jsonschema(x) for x in node]
    if not isinstance(node, dict):
        return node
    out = {k: _jsonschema(v) for k, v in node.items() if k != "nullable"}
    if node.get("nullable"):
        t = out.get("type")
        out["type"] = [t, "null"] if isinstance(t, str) else t
        if "enum" in out and None not in out["enum"]:
            out["enum"] = out["enum"] + [None]
    return out


def _keys_equal(instance, schema, path="$"):
    """Same property names at every object level (catches missing AND extra fields)."""
    if isinstance(instance, dict) and schema.get("type") == "object" and "properties" in schema:
        assert set(instance) == set(schema["properties"]), f"{path}: {sorted(set(instance) ^ set(schema['properties']))}"
        for k, v in instance.items():
            _keys_equal(v, schema["properties"][k], f"{path}.{k}")
    elif isinstance(instance, list) and instance and schema.get("type") == "array":
        _keys_equal(instance[0], schema["items"], path + "[0]")


def _conform(model, schema):
    dumped = model.model_dump(mode="json")
    _keys_equal(dumped, schema)
    jsonschema.validate(dumped, _jsonschema(schema))
    return dumped


# ----------------------------------------------------------------------------- sample instances
NOW = datetime(2026, 12, 5, 10, 0, 0, tzinfo=timezone.utc)


def finding(**over):
    d = dict(id="dojo-1234", external_id="1234", source="defectdojo", origin="trivy", title="t", description=None,
             severity="high", original_severity="medium", priority="p2", status="active",
             asset=dict(id="billing-portal", name="billing-portal"), environment="preproduction",
             engagement=dict(id="7", name="zap-preprod"), test_id="31", component=None, cve=["CVE-2024-0001"],
             epss_score=0.72, epss_percentile=0.91, known_exploited=False, kev_date=None, first_seen=NOW,
             last_seen=None, remediation=None, source_url="https://dojo.example/finding/1234", retrieved_at=NOW)
    d.update(over)
    return I.Finding(**d)


def dep_vuln():
    return I.DependencyVulnerability(
        id="dt-aaaa-bbbb-CVE-2024-0001", source="dependency_track",
        project=dict(uuid="aaaa", name="billing-portal/repo", version="main", asset_id="billing-portal"),
        component=dict(uuid="bbbb", name="lodash", version="4.17.20", purl="pkg:npm/lodash@4.17.20"),
        vulnerability=dict(id="CVE-2024-0001", source="NVD", severity="high", cvss=7.5),
        analysis_state="not_set", source_url=None, retrieved_at=NOW)


def asset():
    return I.Asset(
        id="billing-portal", external_id="42", name="billing-portal", type="application", kind="app",
        product_type="Applications", criticality="high", criticality_weight=4, tags=["scan:nuclei"],
        targets=dict(prod_url=None, preprod_url=None, repo=None, repo_ref="main", images=[], hosts=[], servers=[],
                     wazuh_agents=[]),
        tool_options={}, has_credential=False, status="active", environments=["production"],
        schedule=[dict(tool="nuclei", profile="passive", environment="production", target_field="prod_url", every="3d")],
        authorization=dict(ref="DOC-1", expires=date(2027, 1, 31)), errors=[], warnings=[], last_scan_at=None,
        next_scan_at=None, source="defectdojo", synced_at=NOW)


# ----------------------------------------------------------------------------- conformance with the contract
def test_finding_matches_contract(schemas):
    _conform(finding(), schemas["Finding"])
    _conform(finding(description=None, original_severity=None, priority=None, environment=None, test_id=None,
                     epss_score=None, epss_percentile=None, first_seen=None, kev_date=date(2025, 1, 2)),
             schemas["Finding"])


def test_dependency_models_match_contract(schemas):
    _conform(dep_vuln(), schemas["DependencyVulnerability"])
    _conform(I.DependencyProject(
        uuid="aaaa", name="billing-portal/repo", version=None, asset_id=None, last_bom_import=NOW,
        metrics=dict(critical=1, high=2, medium=3, low=4, unassigned=0, components=50), source_url=None,
        retrieved_at=NOW), schemas["DependencyProject"])
    _conform(I.DependencyComponent(uuid="b", name="lodash", version=None, purl=None, vulnerability_count=2,
                                   retrieved_at=NOW), schemas["DependencyComponent"])


def test_health_and_monitoring_match_contract(schemas):
    _conform(I.IntegrationHealth(id="docker", status="unknown", detail="no docker access", checked_at=NOW,
                                 latency_ms=None), schemas["IntegrationHealth"])
    _conform(I.MonitoringSummary(agents=dict(total=3, active=2, disconnected=1),
                                 vulnerabilities=dict(critical=0, high=1, medium=2, low=3)),
             schemas["MonitoringSummary"])
    _conform(I.MonitoringSummary(agents=None, vulnerabilities=None), schemas["MonitoringSummary"])
    _conform(I.MonitoringAgent(id="001", name="srv", status="active", ip=None, os=None, last_keepalive=NOW,
                               category="agent"), schemas["MonitoringAgent"])
    _conform(I.MonitoringVulnerability(agent_id="001", agent_name="srv", cve="CVE-2024-1", severity="low",
                                       package=None, detected_at=None, category="vulnerability"),
             schemas["MonitoringVulnerability"])


def test_asset_write_result_matches_contract(schemas):
    _conform(asset(), schemas["Asset"])
    a = asset().model_copy(update={"authorization": None})
    _conform(a, schemas["Asset"])


def _request_conform(model, schema):
    props, req = set(schema["properties"]), set(schema.get("required", []))
    fields = set(model.model_fields)
    assert fields == props, sorted(fields ^ props)
    assert {n for n, f in model.model_fields.items() if f.is_required()} == req


def test_request_bodies_match_contract(schemas):
    _request_conform(I.AssetCreate, schemas["AssetCreate"])
    _request_conform(I.AssetUpdate, schemas["AssetUpdate"])
    _request_conform(I.AssetScanTags, schemas["AssetScanTags"])
    assert set(typing.get_args(I.AssetCreate.model_fields["criticality"].annotation)) == set(schemas["AssetCreate"]["properties"]["criticality"]["enum"])


def test_enums_match_contract(schemas):
    def flat(ann):
        out = set()
        for a in typing.get_args(ann):
            out |= flat(a) if typing.get_args(a) else {a}
        return out

    def lit(model, field):
        return flat(model.model_fields[field].annotation) - {type(None)}
    assert lit(I.Finding, "severity") == set(schemas["Finding"]["properties"]["severity"]["enum"])
    assert lit(I.Finding, "status") == set(schemas["Finding"]["properties"]["status"]["enum"])
    assert lit(I.Finding, "priority") == set(schemas["Finding"]["properties"]["priority"]["enum"])
    assert lit(I.Finding, "environment") == set(schemas["Finding"]["properties"]["environment"]["enum"]) - {None}
    assert lit(I.IntegrationHealth, "id") == set(schemas["IntegrationHealth"]["properties"]["id"]["enum"])
    assert lit(I.IntegrationHealth, "status") == set(schemas["IntegrationHealth"]["properties"]["status"]["enum"])


def test_summary_matches_dashboard_findings(schemas):
    s = I.FindingsSummary(open_total=5, by_priority=dict(p1=1, p2=1, p3=1, p4=1, p5=0, unprioritized=1),
                          by_severity=dict(critical=1, high=1, medium=1, low=1, info=1), known_exploited=1,
                          aggregation="unique_cve_per_asset")
    dumped = s.model_dump(mode="json")
    dumped.pop("aggregation")                      # goes to meta.aggregation, not to data.findings
    schema = schemas["DashboardSummary"]["properties"]["findings"]
    _keys_equal(dumped, schema)
    jsonschema.validate(dumped, _jsonschema(schema))


# ----------------------------------------------------------------------------- model behaviour
def test_unknown_fields_rejected():
    with pytest.raises(ValidationError):
        I.AssetScanTags(add=["zap"], extra="x")
    with pytest.raises(ValidationError):
        I.AssetCreate(name="a", kind="app", criticality="high", description="nope")
    with pytest.raises(ValidationError):
        finding(unexpected=1)


def test_datetimes_serialise_as_utc_z_and_reject_naive():
    local = datetime(2026, 12, 5, 11, 30, 5, tzinfo=timezone(timedelta(hours=1)))
    f = finding(first_seen=local)
    assert f.model_dump(mode="json")["first_seen"] == "2026-12-05T10:30:05Z"
    assert finding(first_seen="2026-12-05T10:30:05+00:00").first_seen == datetime(2026, 12, 5, 10, 30, 5, tzinfo=timezone.utc)
    with pytest.raises(ValidationError):
        finding(first_seen=datetime(2026, 12, 5, 10, 0, 0))          # naive


def test_id_rules():
    with pytest.raises(ValidationError):
        finding(id="1234")
    with pytest.raises(ValidationError):
        I.DependencyVulnerability(**{**dep_vuln().model_dump(), "id": "abc"})


def test_enum_violations_rejected():
    with pytest.raises(ValidationError):
        finding(severity="Critical")
    with pytest.raises(ValidationError):
        finding(status="open")
    with pytest.raises(ValidationError):
        I.IntegrationHealth(id="redis", status="ok", detail="", checked_at=NOW, latency_ms=1)


def test_page_is_generic_and_validated():
    p = I.Page[I.Finding](items=[finding()], page=1, page_size=25, total=1)
    assert p.items[0].id == "dojo-1234"
    with pytest.raises(ValidationError):
        I.Page[I.Finding](items=[], page=0, page_size=25, total=0)
    with pytest.raises(ValidationError):
        I.Page[I.Finding](items=[], page=1, page_size=201, total=0)


# ----------------------------------------------------------------------------- errors
def test_upstream_unavailable_never_carries_raw_text():
    e = I.UpstreamUnavailable("defectdojo", "timeout")
    assert (e.source, e.reason) == ("defectdojo", "timeout")
    assert str(e) == "defectdojo unavailable (timeout)"
    odd = I.UpstreamUnavailable("wazuh", "HTTP 500 at https://secret-host/?token=abc")   # unknown reason is dropped
    assert odd.reason == "error" and "secret-host" not in str(odd) and "token" not in str(odd)


def test_validation_failed_details():
    e = I.ValidationFailed([I.ErrorDetail("name", "already used"), I.ErrorDetail(None, "bad")])
    assert [d.field for d in e.details] == ["name", None]
    assert "already used" in str(e)


def test_parse_sort():
    assert I.parse_sort(None, I.FINDING_SORT_FIELDS) is None
    assert I.parse_sort("-epss_score", I.FINDING_SORT_FIELDS) == ("epss_score", True)
    assert I.parse_sort("priority", I.FINDING_SORT_FIELDS) == ("priority", False)
    with pytest.raises(I.ValidationFailed) as ex:
        I.parse_sort("description", I.FINDING_SORT_FIELDS)
    assert ex.value.details[0].field == "sort"
    assert I.FINDING_SORT_FIELDS == {"priority", "severity", "epss_score", "first_seen"}


# ----------------------------------------------------------------------------- protocols
def test_protocols_are_implementable_and_cover_the_brief():
    for proto, names in {
        I.FindingsService: {"list", "get"},
        I.DependencyService: {"projects", "components", "vulnerabilities"},
        I.HealthService: {"check_all"},
        I.AssetWriteService: {"create", "update", "pause", "resume", "set_scans", "set_cadence"},
        I.MonitoringService: {"summary", "agents", "vulnerabilities"},
    }.items():
        assert names <= set(proto.__dict__), proto

    class Health:
        def check_all(self): return []
        def check(self, integration_id): return None

    assert isinstance(Health(), I.HealthService)
    assert not isinstance(object(), I.HealthService)


def test_audit_recorder_matches_wp3_signature():
    import inspect

    def fake(action: str, resource_type: str, resource_id, outcome: str, metadata=None) -> None: ...
    params = list(inspect.signature(fake).parameters)
    assert params == ["action", "resource_type", "resource_id", "outcome", "metadata"]
    assert list(inspect.signature(I.AuditRecorder.__call__).parameters)[1:] == params


def test_asset_write_methods_take_no_actor():
    import inspect
    for name in ("create", "update", "pause", "resume", "set_scans", "set_cadence"):
        assert "actor" not in inspect.signature(getattr(I.AssetWriteService, name)).parameters


def test_criticality_has_the_five_orchestrator_values_in_create_and_is_free_text_in_reads(schemas):
    five = {"very high", "high", "medium", "low", "very low"}
    assert set(schemas["AssetCreate"]["properties"]["criticality"]["enum"]) == five
    assert set(typing.get_args(I.AssetCreate.model_fields["criticality"].annotation)) == five
    with pytest.raises(ValidationError):
        I.AssetCreate(name="a", kind="app", criticality="none")
    assert asset().model_copy(update={"criticality": "something else"}).criticality == "something else"


def test_unavailable_reason_not_configured_is_accepted():
    assert I.UpstreamUnavailable("defectdojo", "not_configured").reason == "not_configured"


def test_dependency_severity_includes_unassigned_as_in_contract_1_2_2(schemas):
    enum = set(schemas["DependencyVulnerability"]["properties"]["vulnerability"]["properties"]["severity"]["enum"])
    assert "unassigned" in enum
    assert set(typing.get_args(I.DepSeverity)) == enum
    assert set(typing.get_args(I.DepVulnDetail.model_fields["severity"].annotation)) == enum
    assert "unassigned" not in typing.get_args(I.Severity)                       # findings keep five values
