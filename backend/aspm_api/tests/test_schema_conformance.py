"""What the API builds must match contracts/openapi.yaml, field for field (nullable fields present)."""
import pytest

from aspm.state import append_event
from aspm_api.contracts import read_contract_version
from aspm_api.sources import sources_meta
from aspm_api.orchestrator import runs as R
from aspm_api.orchestrator.reader import OrchestratorReader
from aspm_api.services.dashboard import build_summary
from aspm_api.services.registry import Services
from aspm_api.tests.conftest import add_request, add_run
from aspm_api.tests.factories import (FakeFindings, FakeHealth, FakeReader, NOW, UP, api_asset, entry, sample_component,
                                      sample_finding, sample_project, sample_scan, sample_vulnerability, three_assets)
from aspm_api.tests.conftest import CONTRACTS
from aspm_api.tests.openapi_check import assert_conforms, check_schema


# ------------------------------------------------------------------ the validator itself
def test_validator_catches_missing_nullable_extra_and_enum():
    ok = sample_scan()
    assert check_schema(ok, "Scan") == []
    missing = dict(ok); del missing["error"]                       # nullable but required: must be present
    assert any("error: required" in e for e in check_schema(missing, "Scan"))
    assert any("unexpected field" in e for e in check_schema({**ok, "extra": 1}, "Scan"))
    assert any("not one of" in e for e in check_schema({**ok, "status": "exploded"}, "Scan"))
    assert any("does not match" in e for e in check_schema({**ok, "id": "job-7"}, "Scan"))
    assert any("must end with Z" in e for e in check_schema({**ok, "started_at": "2026-12-01T10:00:00+00:00"}, "Scan"))
    assert any("null is not allowed" in e for e in check_schema({**ok, "asset_id": None}, "Scan"))


# ------------------------------------------------------------------ assets and schedule
def test_assets_match_the_contract():
    for a in three_assets():
        assert_conforms(a, "Asset")


def test_asset_with_authorization_errors_and_servers_matches():
    a = api_asset(authorization={"ref": "TA-2026-14", "expires": "2027-06-30"}, errors=["prod_url: bad"],
                  warnings=["w"], credential_ref="cred-1", tool_options={"zap": {"exclude": ["^/x"]}})
    assert_conforms(a, "Asset")
    assert a["authorization"] == {"ref": "TA-2026-14", "expires": "2027-06-30"} and a["status"] == "invalid"


def test_schedule_entries_match_the_contract():
    for e in (entry(), entry(decision="run", last=None, reason="never run"), entry(decision="skip", failures=2)):
        assert_conforms(e, "ScheduleEntry")


# ------------------------------------------------------------------ scans from a real state.db
def test_scans_from_state_db_match_the_contract(state_db):
    path, w = state_db
    add_run(w, status="running", finished=None, stage="importing")
    add_run(w, status="success", stage="enriching", dojo_test_id=31, findings_total=7)
    rid = add_run(w, status="failed", error="step 'scan' exited with code 2", stage="running")
    append_event(w, f"run-{rid}", "scan.failed", {"error_code": "STEP_FAILED", "error": "x"})
    add_run(w, status="timeout", error="time limit reached")
    req = add_request(w)
    add_run(w, status="success", trigger_kind="api", request_id=req)
    add_run(w, status="success", trigger_kind=None, env="preprod")
    with R.state_ro(path) as c:
        items, total = R.list_runs(c, limit=50)
    assert total == 6
    for s in items:
        assert_conforms(s, "Scan")


# ------------------------------------------------------------------ dashboard and info
def test_dashboard_summary_matches_in_every_degraded_state():
    full = Services(findings=FakeFindings(), health=FakeHealth())
    cases = [
        FakeReader(entries=[entry()]),
        FakeReader(cache_error="not built"),
        FakeReader(state_error="state.db missing"),
        FakeReader(),
    ]
    for reader in cases:
        for services in (full, Services(), Services(findings=FakeFindings(fail=True))):
            data, _, _ = build_summary(reader, services, NOW, UP)
            assert_conforms(data, "DashboardSummary")


def test_dashboard_findings_is_null_not_zeros_when_the_source_is_down():
    data, errs, _ = build_summary(FakeReader(), Services(findings=FakeFindings(fail=True)), NOW, UP)
    assert data["findings"] is None and errs["defectdojo"]
    assert_conforms(data, "DashboardSummary")


def test_meta_from_sources_matches():
    meta = {"request_id": "r-1", **sources_meta({"defectdojo": None, "state_db": "state.db missing"}), "aggregation": "per_origin"}
    assert_conforms(meta, "Meta")
    assert meta["partial"] is True and meta["sources"]["state_db"]["status"] == "unavailable"


def test_system_info_shape():
    info = {"api_version": "0.1.0", "contract_version": read_contract_version(CONTRACTS), "orchestrator_schema_version": 3,
            "timezone": "Africa/Lome", "features": {"scan_cancel": False, "findings_triage": False, "reports_send": False}}
    assert_conforms(info, "SystemInfo")
    assert_conforms({**info, "orchestrator_schema_version": None}, "SystemInfo")


# ------------------------------------------------------------------ WP4 sample objects honour the schema too
def test_dt_vulnerability_severity_unassigned_is_valid():
    v = sample_vulnerability()
    v["vulnerability"]["severity"] = "unassigned"
    assert_conforms(v, "DependencyVulnerability")


def test_sample_objects_for_wp4_ports_match():
    assert_conforms(sample_finding(), "Finding")
    assert_conforms(sample_project(), "DependencyProject")
    assert_conforms(sample_component(), "DependencyComponent")
    assert_conforms(sample_vulnerability(), "DependencyVulnerability")


def test_fake_reader_has_the_whole_public_surface_of_the_real_reader():
    public = lambda cls: {n for n in dir(cls) if not n.startswith("_")}
    assert public(OrchestratorReader) <= public(FakeReader), public(OrchestratorReader) - public(FakeReader)
