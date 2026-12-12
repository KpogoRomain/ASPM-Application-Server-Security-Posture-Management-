import json

import pytest

from aspm_api import errors
from aspm_api.contracts import ContractError, load_error_registry, load_permission_registry
from aspm_api.errors import ApiError, upstream_unavailable


def test_error_registry_matches_the_contract_file(contracts_dir):
    reg = load_error_registry(contracts_dir)
    raw = json.loads((contracts_dir / "errors.json").read_text())
    assert reg.http_by_code == {e["code"]: e["http"] for e in raw["api_errors"]}
    assert reg.http("FEATURE_DISABLED") == 501 and reg.http("SCAN_POLICY_VIOLATION") == 422
    assert {"REJECTED", "EXPIRED"} <= reg.scan_error_codes          # contract 1.1.0


def test_unknown_error_code_is_refused(contracts_dir):
    errors.set_registry(load_error_registry(contracts_dir))
    with pytest.raises(ContractError):
        ApiError("MADE_UP_CODE", "nope")


def test_api_error_takes_status_from_the_contract(contracts_dir):
    errors.set_registry(load_error_registry(contracts_dir))
    e = ApiError("CONFLICT", "already pending", details=[{"field": "target", "reason": "duplicate"}])
    assert (e.status, e.code, e.details[0]["field"]) == (409, "CONFLICT", "target")
    u = upstream_unavailable("defectdojo", "unreachable")
    assert (u.status, u.details) == (502, [{"source": "defectdojo"}])


def test_permission_registry_matches_the_contract_file(contracts_dir):
    reg = load_permission_registry(contracts_dir)
    assert "dashboard.read" in reg.active_ids and "scans.cancel" not in reg.active_ids
    assert reg.status_by_id["scans.cancel"] == "reserved" and reg.status_by_id["findings.triage"] == "reserved"
    assert reg.require_known("assets.read") == "assets.read"
    with pytest.raises(ContractError):
        reg.require_known("assets.destroy")


def test_missing_or_broken_contract_files_stop_start_up(tmp_path):
    with pytest.raises(ContractError):
        load_error_registry(tmp_path)
    (tmp_path / "errors.json").write_text("{not json")
    with pytest.raises(ContractError):
        load_error_registry(tmp_path)
    (tmp_path / "errors.json").write_text(json.dumps({"api_errors": [{"nope": 1}]}))
    with pytest.raises(ContractError):
        load_error_registry(tmp_path)
