"""The command allowlist (CONTRACTS-001 section 9): exactly these commands, typed parameters, fixed arguments."""
import json
from datetime import date

import pytest

from aspm_api import errors
from aspm_api.commands.registry import (REGISTRY, REGISTRY_LIST, group_members, runs_without_write_token,
                                        uses_write_token, validate_params)
from aspm_api.contracts import load_error_registry, load_permission_registry
from aspm_api.errors import ApiError
from aspm_api.tests.openapi_check import assert_conforms

TODAY = date(2026, 12, 7)
SECTION_9_IDS = ["doctor.run", "assets.validate", "tools.validate", "schedule.due", "enrich.status", "enrich.explain",
                 "enrich.refresh", "enrich.run", "notify.test", "config.show", "report.generate", "cleanup.dry_run"]


@pytest.fixture(autouse=True)
def _registry(contracts_dir):
    errors.set_registry(load_error_registry(contracts_dir))


def bad(spec_id, params):
    with pytest.raises(ApiError) as e:
        validate_params(REGISTRY[spec_id], params, TODAY)
    assert e.value.code == "VALIDATION_ERROR" and e.value.status == 422
    return e.value.details


def test_the_twelve_commands_of_section_9_in_order_plus_assets_sync():
    ids = [c.id for c in REGISTRY_LIST]
    assert [i for i in ids if i != "assets.sync"] == SECTION_9_IDS
    assert ids.index("assets.sync") == 2 and len(ids) == 13                 # POST /assets/sync runs as a command


def test_definitions_match_the_contract_schema(contracts_dir):
    perms = load_permission_registry(contracts_dir)
    for c in REGISTRY_LIST:
        d = c.to_definition()
        assert_conforms(d, "CommandDefinition")
        assert d["permission"] in perms.active_ids, c.id
        for p in d["parameters"]:
            assert ("values" in p) == (p["type"] == "enum")           # `values` only for enums, never null
        assert d["available"] is True and d["unavailable_reason"] is None


def test_single_flight_and_groups():
    assert [c.id for c in REGISTRY_LIST if c.single_flight] == ["assets.sync", "enrich.refresh", "enrich.run",
                                                                "report.generate"]
    assert group_members(REGISTRY["assets.sync"]) == ["assets.sync"]
    assert group_members(REGISTRY["enrich.run"]) == ["enrich.refresh", "enrich.run"]      # one lock for both
    assert group_members(REGISTRY["report.generate"]) == ["report.generate"]
    assert group_members(REGISTRY["doctor.run"]) == []


def test_permissions_of_the_entries():
    want = {"doctor.run": "integrations.read", "assets.validate": "assets.read", "assets.sync": "assets.manage", "tools.validate": "integrations.read",
            "schedule.due": "schedules.read", "enrich.status": "commands.read", "enrich.explain": "commands.read",
            "enrich.refresh": "commands.execute", "enrich.run": "commands.execute", "notify.test": "commands.execute",
            "config.show": "settings.read", "report.generate": "reports.generate", "cleanup.dry_run": "commands.execute"}
    assert {c.id: c.permission for c in REGISTRY_LIST} == want


# ------------------------------------------------------------------ arguments are fixed
def test_argv_per_command():
    a = lambda cid, **p: REGISTRY[cid].argv(validate_params(REGISTRY[cid], p, TODAY))
    assert a("doctor.run") == ["doctor"] and a("assets.validate") == ["assets", "validate"]
    assert a("assets.sync") == ["assets", "sync"]
    assert a("tools.validate") == ["tools", "validate"] and a("config.show") == ["config", "show"]
    assert a("schedule.due") == ["schedule", "due"] and a("schedule.due", only_due=True) == ["schedule", "due", "--only-due"]
    assert a("enrich.status") == ["enrich", "status"] and a("enrich.refresh") == ["enrich", "refresh"]
    assert a("notify.test") == ["notify", "test"] and a("cleanup.dry_run") == ["cleanup", "--dry-run"]
    assert a("enrich.run") == ["enrich", "run"]
    assert a("enrich.run", dry_run=True, refresh=False) == ["enrich", "run", "--dry-run", "--no-refresh"]
    assert a("enrich.run", refresh=True) == ["enrich", "run", "--refresh"]
    assert a("enrich.explain", severity="high") == ["enrich", "explain", "--severity", "high"]
    assert a("enrich.explain", severity="critical", weight=5, cve="cve-2026-0001", cvss="9.8") == [
        "enrich", "explain", "--severity", "critical", "--weight", "5", "--cve", "CVE-2026-0001", "--cvss", "9.8"]


def test_report_generate_never_sends_and_never_writes_elsewhere():
    spec = REGISTRY["report.generate"]
    full = validate_params(spec, {"period": "90d", "lang": "both", "as_of": "2026-12-01", "sample": True,
                                  "html_only": True}, TODAY)
    argv = spec.argv(full)
    assert argv == ["report", "generate", "--period", "90d", "--lang", "both", "--as-of", "2026-12-01", "--sample",
                    "--html-only"]
    assert "--send" not in argv and "--out" not in argv
    assert spec.argv({}) == ["report", "generate"]
    for forbidden in ("send", "out", "to", "output", "path"):
        assert any(d["reason"] == "unknown parameter" for d in bad("report.generate", {forbidden: "x"}))


def test_no_command_can_start_a_scan_or_a_forbidden_verb():
    every_param = {"only_due": True, "severity": "low", "weight": 1, "cve": "CVE-2026-0001", "cvss": "1",
                   "dry_run": True, "refresh": True, "period": "month", "lang": "en", "as_of": "2026-01-01",
                   "sample": True, "html_only": True}
    for spec in REGISTRY_LIST:
        params = validate_params(spec, {k: v for k, v in every_param.items() if k in {p.name for p in spec.params}}, TODAY)
        argv = spec.argv(params)
        assert argv[0] not in ("run", "daemon", "sbom", "bootstrap", "catalog", "pin", "setup")
        for banned in ("--force", "--ask-token", "--send", "--out", "--yes", "--no-dry-run"):
            assert banned not in argv, (spec.id, banned)
        assert all(isinstance(x, str) and x for x in argv)


# ------------------------------------------------------------------ validation
def test_unknown_missing_and_null_parameters():
    assert bad("doctor.run", {"verbose": True})[0] == {"field": "parameters.verbose", "reason": "unknown parameter"}
    assert {"field": "parameters.severity", "reason": "required"} in bad("enrich.explain", {})
    assert validate_params(REGISTRY["enrich.explain"], {"severity": "low"}, TODAY) == {"severity": "low"}   # absent is fine
    assert validate_params(REGISTRY["doctor.run"], None, TODAY) == {}
    with pytest.raises(ApiError):
        validate_params(REGISTRY["doctor.run"], ["not", "an", "object"], TODAY)


@pytest.mark.parametrize("params", [{"only_due": "true"}, {"only_due": 1}, {"only_due": "yes"}])
def test_booleans_must_be_real_booleans(params):
    assert bad("schedule.due", params)[0]["reason"] == "must be true or false"


@pytest.mark.parametrize("weight", [0, 6, -1, 3.0, "3", True])
def test_weight_is_an_integer_from_1_to_5(weight):
    bad("enrich.explain", {"severity": "low", "weight": weight})


def test_enums_are_exact():
    bad("enrich.explain", {"severity": "HIGH"})
    bad("enrich.explain", {"severity": "urgent"})
    bad("report.generate", {"period": "year"})
    bad("report.generate", {"lang": "de"})
    assert validate_params(REGISTRY["report.generate"], {"lang": "both"}, TODAY) == {"lang": "both"}


@pytest.mark.parametrize("cve", ["CVE-26-1", "CVE-2026-12", "cve 2026 1234", "CVE-2026-1234; rm -rf /", "../etc", "-x"])
def test_cve_is_strict(cve):
    bad("enrich.explain", {"severity": "low", "cve": cve})


@pytest.mark.parametrize("cvss", ["11", "10.1", "-1", "abc", "9,8", "9.8; ls", ""])
def test_cvss_is_a_number_from_0_to_10(cvss):
    bad("enrich.explain", {"severity": "low", "cvss": cvss})


def test_cvss_boundaries():
    for ok in ("0", "10", "7.5", "10.0"):
        assert validate_params(REGISTRY["enrich.explain"], {"severity": "low", "cvss": ok}, TODAY)["cvss"] == ok


@pytest.mark.parametrize("as_of", ["2026-12-08", "2027-01-01", "2026-13-01", "2026-02-30", "yesterday", "26-12-01",
                                   "2026-12-01T00:00:00", "../2026-12-01"])
def test_as_of_is_a_real_date_not_in_the_future(as_of):
    bad("report.generate", {"as_of": as_of})


def test_as_of_today_and_past_are_accepted():
    for ok in ("2026-12-07", "2026-01-01"):
        assert validate_params(REGISTRY["report.generate"], {"as_of": ok}, TODAY)["as_of"] == ok


def test_problems_never_echo_the_value():
    details = bad("enrich.explain", {"severity": "TOKEN=sk_live_abcdef123456", "cve": "hunter2-secret"})
    assert "sk_live" not in json.dumps(details) and "hunter2" not in json.dumps(details)


def test_free_text_strings_do_not_exist():
    for spec in REGISTRY_LIST:
        for p in spec.params:
            if p.type == "string":
                assert p.name in ("cve", "cvss", "as_of"), (spec.id, p.name)       # each string has a dedicated rule


def test_only_enrich_run_writes_to_defectdojo_and_only_cleanup_needs_docker():
    assert [c.id for c in REGISTRY_LIST if c.needs_dojo_write] == ["enrich.run"]
    assert [c.id for c in REGISTRY_LIST if c.needs_docker] == ["cleanup.dry_run"]


def test_the_write_token_is_decided_per_execution_from_the_parameters():
    run = REGISTRY["enrich.run"]
    assert uses_write_token(run, {}) is True                                  # a real run writes
    assert uses_write_token(run, {"dry_run": False}) is True
    assert uses_write_token(run, {"dry_run": True}) is False                  # a dry run does not
    assert uses_write_token(run, {"dry_run": True, "refresh": False}) is False
    assert runs_without_write_token(run) is True                              # so it is listed as available without the token
    for spec in REGISTRY_LIST:
        if spec.id != "enrich.run":
            assert uses_write_token(spec, {"dry_run": False}) is False, spec.id


def test_definitions_carry_available_and_the_reason_and_conform():
    spec = REGISTRY["cleanup.dry_run"]
    d = spec.to_definition("Docker is not reachable from this process")
    assert d["available"] is False and d["unavailable_reason"] == "Docker is not reachable from this process"
    assert d["description"] == spec.description                            # no more "Unavailable: ..." text
    assert_conforms(d, "CommandDefinition")
    ok = spec.to_definition()
    assert ok["available"] is True and ok["unavailable_reason"] is None
    assert_conforms(ok, "CommandDefinition")


@pytest.mark.parametrize("spec_id,name", [("schedule.due", "only_due"), ("enrich.run", "dry_run"), ("enrich.run", "refresh"),
                                          ("enrich.explain", "weight"), ("enrich.explain", "cve"), ("enrich.explain", "cvss"),
                                          ("report.generate", "period"), ("report.generate", "lang"),
                                          ("report.generate", "as_of"), ("report.generate", "sample"),
                                          ("report.generate", "html_only")])
def test_an_explicit_null_is_a_wrong_value_not_an_absent_one(spec_id, name):
    details = bad(spec_id, {name: None, **({"severity": "low"} if spec_id == "enrich.explain" else {})})
    assert {"field": f"parameters.{name}"} == {"field": details[0]["field"]} and details[0]["reason"] != "required"


def test_a_null_for_a_required_parameter_is_still_a_validation_error():
    d = bad("enrich.explain", {"severity": None})
    assert d[0]["field"] == "parameters.severity" and d[0]["reason"].startswith("must be one of")


def test_a_null_never_turns_into_a_default_or_a_flag():
    # the WRONG value must never reach the argument builder, so no flag can be switched on or off by a null
    for spec_id, params in (("schedule.due", {"only_due": None}), ("enrich.run", {"dry_run": None, "refresh": None})):
        with pytest.raises(ApiError):
            validate_params(REGISTRY[spec_id], params, TODAY)
