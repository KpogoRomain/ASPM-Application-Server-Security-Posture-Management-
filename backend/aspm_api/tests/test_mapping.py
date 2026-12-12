"""Asset and schedule mapping (duck-typed: no orchestrator dependencies needed)."""
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace as NS

from aspm_api.orchestrator.mapping import (asset_authorization, asset_status, next_scan_for_asset,
                                           to_api_asset, to_api_schedule_entry)

NOW = datetime(2026, 12, 2, 12, 0, tzinfo=timezone.utc)


def asset(**kw):
    base = dict(id=42, name="billing-portal", product_type="Applications", kind="app", criticality="high",
                criticality_weight=4, tags=["kind:app", "scan:nuclei"],
                targets={"prod_url": "https://app.example.com", "preprod_url": None, "repo": None,
                         "repo_ref": "main", "images": [], "servers": [], "hosts": [], "wazuh_agents": []},
                credential_ref=None, tool_options={}, authorization=None, errors=[], warnings=[],
                schedule=[NS(tool="nuclei", profile="passive", env="prod", target="prod_url", every="3d")])
    base.update(kw)
    return NS(**base)


def test_asset_basic_fields_and_ids():
    d = to_api_asset(asset(), last_scan_at=None, next_scan_at=None, synced_at="2026-12-05T10:00:00+00:00")
    assert (d["id"], d["external_id"], d["name"]) == ("billing-portal", "42", "billing-portal")
    assert (d["type"], d["kind"], d["status"]) == ("application", "app", "active")
    assert d["environments"] == ["production"]
    assert d["schedule"] == [{"tool": "nuclei", "profile": "passive", "environment": "production",
                              "target_field": "prod_url", "every": "3d"}]
    assert d["source"] == "defectdojo" and d["synced_at"] == "2026-12-05T10:00:00Z"
    assert d["last_scan_at"] is None and d["next_scan_at"] is None


def test_server_type_and_targets_are_complete():
    d = to_api_asset(asset(kind="server", targets={"hosts": ["192.0.2.10"]}),
                     last_scan_at=None, next_scan_at=None, synced_at=None)
    assert d["type"] == "server"
    assert set(d["targets"]) == {"prod_url", "preprod_url", "repo", "repo_ref", "images", "hosts", "servers", "wazuh_agents"}
    assert d["targets"]["hosts"] == ["192.0.2.10"] and d["targets"]["repo_ref"] == "main"
    assert d["synced_at"] is None


def test_status_invalid_beats_paused_beats_active():
    assert asset_status(asset()) == "active"
    assert asset_status(asset(tags=["scan:off"])) == "paused"
    assert asset_status(asset(errors=["prod_url: bad"], tags=["scan:off"])) == "invalid"


def test_no_credential_reference_leaks_and_tool_options_are_clean():
    d = to_api_asset(asset(credential_ref="dojo-cred-7",
                           tool_options={"zap": {"exclude": ["^/logout"], "api_key": "SECRET123"},
                                         "_cadence_override": {"nuclei": "1d"}}),
                     last_scan_at=None, next_scan_at=None, synced_at=None)
    assert d["has_credential"] is True
    blob = repr(d)
    assert "dojo-cred-7" not in blob and "SECRET123" not in blob and "credential_ref" not in d
    assert "_cadence_override" not in d["tool_options"]
    assert d["tool_options"]["zap"]["exclude"] == ["^/logout"]


def test_authorization_is_in_the_asset_and_readable_separately():
    a = asset(authorization={"ref": "TA-2026-14", "expires": "2027-06-30"})
    d = to_api_asset(a, last_scan_at=None, next_scan_at=None, synced_at=None)
    assert d["authorization"] == {"ref": "TA-2026-14", "expires": "2027-06-30"}
    assert asset_authorization(a) == {"ref": "TA-2026-14", "expires": "2027-06-30"}
    assert asset_authorization(asset()) is None
    assert to_api_asset(asset(), last_scan_at=None, next_scan_at=None, synced_at=None)["authorization"] is None


def decision(action, last_success=None, failures=0, reason="r"):
    job = NS(asset=NS(name="billing-portal"), tool="nuclei", profile="passive", target="https://app.example.com",
             env="prod", every="3d", every_s=3 * 86400)
    return NS(job=job, action=action, reason=reason,
              hist={"last_success": last_success, "consecutive_failures": failures})


def test_schedule_entry_after_a_success():
    last = NOW - timedelta(days=1)
    e = to_api_schedule_entry(decision("wait", last, reason="not due until x"), now=NOW)
    assert set(e) == {"asset_id", "tool", "profile", "environment", "target", "every", "last_success_at",
                      "next_due_at", "decision", "reason", "consecutive_failures"}
    assert e["environment"] == "production" and e["decision"] == "wait"
    assert e["last_success_at"] == "2026-12-01T12:00:00Z"
    assert e["next_due_at"] == "2026-12-04T12:00:00Z"


def test_schedule_entry_never_run_is_due_now_and_skip_has_no_next():
    never = to_api_schedule_entry(decision("run", None, reason="never run"), now=NOW)
    assert never["last_success_at"] is None and never["next_due_at"] == "2026-12-02T12:00:00Z"
    skip = to_api_schedule_entry(decision("skip", None, reason="runner not implemented"), now=NOW)
    assert skip["next_due_at"] is None


def test_schedule_entry_counts_failures():
    assert to_api_schedule_entry(decision("wait", None, failures=2), now=NOW)["consecutive_failures"] == 2


def test_next_scan_is_the_earliest_due_or_none():
    assert next_scan_for_asset([{"next_due_at": "2026-12-04T00:00:00Z"}, {"next_due_at": "2026-12-03T00:00:00Z"},
                                {"next_due_at": None}]) == "2026-12-03T00:00:00Z"
    assert next_scan_for_asset([{"next_due_at": None}]) is None
    assert next_scan_for_asset([]) is None
