from datetime import timedelta

import pytest

from aspm_api import errors
from aspm_api.contracts import load_error_registry
from aspm_api.errors import ApiError
from aspm_api.orchestrator.mapping import count_stale, every_seconds
from aspm_api.services.registry import Services
from aspm_api.services.dashboard import INTEGRATION_ORDER, build_summary
from aspm_api.tests.factories import (FakeFindings, FakeHealth, FakeReader, NOW, UP, api_asset, entry,
                                      three_assets)


@pytest.fixture(autouse=True)
def _registry(contracts_dir):
    errors.set_registry(load_error_registry(contracts_dir))


def test_everything_available():
    data, errs, aggregation = build_summary(FakeReader(entries=[entry()]),
                                            Services(findings=FakeFindings(), health=FakeHealth()), NOW)
    assert errs == {"defectdojo": None, "state_db": None}
    assert aggregation == "unique_cve_per_asset"
    assert data["findings"]["open_total"] == 7 and data["findings"]["known_exploited"] == 1
    assert "aggregation" not in data["findings"]                     # it goes to meta, not into data
    assert data["assets"] == {"total": 3, "active": 2, "paused": 1, "invalid": 0}
    assert data["scans_7d"] == {"completed": 4, "failed": 1, "running": 0}
    assert [i["id"] for i in data["integrations"]] == ["defectdojo", "docker", "state_db"]   # state_db added by us


def test_asset_status_counts_include_invalid():
    assets = three_assets() + [api_asset(name="broken", id=9, errors=["prod_url: bad"])]
    data, _, _ = build_summary(FakeReader(assets=assets), Services(), NOW, UP)
    assert data["assets"] == {"total": 4, "active": 2, "paused": 1, "invalid": 1}


def test_findings_service_missing_degrades_only_the_findings():
    data, errs, aggregation = build_summary(FakeReader(), Services(), NOW, UP)
    assert "findings service" in errs["defectdojo"] and errs["state_db"] is None
    assert aggregation is None
    assert data["findings"] is None and data["assets"]["total"] == 3                   # null, never zeros
    assert data["scans_7d"]["completed"] == 4


def test_findings_upstream_failure_degrades_only_the_findings():
    data, errs, aggregation = build_summary(FakeReader(), Services(findings=FakeFindings(fail=True)), NOW, UP)
    assert "defectdojo unavailable" in errs["defectdojo"] and aggregation is None
    assert data["findings"] is None and data["assets"]["total"] == 3


def test_other_errors_from_wp4_are_not_swallowed():
    class Broken(FakeFindings):
        def summary(self):
            raise ApiError("FORBIDDEN", "no")
    with pytest.raises(ApiError):
        build_summary(FakeReader(), Services(findings=Broken()), NOW, UP)


def test_state_db_down_keeps_assets_and_findings():
    data, errs, _ = build_summary(FakeReader(state_error="the orchestrator state database was not found",
                                             entries=[entry()]), Services(findings=FakeFindings()), NOW)
    assert "not found" in errs["state_db"] and errs["defectdojo"] is None
    assert data["scans_7d"] == {"completed": 0, "failed": 0, "running": 0}
    assert data["stale_coverage"] == 0
    assert data["assets"]["total"] == 3 and data["findings"]["open_total"] == 7
    assert [i for i in data["integrations"] if i["id"] == "state_db"][0]["status"] == "fail"


def test_asset_cache_down_keeps_findings_and_scans():
    data, errs, _ = build_summary(FakeReader(cache_error="the asset cache has not been created yet"),
                                  Services(findings=FakeFindings()), NOW)
    assert errs["defectdojo"].startswith("asset cache:") and errs["state_db"] is None
    assert data["assets"] == {"total": 0, "active": 0, "paused": 0, "invalid": 0}
    assert data["findings"]["open_total"] == 7 and data["scans_7d"]["completed"] == 4


def test_both_dojo_problems_are_reported_together():
    _, errs, _ = build_summary(FakeReader(cache_error="cache gone"), Services(), NOW, UP)
    assert "asset cache: cache gone" in errs["defectdojo"] and "findings service" in errs["defectdojo"]


def test_wp4_health_wins_and_order_is_stable():
    h = FakeHealth(ids=("state_db", "gvm", "defectdojo"))
    data, _, _ = build_summary(FakeReader(state_error="x"), Services(health=h), NOW, UP)
    ids = [i["id"] for i in data["integrations"]]
    assert ids == [i for i in INTEGRATION_ORDER if i in ids] == ["defectdojo", "gvm", "state_db"]
    assert [i for i in data["integrations"] if i["id"] == "state_db"][0]["status"] == "ok"   # WP4's value, not ours


# ------------------------------------------------------------------ stale coverage (daemon rule)
def test_stale_coverage_matches_the_daemon_rule():
    old = (NOW - timedelta(days=10)).strftime("%Y-%m-%dT%H:%M:%SZ")
    fresh = (NOW - timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    entries = [entry(last=old, every="3d"),                   # 10d > 2 x 3d: stale
               entry(last=fresh, every="3d"),                 # fine
               entry(last=old, every="3d", failures=3),       # failing, reported as failing not stale
               entry(last=old, every="3d", failures=2),       # still counted (alert needs 3)
               entry(last=None, decision="run", every="3d")]  # never ran: not stale
    assert count_stale(entries, NOW) == 2
    data, _, _ = build_summary(FakeReader(entries=entries), Services(), NOW, UP)
    assert data["stale_coverage"] == 2


def test_cadence_parsing():
    assert (every_seconds("30m"), every_seconds("12h"), every_seconds("3d")) == (1800, 43200, 259200)
    with pytest.raises(ValueError):
        every_seconds("weekly")


def test_without_the_upstream_error_classes_a_failure_is_not_hidden():
    from aspm_api.tests.factories import UpstreamUnavailable
    with pytest.raises(UpstreamUnavailable):
        build_summary(FakeReader(), Services(findings=FakeFindings(fail=True)), NOW)          # default: ()
