"""OrchestratorReader against real orchestrator objects (needs the `aspm` package and its dependencies)."""
import shutil
from datetime import datetime, timezone

import pytest

from aspm.assets import build_assets, write_assets_json
from aspm.config import load_settings
from aspm.manifests import load_manifests
from aspm_api.orchestrator.reader import AssetCacheUnavailable, OrchestratorReader
from aspm_api.tests.conftest import ORCH_TEST_CONFIG, PROJECT_ROOT, add_run

NOW = datetime(2026, 12, 2, 12, 0, tzinfo=timezone.utc)
PTYPES = {7: "Applications", 8: "Infrastructure"}
PROD_ONLY = "---aspm---\nprod_url: https://app.example.com\n---end---"
URL = "https://app.example.com"


def product(pid, name, tags, desc="", crit="high", ptype=7):
    return {"id": pid, "name": name, "tags": tags, "description": desc, "business_criticality": crit,
            "prod_type": ptype}


@pytest.fixture
def settings(tmp_path):
    s = load_settings(ORCH_TEST_CONFIG).model_copy(update={"root": tmp_path})
    (tmp_path / "tools").mkdir()
    for f in (PROJECT_ROOT / "tools-available").glob("*.yml"):
        shutil.copy(f, tmp_path / "tools" / f.name)
    return s


def write_cache(settings, *products):
    manifests, errors = load_manifests(settings.tools_dir)
    assert not errors, errors
    write_assets_json(settings.assets_file, build_assets(list(products), PTYPES, manifests, settings))


def reader(settings):
    return OrchestratorReader(settings, clock=lambda: NOW)


def writer(settings):
    from aspm.state import connect
    return connect(settings.state_db)


def billing(desc=PROD_ONLY, tags=("kind:app", "scan:nuclei")):
    return product(42, "billing-portal", list(tags), desc)


def test_no_asset_cache_is_a_clear_error(settings):
    with pytest.raises(AssetCacheUnavailable):
        reader(settings).assets()


def test_never_scanned_asset_is_due_now(settings):
    write_cache(settings, billing())
    writer(settings).close()
    items, info = reader(settings).assets()
    (a,) = items
    assert (a["id"], a["external_id"], a["status"]) == ("billing-portal", "42", "active")
    assert a["environments"] == ["production"] and a["criticality_weight"] == 4
    assert a["last_scan_at"] is None and a["next_scan_at"] == "2026-12-02T12:00:00Z"
    assert info["state_db"] is None and info["synced_at"]


def test_last_and_next_scan_after_a_success(settings):
    write_cache(settings, billing())
    w = writer(settings)
    add_run(w, finished="2026-12-01T00:00:00+00:00", target=URL)
    (a,), _ = reader(settings).assets()
    assert a["last_scan_at"] == "2026-12-01T00:00:00Z"
    assert a["next_scan_at"] == "2026-12-04T00:00:00Z"            # + nuclei cadence 3d


def test_schedule_entry_with_failures_and_cooldown(settings):
    write_cache(settings, billing())
    w = writer(settings)
    add_run(w, finished="2026-11-01T00:00:00+00:00", target=URL)
    for _ in range(2):
        add_run(w, status="failed", error="x", finished="2026-12-02T11:50:00+00:00", target=URL)
    (e,) = reader(settings).schedule(asset="billing-portal")
    assert e["decision"] == "wait" and e["reason"].startswith("retry cooldown")
    assert e["consecutive_failures"] == 2
    assert e["last_success_at"] == "2026-11-01T00:00:00Z" and e["next_due_at"] == "2026-11-04T00:00:00Z"
    assert (e["tool"], e["profile"], e["environment"], e["every"]) == ("nuclei", "passive", "production", "3d")


def test_schedule_filters(settings):
    write_cache(settings, billing(), product(7, "other", ["kind:app", "scan:nuclei"], PROD_ONLY.replace("app.", "o.")))
    writer(settings).close()
    r = reader(settings)
    assert len(r.schedule()) == 2
    assert [e["asset_id"] for e in r.schedule(asset="other")] == ["other"]
    assert r.schedule(tool="trivy") == [] and r.schedule(decision="skip") == []
    assert len(r.schedule(decision="run")) == 2


def test_missing_state_db_does_not_blank_the_assets_and_is_not_created(settings):
    write_cache(settings, billing())
    items, info = reader(settings).assets()
    (a,) = items
    assert a["last_scan_at"] is None and a["next_scan_at"] is None
    assert info["state_db"]                                        # the reason is reported
    assert not settings.state_db.exists()                          # the reader never creates it


def test_paused_and_invalid_assets_are_not_scheduled(settings):
    write_cache(settings,
                billing(tags=("kind:app", "scan:nuclei", "scan:off")),
                product(8, "broken", ["kind:app", "scan:nuclei"], "---aspm---\nprod_url: ftp://nope\n---end---"))
    writer(settings).close()
    items, _ = reader(settings).assets()
    by = {a["id"]: a for a in items}
    assert by["billing-portal"]["status"] == "paused" and by["billing-portal"]["schedule"] == []
    assert by["broken"]["status"] == "invalid" and by["broken"]["errors"]
    assert all(a["next_scan_at"] is None for a in items)


def test_authorization_is_in_the_asset_and_has_a_dedicated_accessor(settings):
    desc = PROD_ONLY.replace("---end---", "authorization:\n  ref: TA-2026-14\n  expires: 2027-06-30\n---end---")
    write_cache(settings, billing(desc))
    writer(settings).close()
    r = reader(settings)
    expected = {"ref": "TA-2026-14", "expires": "2027-06-30"}
    assert r.authorization("billing-portal") == expected               # WP5's accessor
    assert r.authorization("unknown") is None
    assert r.asset("billing-portal")[0]["authorization"] == expected    # and the Asset object (contract 1.1.1 item 2)


def test_asset_by_name(settings):
    write_cache(settings, billing())
    writer(settings).close()
    assert reader(settings).asset("billing-portal")[0]["id"] == "billing-portal"
    assert reader(settings).asset("nope") is None


def test_asset_cache_is_reread_when_the_file_changes(settings):
    write_cache(settings, billing())
    writer(settings).close()
    r = reader(settings)
    assert len(r.assets()[0]) == 1
    write_cache(settings, billing(), product(9, "second-app", ["kind:app"], ""))
    assert len(r.assets()[0]) == 2


def test_manifests_and_runs_passthrough(settings):
    write_cache(settings, billing())
    w = writer(settings)
    add_run(w, target=URL)
    r = reader(settings)
    assert "nuclei" in r.manifests()[0]
    items, total = r.runs(asset="billing-portal")
    assert total == 1 and items[0]["scanner"] == "nuclei"


def test_snapshot_gives_assets_and_entries_in_one_read(settings):
    write_cache(settings, billing())
    w = writer(settings)
    add_run(w, finished="2026-12-01T00:00:00+00:00", target=URL)
    snap = reader(settings).snapshot()
    assert snap["state_db"] is None and snap["synced_at"]
    assert [a["id"] for a in snap["assets"]] == ["billing-portal"]
    assert [e["asset_id"] for e in snap["entries"]] == ["billing-portal"]
    assert snap["assets"][0]["next_scan_at"] == snap["entries"][0]["next_due_at"] == "2026-12-04T00:00:00Z"


def test_snapshot_without_state_db_has_no_entries_and_says_why(settings):
    write_cache(settings, billing())
    snap = reader(settings).snapshot()
    assert snap["entries"] == [] and snap["state_db"]
    assert snap["assets"][0]["next_scan_at"] is None


def test_has_asset_and_cache_errors(settings):
    r = reader(settings)
    with pytest.raises(AssetCacheUnavailable):
        r.has_asset("billing-portal")
    write_cache(settings, billing())
    assert r.has_asset("billing-portal") and not r.has_asset("nope")


def test_scan_counts_health_and_schema_version(settings):
    write_cache(settings, billing())
    r = reader(settings)
    assert r.schema_version() is None and r.state_db_health()["status"] == "fail"
    w = writer(settings)
    add_run(w, finished="2026-12-01T00:00:00+00:00", target=URL)
    add_run(w, status="failed", error="x", finished="2026-12-02T00:00:00+00:00", target=URL)
    assert r.schema_version() == 3
    assert r.scan_counts(7) == {"completed": 1, "failed": 1, "running": 0}
    h = r.state_db_health()
    assert (h["id"], h["status"]) == ("state_db", "ok") and h["checked_at"] == "2026-12-02T12:00:00Z"
