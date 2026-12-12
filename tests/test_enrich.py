import pytest
from typer.testing import CliRunner

import aspm.cli as cli
from aspm.assets import build_assets, write_assets_json
from aspm.config import load_settings
from aspm.enrich import Enricher, compute, desired_patch, finding_cves, is_open
from aspm.feeds import FeedError, Feeds, feed_ages, load_feeds, parse_epss, parse_kev, refresh_feeds
from aspm.state import connect
from conftest import TEST_CONFIG, PTYPES, ROOT, product
from fakes import FakeEnrichDojo, FakeSession, epss_gz, kev_json

E_URL, K_URL = "http://x/epss", "http://x/kev"
FEEDS = Feeds(
    epss={"CVE-2023-4911": (0.9, 0.99), "CVE-2023-0001": (0.001, 0.10)},
    kev={"CVE-2023-4911": {"date": "2023-10-05", "ransomware": True}})


def finding(fid, sev="High", cves=(), tags=(), test=1, **kw):
    f = {"id": fid, "severity": sev, "active": True, "duplicate": False, "false_p": False,
         "out_of_scope": False, "is_mitigated": False, "test": test, "tags": list(tags),
         "vulnerability_ids": [{"vulnerability_id": c} for c in cves], "cvssv3_score": None}
    f.update(kw)
    return f


# ------------------------------------------------------------------ pure logic
def test_cve_extraction_and_openness():
    f = finding(1, cves=["cve-2023-4911", "GHSA-xxxx", "CVE-2023-4911"])
    assert finding_cves(f) == ["CVE-2023-4911"]
    assert is_open(finding(1)) and not is_open(finding(1, duplicate=True))
    assert not is_open(finding(1, false_p=True)) and not is_open(finding(1, active=False))


def test_kev_finding_becomes_p1_with_kev_fields():
    d = compute(finding(1, "Medium", ["CVE-2023-4911"], cvssv3_score=3.0), 1, FEEDS)
    assert d["tag"] == "prio:p1" and d["kev"] and d["kev_date"] == "2023-10-05" and d["ransomware"]
    p = desired_patch(finding(1, "Medium", ["CVE-2023-4911"]), d)
    assert p["known_exploited"] is True and p["kev_date"] == "2023-10-05"
    assert p["epss_score"] == 0.9 and p["epss_percentile"] == 0.99 and p["tags"] == ["prio:p1"]


def test_unknown_cve_uses_floor_and_guard():
    d = compute(finding(1, "Critical", ["CVE-2099-0001"], cvssv3_score=9.8), 4, FEEDS)
    assert d["epss"] is None and d["tag"] == "prio:p2"            # 24.5 -> p4, guard lifts to p2
    p = desired_patch(finding(1, "Critical", ["CVE-2099-0001"]), d)
    assert "epss_score" not in p and p["tags"] == ["prio:p2"]


def test_non_cve_finding_only_gets_tag():
    d = compute(finding(1, "Medium"), 5, FEEDS)
    assert d["tag"] == "prio:p3" and not d["has_cve"]
    assert desired_patch(finding(1, "Medium"), d) == {"tags": ["prio:p3"]}


def test_multiple_cves_take_highest_score():
    d = compute(finding(1, "High", ["CVE-2023-0001", "CVE-2023-4911"]), 3, FEEDS)
    assert d["kev"] and d["tag"] == "prio:p1"


def test_patch_is_idempotent_and_preserves_tags():
    f = finding(1, "High", ["CVE-2023-0001"], tags=["debian", "os-pkgs", "prio:p5"],      # stale tag; correct one is p3 (guard)
                epss_score=0.001, epss_percentile=0.10, known_exploited=False)
    d = compute(f, 3, FEEDS)
    p = desired_patch(f, d)                                        # tag differs -> only tags
    assert d["tag"] == "prio:p3"
    assert set(p) == {"tags"} and p["tags"][:2] == ["debian", "os-pkgs"] and p["tags"][-1] == d["tag"]
    f.update(p)
    assert desired_patch(f, compute(f, 3, FEEDS)) == {}            # second pass: nothing to do


def test_stale_prio_tag_replaced():
    f = finding(1, "High", tags=["prio:p5", "x"])
    d = compute(f, 3, FEEDS)
    assert desired_patch(f, d)["tags"] == ["x", d["tag"]]


# ----------------------------------------------------------------- Dojo passes
def mk(findings):
    return FakeEnrichDojo(
        findings,
        engagements=[{"id": 10, "product": 1}, {"id": 11, "product": 2}],
        tests=[{"id": 1, "engagement": 10}, {"id": 2, "engagement": 11}, {"id": 3, "engagement": 99}])


def assets(manifests, settings):
    return build_assets([product(1, "crit-app", ["kind:app"], "", "very high"),
                         product(2, "low-app", ["kind:app"], "", "very low")], PTYPES, manifests, settings)


def test_run_all_uses_each_products_criticality(manifests, settings, tmp_path):
    dojo = mk([finding(1, "High", ["CVE-2023-0001"], test=1, cvssv3_score=7.5),
               finding(2, "High", ["CVE-2023-0001"], test=2, cvssv3_score=7.5),
               finding(3, "High", test=3),                       # unmanaged product
               finding(4, "High", ["CVE-2023-4911"], test=2, duplicate=True)])
    st = Enricher(dojo, FEEDS, connect(tmp_path / "s.db")).run_all(assets(manifests, settings))
    assert st.examined == 2 and st.skipped_unmanaged == 1 and st.changed == 2
    tags = {fid: b["tags"][-1] for fid, b in dojo.patches}
    # same finding, different asset criticality: 7.5/10*0.25+...: p3 vs p3 boundary check below
    assert set(tags) == {1, 2}
    d1 = compute(finding(1, "High", ["CVE-2023-0001"], cvssv3_score=7.5), 5, FEEDS)
    d2 = compute(finding(2, "High", ["CVE-2023-0001"], cvssv3_score=7.5), 1, FEEDS)
    assert d1["score"] > d2["score"]
    assert not any(fid == 4 for fid, _ in dojo.patches)           # duplicates untouched


def test_second_run_makes_zero_patches(manifests, settings, tmp_path):
    dojo = mk([finding(1, "High", ["CVE-2023-4911"], test=1), finding(2, "Low", test=2)])
    en = Enricher(dojo, FEEDS, connect(tmp_path / "s.db"))
    first = en.run_all(assets(manifests, settings))
    assert first.changed == 2 and first.kev == 1
    dojo.patches.clear()
    again = en.run_all(assets(manifests, settings))
    assert again.changed == 0 and dojo.patches == []


def test_dry_run_changes_nothing(manifests, settings, tmp_path):
    dojo = mk([finding(1, "High", ["CVE-2023-4911"], test=1)])
    conn = connect(tmp_path / "s.db")
    st = Enricher(dojo, FEEDS, conn).run_all(assets(manifests, settings), dry_run=True)
    assert st.changed == 1 and dojo.patches == [] and st.samples
    assert conn.execute("SELECT count(*) FROM enrich_state").fetchone()[0] == 0


def test_enrich_state_recorded(manifests, settings, tmp_path):
    dojo = mk([finding(1, "High", ["CVE-2023-4911"], test=1)])
    conn = connect(tmp_path / "s.db")
    Enricher(dojo, FEEDS, conn).run_all(assets(manifests, settings))
    r = conn.execute("SELECT * FROM enrich_state WHERE finding_id=1").fetchone()
    assert r["band"] == "p1" and r["kev"] == 1 and r["score"] == 100.0


def test_run_for_test_checks_test_id_client_side(tmp_path):
    dojo = mk([finding(1, "High", test=1), finding(2, "High", test=2)])
    st = Enricher(dojo, FEEDS, None).run_for_test(1, 3)           # fake ignores the filter
    assert st.examined == 1 and [fid for fid, _ in dojo.patches] == [1]


# ----------------------------------------------------------------------- feeds
def sessions(**kw):
    return FakeSession({E_URL: epss_gz([("CVE-2023-4911", 0.9, 0.99), ("CVE-2023-0001", 0.001, 0.1)]),
                        K_URL: kev_json([("CVE-2023-4911", "2023-10-05", "Known")])}, **kw)


def test_parse_feeds(tmp_path):
    p = tmp_path / "e.gz"; p.write_bytes(epss_gz([("cve-2023-1", 0.5, 0.7)]))
    assert parse_epss(p) == {"CVE-2023-1": (0.5, 0.7)}
    k = tmp_path / "k.json"; k.write_bytes(kev_json([("CVE-2023-4911", "2023-10-05", "Unknown")]))
    assert parse_kev(k)["CVE-2023-4911"] == {"date": "2023-10-05", "ransomware": False}


def test_refresh_and_load(settings, tmp_path):
    s = settings.model_copy(update={"root": tmp_path})
    conn = connect(s.state_db)
    msgs = refresh_feeds(s, conn, sessions(), min_epss=1, min_kev=1, urls=(E_URL, K_URL))
    assert all("refreshed" in m for m in msgs)
    f = load_feeds(s)
    assert f.epss["CVE-2023-4911"] == (0.9, 0.99) and f.kev["CVE-2023-4911"]["ransomware"]
    assert set(feed_ages(conn)) == {"epss", "kev"}


def test_failed_refresh_keeps_old_cache(settings, tmp_path):
    s = settings.model_copy(update={"root": tmp_path})
    conn = connect(s.state_db)
    refresh_feeds(s, conn, sessions(), min_epss=1, min_kev=1, urls=(E_URL, K_URL))
    msgs = refresh_feeds(s, conn, sessions(down=[K_URL]), min_epss=1, min_kev=1, urls=(E_URL, K_URL))
    assert any("kev: REFRESH FAILED" in m for m in msgs)
    assert "CVE-2023-4911" in load_feeds(s).kev                       # old copy still usable
    with pytest.raises(FeedError):                                    # both down -> error
        refresh_feeds(s, conn, sessions(down=[E_URL, K_URL]), min_epss=1, min_kev=1, urls=(E_URL, K_URL))


def test_truncated_feed_does_not_replace_cache(settings, tmp_path):
    s = settings.model_copy(update={"root": tmp_path})
    conn = connect(s.state_db)
    refresh_feeds(s, conn, sessions(), min_epss=1, min_kev=1, urls=(E_URL, K_URL))
    msgs = refresh_feeds(s, conn, sessions(), min_epss=50_000, min_kev=1, urls=(E_URL, K_URL))
    assert any("epss: REFRESH FAILED" in m and "expected" in m for m in msgs)
    assert len(load_feeds(s).epss) == 2


def test_load_without_cache_raises(settings, tmp_path):
    with pytest.raises(FeedError, match="cache missing"):
        load_feeds(settings.model_copy(update={"root": tmp_path}))


# ------------------------------------------------------------------------ CLI
def test_cli_explain_and_status(manifests, tmp_path):
    cfg = tmp_path / "config"; cfg.mkdir()
    (cfg / "aspm.yml").write_text((TEST_CONFIG).read_text())
    (tmp_path / "tools").symlink_to(ROOT / "tools-available")
    s = load_settings(cfg / "aspm.yml")
    refresh_feeds(s, connect(s.state_db), sessions(), min_epss=1, min_kev=1, urls=(E_URL, K_URL))
    r, base = CliRunner(), ["--config", str(cfg / "aspm.yml")]
    out = r.invoke(cli.app, base + ["enrich", "explain", "--severity", "critical", "--cvss", "9.8",
                                    "--weight", "4", "--cve", "CVE-2023-0001"])
    assert out.exit_code == 0 and "-> prio:p2" in out.output and "KEV=no" in out.output
    out = r.invoke(cli.app, base + ["enrich", "explain", "--severity", "low", "--cve", "CVE-2023-4911"])
    assert "KEV=yes" in out.output and "prio:p1" in out.output
    out = r.invoke(cli.app, base + ["enrich", "explain", "--severity", "medium", "--weight", "5"])
    assert "no CVE" in out.output and "prio:p3" in out.output
    out = r.invoke(cli.app, base + ["enrich", "status"])
    assert "epss" in out.output and "kev" in out.output
