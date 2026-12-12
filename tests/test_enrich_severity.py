"""Severity follows priority (P1 Critical ... P5 Info) without drifting, and the scanner's severity is never lost."""
import itertools
from types import SimpleNamespace

from aspm.enrich import Enricher, compute, desired_patch, sync_severity_enabled
from aspm.feeds import Feeds
from aspm.scoring import SEVERITY_FOR_RANK, normalize_severity, original_severity, severity_for_rank
from fakes import FakeEnrichDojo

KEV = {"CVE-2023-4911": {"date": "2023-10-05", "ransomware": True}}
EPSS = {"CVE-2023-0001": (0.001, 0.10), "CVE-2023-4911": (0.9, 0.99)}
FEEDS = Feeds(epss=EPSS, kev=KEV)
NO_KEV = Feeds(epss=EPSS, kev={})


def finding(fid, sev="High", cves=(), tags=(), test=1, **kw):
    f = {"id": fid, "severity": sev, "active": True, "duplicate": False, "false_p": False, "out_of_scope": False,
         "is_mitigated": False, "test": test, "tags": list(tags), "cvssv3_score": None,
         "vulnerability_ids": [{"vulnerability_id": c} for c in cves]}
    f.update(kw)
    return f


def run(dojo, feeds=FEEDS, weight=3, sync=True, dry_run=False):
    return Enricher(dojo, feeds, None, sync_severity=sync).run_for_test(1, weight, dry_run=dry_run)


def prio_rank(f):
    return next(int(t[6:]) for t in f["tags"] if t.startswith("prio:p"))


def sev0(f):
    return [t for t in f["tags"] if t.startswith("sev0:")]


def test_priority_maps_to_severity():
    assert [severity_for_rank(r) for r in (1, 2, 3, 4, 5)] == ["Critical", "High", "Medium", "Low", "Info"]
    assert severity_for_rank(0) == "Critical" and severity_for_rank(9) == "Info"          # clamped, never an error


def test_original_severity_rules():
    assert original_severity("High", []) == "high"                                         # first run: the scanner's value
    assert original_severity("High", ["prio:p2", "sev0:critical"]) == "critical"           # still the value WE wrote (P2 = High)
    assert original_severity("Low", ["prio:p2", "sev0:critical"]) == "low"                 # scanner/person changed it: new truth
    assert original_severity("Critical", ["prio:p2", "sev0:critical"]) == "critical"       # reimport reset it
    assert original_severity("High", ["sev0:critical"]) == "high"                          # no prio tag: cannot trust the memo
    assert original_severity("High", ["prio:p2", "sev0:bogus"]) == "high"                  # garbage memo ignored
    assert original_severity("Informational", ["prio:p5", "sev0:low"]) == "low"            # Info/Informational spelling
    assert original_severity(None, None) == "info"


def test_critical_with_low_exploit_likelihood_shows_as_high_and_stays():
    dojo = FakeEnrichDojo([finding(1, "Critical", ["CVE-2023-0001"], cvssv3_score=9.8)])
    stats = [run(dojo, weight=4) for _ in range(5)]
    f = dojo.findings[1]
    assert prio_rank(f) == 2 and f["severity"] == "High" and sev0(f) == ["sev0:critical"]
    assert [s.changed for s in stats] == [1, 0, 0, 0, 0], "must not drift one band lower on every run"
    assert stats[0].severity_changed == 1 and len(dojo.patches) == 1


def test_kev_promotes_medium_to_critical_and_losing_kev_restores_it():
    dojo = FakeEnrichDojo([finding(1, "Medium", ["CVE-2023-4911"], cvssv3_score=3.0)])
    run(dojo)
    f = dojo.findings[1]
    assert f["severity"] == "Critical" and prio_rank(f) == 1 and sev0(f) == ["sev0:medium"]
    run(dojo, feeds=NO_KEV)                                                                # removed from the KEV list
    f = dojo.findings[1]
    expected = compute(finding(1, "Medium", ["CVE-2023-4911"], cvssv3_score=3.0), 3, NO_KEV)    # what the scanner's Medium alone yields
    assert f["tags"][-1] == expected["tag"] == "prio:p4" and f["severity"] == "Low" and sev0(f) == ["sev0:medium"]   # scored from MEDIUM, not from the Critical we wrote


def test_reimport_that_resets_severity_is_corrected_without_losing_the_original():
    dojo = FakeEnrichDojo([finding(1, "Critical", ["CVE-2023-0001"], cvssv3_score=9.8)])
    run(dojo, weight=4)
    dojo.findings[1]["severity"] = "Critical"                                              # a reimport put the scanner's value back
    st = run(dojo, weight=4)
    f = dojo.findings[1]
    assert f["severity"] == "High" and sev0(f) == ["sev0:critical"] and prio_rank(f) == 2 and st.severity_changed == 1
    assert run(dojo, weight=4).changed == 0


def test_a_scanner_side_change_becomes_the_new_original():
    dojo = FakeEnrichDojo([finding(1, "Critical", ["CVE-2023-0001"], cvssv3_score=9.8)])
    run(dojo, weight=4)
    dojo.findings[1]["severity"] = "Low"                                                   # not what we wrote: someone/something changed it
    run(dojo, weight=4)
    f = dojo.findings[1]
    assert sev0(f) == ["sev0:low"] and f["severity"] == severity_for_rank(prio_rank(f))


def test_switch_off_keeps_the_old_behaviour_and_does_not_corrupt_scores():
    f = finding(1, "Medium", tags=["x"])
    assert desired_patch(f, compute(f, 3, FEEDS)) == {"tags": ["x", "prio:p3"]}            # default: exactly as before
    g = finding(1, "High", ["CVE-2023-0001"], tags=["prio:p2", "sev0:critical"], cvssv3_score=9.8,
                epss_score=0.001, epss_percentile=0.10, known_exploited=False)
    assert desired_patch(g, compute(g, 4, FEEDS), sync_severity=False) == {}               # nothing to do; the leftover memo is harmless
    assert compute(g, 4, FEEDS)["severity"] == "critical"                                   # still scored from the scanner's value


def test_other_tags_preserved_and_single_memo():
    dojo = FakeEnrichDojo([finding(1, "High", tags=["debian", "sev0:low", "sev0:medium", "prio:p5", "os-pkgs"])])
    run(dojo)
    t = dojo.findings[1]["tags"]
    assert t[:2] == ["debian", "os-pkgs"] and t[-1].startswith("prio:p") and len([x for x in t if x.startswith("sev0:")]) == 1


def test_dry_run_reports_but_changes_nothing():
    dojo = FakeEnrichDojo([finding(1, "Critical", ["CVE-2023-0001"], cvssv3_score=9.8)])
    st = run(dojo, weight=4, dry_run=True)
    assert dojo.patches == [] and st.severity_changed == 1 and any("critical->high" in s for s in st.samples)
    assert "severity updated on 1" in st.summary()


def test_closed_findings_are_left_alone():
    dojo = FakeEnrichDojo([finding(1, "Critical", duplicate=True), finding(2, "Critical", false_p=True), finding(3, "Critical", active=False)])
    assert run(dojo).examined == 0 and dojo.patches == []


def test_switch_defaults_to_on():
    assert sync_severity_enabled(SimpleNamespace(enrichment={"run_at": "06:00"})) is True
    assert sync_severity_enabled(SimpleNamespace(enrichment={"sync_severity": False})) is False
    assert sync_severity_enabled(SimpleNamespace()) is True


def test_invariant_severity_always_matches_priority_and_is_stable():
    """Every combination: after one run severity == mapping(prio tag), and runs 2 and 3 change nothing."""
    combos = itertools.product(("Critical", "High", "Medium", "Low", "Info"), (None, ["CVE-2023-0001"], ["CVE-2023-4911"], ["CVE-2099-1"]),
                               (None, 2.0, 9.8), (1, 3, 5))
    for n, (sev, cves, cvss, w) in enumerate(combos, 1):
        dojo = FakeEnrichDojo([finding(n, sev, cves or (), cvssv3_score=cvss)])
        st = [Enricher(dojo, FEEDS, None, sync_severity=True).run_for_test(1, w) for _ in range(3)]
        f = dojo.findings[n]
        assert normalize_severity(f["severity"]) == normalize_severity(SEVERITY_FOR_RANK[prio_rank(f)]), (sev, cves, cvss, w, f)
        assert (st[1].changed, st[2].changed) == (0, 0), (sev, cves, cvss, w)
        assert sev0(f) == [f"sev0:{normalize_severity(sev)}"]                              # the scanner's value is never lost
        assert prio_rank(f) <= {"Critical": 2, "High": 3, "Medium": 4, "Low": 5, "Info": 5}[sev]      # the one-band guard still holds
