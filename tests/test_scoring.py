import pytest

from aspm.scoring import (apply_guard, band_rank, band_tag, crit_mult, normalize_severity,
                          score_cve, score_noncve)


def final(score, sev):
    return band_tag(apply_guard(band_rank(score), sev))


def test_crit_multiplier_range():
    assert [round(crit_mult(w), 1) for w in (1, 2, 3, 4, 5)] == [0.7, 0.8, 0.9, 1.0, 1.1]
    assert crit_mult(99) == crit_mult(5) and crit_mult(0) == crit_mult(1)


def test_worked_examples_from_design():
    s = score_cve(9.8, 0.95, False, 4)                       # exploited-looking, high-criticality
    assert round(s, 1) == 94.3 and final(s, "critical") == "prio:p1"
    s = score_cve(9.8, 0.20, False, 4)                       # low exploit likelihood
    assert round(s, 1) == 39.2 and band_rank(s) == 4
    assert final(s, "critical") == "prio:p2"                  # guard: at most one band below Critical
    s = score_cve(7.5, 0.50, False, 3)
    assert round(s, 1) == 42.2 and final(s, "high") == "prio:p3"
    assert score_cve(2.0, 0.0, True, 1) == 100.0              # KEV always 100, any CVSS
    assert final(100.0, "low") == "prio:p1"                   # may rise freely
    s = score_noncve("medium", 5)
    assert round(s, 1) == 55.0 and final(s, "medium") == "prio:p3"


@pytest.mark.parametrize("score,rank", [(100, 1), (90, 1), (89.99, 2), (70, 2), (69.9, 3),
                                        (40, 3), (39.9, 4), (15, 4), (14.9, 5), (0, 5)])
def test_band_boundaries(score, rank):
    assert band_rank(score) == rank


def test_guard_never_lowers_by_more_than_one_band():
    assert apply_guard(5, "critical") == 2
    assert apply_guard(5, "high") == 3
    assert apply_guard(5, "medium") == 4
    assert apply_guard(5, "low") == 5 and apply_guard(5, "info") == 5
    assert apply_guard(1, "info") == 1                        # rising is always allowed


def test_noncve_scores_use_same_scale():
    assert final(score_noncve("critical", 5), "critical") == "prio:p1"      # 104.5 capped at 100
    assert score_noncve("critical", 5) == 100.0
    assert final(score_noncve("info", 1), "info") == "prio:p5"


def test_severity_normalisation():
    assert normalize_severity("Informational") == "info" and normalize_severity("HIGH") == "high"
    assert normalize_severity(None) == "info" and normalize_severity("weird") == "info"
