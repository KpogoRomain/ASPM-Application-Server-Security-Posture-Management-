"""Priority scoring (decisions D10-D11). Pure functions, no I/O.

With a CVE:   KEV -> 100 (P1). Otherwise
              100 * (cvss/10) * (0.25 + 0.75*epss_percentile) * (0.6 + 0.1*weight)
Without CVE:  100 * severity_factor * (0.6 + 0.1*weight)
Bands: >=90 p1, 70-89 p2, 40-69 p3, 15-39 p4, <15 p5.
Guard: a finding may fall at most ONE band below its tool severity.
"""
from __future__ import annotations

SEVERITY_RANK = {"critical": 1, "high": 2, "medium": 3, "low": 4, "info": 5}
SEVERITY_CVSS = {"critical": 9.5, "high": 8.0, "medium": 5.5, "low": 2.5, "info": 0.0}
SEVERITY_FACTOR = {"critical": 0.95, "high": 0.75, "medium": 0.50, "low": 0.20, "info": 0.05}
BANDS = [(90, 1), (70, 2), (40, 3), (15, 4), (0, 5)]
SEVERITY_FOR_RANK = {1: "Critical", 2: "High", 3: "Medium", 4: "Low", 5: "Info"}     # DefectDojo spelling, written to the finding
ORIG_SEVERITY_PREFIX = "sev0:"                                                          # tag that remembers the scanner's own severity


def normalize_severity(value: str | None) -> str:
    v = (value or "info").strip().lower()
    return "info" if v in ("informational", "info", "none", "") else v if v in SEVERITY_RANK else "info"


def crit_mult(weight: int) -> float:
    return 0.6 + 0.1 * max(1, min(5, int(weight)))


def score_cve(cvss: float, epss_percentile: float, kev: bool, weight: int) -> float:
    if kev:
        return 100.0
    exploit = 0.25 + 0.75 * max(0.0, min(1.0, epss_percentile))
    return min(100.0, 100.0 * (cvss / 10.0) * exploit * crit_mult(weight))


def score_noncve(severity: str, weight: int) -> float:
    return min(100.0, 100.0 * SEVERITY_FACTOR[normalize_severity(severity)] * crit_mult(weight))


def band_rank(score: float) -> int:
    for threshold, rank in BANDS:
        if score >= threshold:
            return rank
    return 5


def apply_guard(rank: int, original_severity: str) -> int:
    """Never more than one band below the tool's own severity (p1 = best rank number 1)."""
    worst_allowed = min(5, SEVERITY_RANK[normalize_severity(original_severity)] + 1)
    return min(rank, worst_allowed)


def band_tag(rank: int) -> str:
    return f"prio:p{rank}"


def severity_for_rank(rank: int) -> str:
    """P1..P5 -> Critical, High, Medium, Low, Info (severity follows priority)."""
    return SEVERITY_FOR_RANK[max(1, min(5, int(rank)))]


def tag_rank(tags) -> int | None:
    for t in tags or []:
        t = str(t).strip().lower()
        if t.startswith("prio:p") and t[6:].isdigit() and 1 <= int(t[6:]) <= 5:
            return int(t[6:])
    return None


def original_severity(current: str | None, tags) -> str:
    """The SCANNER's severity, even after we have overwritten the finding's severity with the priority-derived one.

    Scoring needs it (CVSS fallback, severity factor, one-band guard); reading the overwritten value would make the priority
    drift one band lower on every run. We stored it as a `sev0:<level>` tag. It is trusted only while the finding still carries
    exactly the severity WE wrote (the one that matches its prio tag). Otherwise the scanner or a person changed it (for example
    a reimport reset it) and the current value is the new truth."""
    cur = normalize_severity(current)
    saved = next((str(t)[len(ORIG_SEVERITY_PREFIX):].strip().lower() for t in (tags or []) if str(t).lower().startswith(ORIG_SEVERITY_PREFIX)), None)
    rank = tag_rank(tags)
    if saved and rank is not None and normalize_severity(saved) == saved and saved in SEVERITY_RANK \
            and normalize_severity(severity_for_rank(rank)) == cur:
        return saved
    return cur
