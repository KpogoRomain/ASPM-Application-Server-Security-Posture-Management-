"""Enrichment: EPSS + KEV + priority score, written back to DefectDojo findings.

Idempotent: a finding is PATCHed only when its desired state differs from what
Dojo already holds. Existing tags are preserved; only 'prio:*' tags are managed.
"""
from __future__ import annotations

import hashlib
import re
from collections import Counter
from dataclasses import dataclass, field
from typing import Any, Iterable, Optional

from .dojo import DojoClient, DojoError
from .feeds import Feeds
from .models import Asset
from .scoring import (ORIG_SEVERITY_PREFIX, SEVERITY_CVSS, apply_guard, band_rank, band_tag, normalize_severity, original_severity, severity_for_rank,
                      score_cve, score_noncve)
from .state import upsert_enrich_state

CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.I)


@dataclass
class EnrichStats:
    examined: int = 0
    changed: int = 0
    patch_errors: int = 0
    kev: int = 0
    no_cve: int = 0
    skipped_unmanaged: int = 0
    severity_changed: int = 0
    bands: Counter = field(default_factory=Counter)
    samples: list[str] = field(default_factory=list)

    def summary(self) -> str:
        b = ", ".join(f"{k}={v}" for k, v in sorted(self.bands.items())) or "none"
        return (f"{self.examined} finding(s) examined, {self.changed} updated, "
                f"{self.kev} in KEV, {self.no_cve} without CVE; bands: {b}"
                + (f"; severity updated on {self.severity_changed}" if self.severity_changed else "")
                + (f"; {self.patch_errors} PATCH error(s)" if self.patch_errors else "")
                + (f"; {self.skipped_unmanaged} skipped (product not in assets.json)"
                   if self.skipped_unmanaged else ""))


def sync_severity_enabled(settings) -> bool:
    """`enrichment: {sync_severity: true|false}` in aspm.yml. Default true: severity follows the prio:p* tag."""
    return bool((getattr(settings, "enrichment", None) or {}).get("sync_severity", True))


def finding_cves(f: dict) -> list[str]:
    ids = []
    for v in f.get("vulnerability_ids") or []:
        val = v.get("vulnerability_id") if isinstance(v, dict) else v
        if val and CVE_RE.match(str(val).strip()):
            ids.append(str(val).strip().upper())
    return sorted(set(ids))


def is_open(f: dict) -> bool:
    return bool(f.get("active")) and not (f.get("duplicate") or f.get("false_p")
                                          or f.get("out_of_scope") or f.get("is_mitigated"))


def compute(f: dict, weight: int, feeds: Feeds) -> dict[str, Any]:
    """Pure: scoring decision for one finding (no Dojo access)."""
    sev = original_severity(f.get("severity"), f.get("tags"))      # the scanner's severity, not one we overwrote earlier
    cvss = f.get("cvssv3_score")
    cvss = float(cvss) if cvss not in (None, "") else SEVERITY_CVSS[sev]
    cves = finding_cves(f)
    out: dict[str, Any] = {"cves": cves, "severity": sev, "has_cve": bool(cves)}
    if not cves:
        score = score_noncve(sev, weight)
        out.update(score=score, kev=False, epss=None, pct=None, kev_date=None, ransomware=False)
    else:
        best = None
        kev_cves = [c for c in cves if c in feeds.kev]
        for c in cves:
            e = feeds.epss.get(c)
            pct = e[1] if e else 0.0           # unknown to EPSS (new CVE): lowest exploit factor
            sc = score_cve(cvss, pct, c in feeds.kev, weight)
            if best is None or sc > best[0]:
                best = (sc, c, e)
        score, cve, e = best
        out.update(score=score, kev=bool(kev_cves), epss=e[0] if e else None,
                   pct=e[1] if e else None,
                   kev_date=min((feeds.kev[c]["date"] for c in kev_cves if feeds.kev[c]["date"]),
                                default=None),
                   ransomware=any(feeds.kev[c]["ransomware"] for c in kev_cves))
    rank = apply_guard(band_rank(score), sev)
    out.update(score=round(score, 2), rank=rank, tag=band_tag(rank), new_severity=severity_for_rank(rank))
    return out


def desired_patch(f: dict, d: dict[str, Any], sync_severity: bool = False) -> dict[str, Any]:
    """Only the fields that differ from what Dojo currently holds.

    sync_severity: also make the finding's `severity` follow its priority (P1 Critical ... P5 Info) and remember the scanner's
    own severity in a `sev0:<level>` tag so scoring stays stable and the change is reversible."""
    patch: dict[str, Any] = {}
    if d["has_cve"]:
        if d["epss"] is not None:
            if abs(float(f.get("epss_score") or -1) - d["epss"]) > 1e-6:
                patch["epss_score"] = round(d["epss"], 6)
            if abs(float(f.get("epss_percentile") or -1) - d["pct"]) > 1e-6:
                patch["epss_percentile"] = round(d["pct"], 6)
        if bool(f.get("known_exploited")) != d["kev"]:
            patch["known_exploited"] = d["kev"]
        if d["kev"]:
            if f.get("kev_date") != d["kev_date"] and d["kev_date"]:
                patch["kev_date"] = d["kev_date"]
            if bool(f.get("ransomware_used")) != d["ransomware"]:
                patch["ransomware_used"] = d["ransomware"]
    tags = [str(t) for t in (f.get("tags") or [])]
    orig_tag = f"{ORIG_SEVERITY_PREFIX}{d['severity']}"
    stale_orig = [t for t in tags if t.startswith(ORIG_SEVERITY_PREFIX)]
    need_tags = d["tag"] not in tags or any(t.startswith("prio:") and t != d["tag"] for t in tags)
    if sync_severity:
        need_tags = need_tags or stale_orig != [orig_tag]
        if normalize_severity(f.get("severity")) != normalize_severity(d["new_severity"]):
            patch["severity"] = d["new_severity"]
    if need_tags:
        keep = [t for t in tags if not t.startswith("prio:") and not (sync_severity and t.startswith(ORIG_SEVERITY_PREFIX))]
        patch["tags"] = keep + ([orig_tag] if sync_severity else []) + [d["tag"]]
    return patch


class Enricher:
    def __init__(self, dojo: DojoClient, feeds: Feeds, conn=None, sync_severity: bool = False):
        self.dojo, self.feeds, self.conn, self.sync_severity = dojo, feeds, conn, sync_severity

    # -- shared core ---------------------------------------------------
    def process(self, findings: Iterable[dict], weight_for, dry_run: bool = False) -> EnrichStats:
        st = EnrichStats()
        for f in findings:
            if not is_open(f):
                continue
            w = weight_for(f)
            if w is None:
                st.skipped_unmanaged += 1
                continue
            st.examined += 1
            d = compute(f, w, self.feeds)
            st.bands[d["tag"].split(":")[1]] += 1
            st.kev += 1 if d["kev"] else 0
            st.no_cve += 0 if d["has_cve"] else 1
            patch = desired_patch(f, d, self.sync_severity)
            if self.conn is not None and not dry_run:
                upsert_enrich_state(self.conn, f["id"], hashlib.sha1(",".join(d["cves"]).encode()).hexdigest()[:12],
                                    d["epss"], d["kev"], d["score"], d["tag"].split(":")[1])
            if not patch:
                continue
            if len(st.samples) < 8:
                sev = f"{d['severity']}->{d['new_severity'].lower()}" if "severity" in patch else d["severity"]
                st.samples.append(f"finding {f['id']} ({sev}, {','.join(d['cves']) or 'no CVE'}) "
                                  f"-> {d['tag']} score {d['score']}  patch={sorted(patch)}")
            if dry_run:
                st.changed += 1
                st.severity_changed += 1 if "severity" in patch else 0
                continue
            try:
                self.dojo.patch_finding(f["id"], patch)
                st.changed += 1
                st.severity_changed += 1 if "severity" in patch else 0
            except DojoError:
                st.patch_errors += 1
        if self.conn is not None and not dry_run:
            self.conn.commit()
        return st

    # -- entry points --------------------------------------------------
    def run_for_test(self, test_id: int, weight: int, dry_run: bool = False) -> EnrichStats:
        """After an import: only the findings of that test (filter re-checked client-side)."""
        rows = [f for f in self.dojo.paged("/api/v2/findings/", active="true", test=test_id)
                if int(f.get("test", test_id)) == int(test_id)]
        return self.process(rows, lambda f: weight, dry_run)

    def run_all(self, assets: list[Asset], dry_run: bool = False) -> EnrichStats:
        """Daily pass over every open finding of every managed product.

        Product of a finding = finding.test -> test.engagement -> engagement.product,
        resolved from two small lookups (no reliance on special Dojo filters)."""
        weights = {a.id: a.criticality_weight for a in assets}
        eng_product = {e["id"]: e["product"] for e in self.dojo.paged("/api/v2/engagements/")}
        test_product = {t["id"]: eng_product.get(t["engagement"])
                        for t in self.dojo.paged("/api/v2/tests/")}
        findings = self.dojo.paged("/api/v2/findings/", active="true")
        return self.process(findings, lambda f: weights.get(test_product.get(f.get("test"))), dry_run)
