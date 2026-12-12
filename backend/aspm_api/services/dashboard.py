"""GET /dashboard/summary: each source degrades on its own (CONTRACTS-001 sections 1, 5.2, 8.1; contract 1.2.1).

`findings` is null while its source is unavailable (never zeros). The other sections come from the
orchestrator (asset cache, state.db); if one of those is unavailable its numbers are 0 and the matching
`meta.sources` entry says "unavailable".
"""
from __future__ import annotations

from typing import Any, Optional

from ..orchestrator.mapping import count_stale
from ..orchestrator.reader import AssetCacheUnavailable
from ..orchestrator.runs import StateDbUnavailable

from .integrations import INTEGRATION_ORDER, dump as _dump, merge_health      # noqa: F401  (INTEGRATION_ORDER re-exported)


def _join(*errors: Optional[str]) -> Optional[str]:
    parts = [e for e in errors if e]
    return "; ".join(parts) if parts else None


def build_summary(reader, services, now, upstream_errors: tuple = ()) -> tuple[dict[str, Any], dict[str, Optional[str]], Optional[str]]:
    """(data, source errors {name: None | text}, aggregation or None).

    `upstream_errors` are WP4's UpstreamUnavailable class(es); the route passes them in so that this module
    never imports WP4 at load time. Any other exception from a service is a bug and propagates.
    """
    cache_err: Optional[str] = None
    state_err: Optional[str] = None
    assets, entries = [], []

    # --- assets and schedule (asset cache + state.db)
    try:
        snap = reader.snapshot()
        assets, entries, state_err = snap["assets"], snap["entries"], snap["state_db"]
    except AssetCacheUnavailable as e:
        cache_err = f"asset cache: {e}"
    counts = {"total": len(assets), "active": 0, "paused": 0, "invalid": 0}
    for a in assets:
        counts[a["status"]] += 1

    # --- scans, last 7 days (state.db)
    scans = {"completed": 0, "failed": 0, "running": 0}
    try:
        scans = reader.scan_counts(7)
    except StateDbUnavailable as e:
        state_err = state_err or str(e)

    # --- findings (WP4 / DefectDojo): null when unavailable
    findings: Optional[dict[str, Any]] = None
    aggregation: Optional[str] = None
    findings_err: Optional[str] = None
    port = getattr(services, "findings", None)
    if port is None:
        findings_err = "findings service is not available yet"
    else:
        try:
            summary = _dump(port.summary())
            aggregation = summary.pop("aggregation", None)     # goes to meta.aggregation, not into data
            findings = summary
        except upstream_errors as e:                           # () catches nothing
            findings_err = f"findings: {e}"

    # --- integration strip: WP4's checks win, ours fills state_db if WP4 does not report it
    health_items: list = []
    health_port = getattr(services, "health", None)
    if health_port is not None:
        try:
            health_items = list(health_port.check_all())
        except upstream_errors:
            pass                                               # the strip is best effort; state_db below still shows
    integrations = merge_health(health_items, reader)

    data = {"findings": findings, "assets": counts, "scans_7d": scans,
            "stale_coverage": count_stale(entries, now), "integrations": integrations}
    sources = {"defectdojo": _join(cache_err, findings_err), "state_db": state_err}
    return data, sources, aggregation
