"""Build the executive report from live data. Shared by `aspm report generate` and the scheduler."""
from __future__ import annotations

from datetime import date, datetime
from pathlib import Path
from typing import Optional

from .report_metrics import build_report, make_period
from .report_render import LANGS, ReportError

_UNSET = object()


def templates_dir(settings) -> Path:
    return (settings.root / "templates" / "report").resolve()


CADENCES = {"quarterly": "quarter", "monthly": "month"}


def cadence_of(settings) -> str:
    """report.cadence from aspm.yml: 'quarterly' (default) or 'monthly'. Anything else is an error."""
    c = str((settings.report or {}).get("cadence") or "quarterly").strip().lower()
    if c not in CADENCES:
        raise ReportError(f"report.cadence must be 'monthly' or 'quarterly' (got {c!r})")
    return c


def default_period_kind(settings) -> str:
    return CADENCES[cadence_of(settings)]


def pick_langs(value: str, settings) -> list[str]:
    """'en' | 'fr' | 'both' (both = report.languages from aspm.yml, default en+fr)."""
    if value in LANGS:
        return [value]
    if value != "both":
        raise ReportError(f"--lang must be en, fr or both (got {value!r})")
    configured = [x for x in (settings.report or {}).get("languages", []) if x in LANGS]
    return configured or list(LANGS)


def build_data(settings, period, now: datetime, dtrack=_UNSET) -> dict:
    """Live inputs: Dojo + Dependency-Track + run history. Raises DojoError/ReportError."""
    from .assets import read_assets_json
    from .dojo import DojoClient
    from .dtrack import DTrackClient, DTrackError
    from .manifests import load_manifests
    from .report_data import collect
    from .scheduler import expand_jobs
    from .state import connect

    if not settings.assets_file.exists():
        raise ReportError("No assets.json yet. Run: aspm assets sync")
    _, assets = read_assets_json(settings.assets_file)
    manifests, _ = load_manifests(settings.tools_dir)
    jobs, _warnings = expand_jobs(assets, manifests)
    if dtrack is _UNSET:
        try:
            dtrack = DTrackClient.from_settings(settings)
        except DTrackError:
            dtrack = None                               # Dependency-Track is optional for the report
    conn = connect(settings.state_db)
    try:
        return collect(dojo=DojoClient.from_settings(settings), conn=conn, assets=assets,
                       jobs=jobs, period=period, now=now, dtrack=dtrack)
    finally:
        conn.close()


def build(settings, kind: str, as_of: date, now: datetime, sample: bool = False,
          dtrack=_UNSET) -> dict:
    """The full report context (see report_metrics.build_report)."""
    period = make_period(kind, as_of)
    if sample:
        from .report_sample import sample_inputs
        data = sample_inputs(as_of, now)
    else:
        data = build_data(settings, period, now, dtrack)
    return build_report(**data, as_of=as_of, now=now, period=period)
