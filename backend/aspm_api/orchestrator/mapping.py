"""Orchestrator Asset / schedule decisions -> contract dicts (CONTRACTS-001 5.1 and 5.6).

Duck-typed on purpose: works on aspm.models.Asset and on any object with the same attributes, and
imports nothing from `aspm`, so it can be tested without the orchestrator's dependencies.
"""
from __future__ import annotations

import re
from datetime import datetime, timedelta
from typing import Any, Optional

from ..timeutil import parse_time, to_z, to_z_lenient
from .runs import ENV_TO_API, env_to_api

TARGET_KEYS = ("prod_url", "preprod_url", "repo", "repo_ref", "images", "hosts", "servers", "wazuh_agents")
_TARGET_DEFAULTS: dict[str, Any] = {"prod_url": None, "preprod_url": None, "repo": None, "repo_ref": "main",
                                    "images": [], "hosts": [], "servers": [], "wazuh_agents": []}
_ENV_ORDER = ("production", "preproduction")
_SENSITIVE_END = ("password", "secret", "api_key", "apikey")


def _mask(obj: Any, key: str = "") -> Any:
    """Same masking rule as aspm.config.redacted, so tool options can never carry a secret out."""
    if isinstance(obj, dict):
        return {k: _mask(v, str(k)) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_mask(v, key) for v in obj]
    k = key.lower()
    if obj and (k.endswith(_SENSITIVE_END) or k == "token"):
        return "***"
    return obj


def asset_status(asset) -> str:
    """invalid when it has errors, else paused when tagged scan:off, else active.
    [PROPOSED] precedence: the contract does not say what an asset with both is; the orchestrator's
    own validator also checks errors before the pause."""
    if asset.errors:
        return "invalid"
    if "scan:off" in asset.tags:
        return "paused"
    return "active"


def to_api_asset(asset, *, last_scan_at: Optional[str], next_scan_at: Optional[str],
                 synced_at: Optional[str]) -> dict[str, Any]:
    targets = {k: asset.targets.get(k, _TARGET_DEFAULTS[k]) for k in TARGET_KEYS}
    for k in ("images", "hosts", "servers", "wazuh_agents"):
        targets[k] = list(targets[k] or [])
    schedule = [{"tool": e.tool, "profile": e.profile, "environment": env_to_api(e.env),
                 "target_field": e.target, "every": e.every} for e in asset.schedule]
    envs = {s["environment"] for s in schedule}
    return {
        "id": asset.name,
        "external_id": str(asset.id),
        "name": asset.name,
        "type": "server" if asset.kind == "server" else "application",
        "kind": asset.kind,
        "product_type": asset.product_type,
        "criticality": asset.criticality,
        "criticality_weight": asset.criticality_weight,
        "tags": list(asset.tags),
        "targets": targets,
        "tool_options": _mask({k: v for k, v in asset.tool_options.items() if not str(k).startswith("_")}),
        "has_credential": bool(asset.credential_ref),
        "status": asset_status(asset),
        "environments": [e for e in _ENV_ORDER if e in envs] + sorted(envs - set(_ENV_ORDER)),
        "schedule": schedule,
        "authorization": asset_authorization(asset),       # CHANGELOG 1.1.1 item 2: {ref, expires} | null
        "errors": list(asset.errors),
        "warnings": list(asset.warnings),
        "last_scan_at": last_scan_at,
        "next_scan_at": next_scan_at,
        "source": "defectdojo",
        "synced_at": to_z_lenient(synced_at),
    }


def asset_authorization(asset) -> Optional[dict[str, str]]:
    """{ref, expires} or None (CHANGELOG 1.1.0). Not part of the asset schema; used by WP5's validator."""
    a = getattr(asset, "authorization", None)
    return {"ref": a["ref"], "expires": a["expires"]} if a else None


def to_api_schedule_entry(decision, *, now: datetime) -> dict[str, Any]:
    """CONTRACTS-001 5.6 from an aspm.scheduler.Decision (duck-typed).

    next_due_at [PROPOSED]: last success + cadence; if the job never succeeded and the scheduler would
    run it, it is due now (`now`); None when the scheduler would skip it. A retry cooldown or a start
    window can delay it further; `reason` says so.
    """
    job, hist = decision.job, decision.hist
    last = hist.get("last_success")
    if decision.action == "skip":
        nxt = None
    elif last is not None:
        nxt = last + timedelta(seconds=job.every_s)
    else:
        nxt = now
    return {
        "asset_id": job.asset.name,
        "tool": job.tool,
        "profile": job.profile,
        "environment": env_to_api(job.env),
        "target": job.target,
        "every": job.every,
        "last_success_at": to_z(last),
        "next_due_at": to_z(nxt),
        "decision": decision.action,
        "reason": decision.reason,
        "consecutive_failures": int(hist.get("consecutive_failures", 0)),
    }


def next_scan_for_asset(entries: list[dict[str, Any]]) -> Optional[str]:
    """Earliest next_due_at over the asset's schedule entries (None if the scheduler would run none)."""
    due = [e["next_due_at"] for e in entries if e["next_due_at"]]
    return min(due) if due else None      # Z strings of equal shape sort chronologically


# ---- stale coverage: same rule as the daemon's health check (aspm/scheduler.py `_health`) [VERIFIED]
STALE_FACTOR = 2            # no success for 2x the cadence
ALERT_AFTER_FAILURES = 3    # a job failing 3+ times in a row is reported as failing, not as stale
_DUR = re.compile(r"^(\d+)([mhd])$")
_UNIT = {"m": 60, "h": 3600, "d": 86400}


def every_seconds(every: str) -> int:
    m = _DUR.match(str(every).strip())
    if not m:
        raise ValueError(f"invalid cadence {every!r}")
    return int(m.group(1)) * _UNIT[m.group(2)]


def count_stale(entries: list[dict[str, Any]], now: datetime) -> int:
    """Number of schedule entries (jobs) whose last success is older than 2x their cadence.
    Unit is the job, as in the daemon's alerts [PROPOSED for the dashboard]."""
    n = 0
    for e in entries:
        if e["consecutive_failures"] >= ALERT_AFTER_FAILURES or not e["last_success_at"]:
            continue
        age = (now - parse_time(e["last_success_at"])).total_seconds()
        if age > STALE_FACTOR * every_seconds(e["every"]):
            n += 1
    return n
