"""Dojo products -> validated assets with derived schedules.

Contract: handoff file 1. A product's description may contain a block
between ---aspm--- and ---end--- (YAML). Tags decide what is scanned.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import textwrap
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

import yaml

from .config import parse_duration
from .models import Asset, Manifest, Schedule, Settings

from .validators import (  # noqa: F401  (re-exported: other modules and tests import these from here)
    BLOCK_RE, KNOWN_KEYS, NAME_RE, URL_RE, REPO_RE, REF_RE, HOST_RE,
    IMAGE_RE, SAFE_REGEX, ZAP_KEYS, WPSCAN_KEYS, CRIT_WEIGHT, valid_url, valid_host,
    valid_image, valid_repo, TARGET_VALIDATORS, parse_block, SAFE_RE_OK)


def _as_list(value: Any, field: str, errors: list[str]) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, list) and all(isinstance(x, (str, int)) for x in value):
        return [str(x) for x in value]
    errors.append(f"{field}: expected a string or a list of strings")
    return []


# ----------------------------------------------------------- block parsing
def _validate_zap(opts: dict, errors: list[str], warnings: list[str]) -> None:
    for k in ("spider_minutes", "scan_minutes", "timeout_minutes"):
        if k in opts and (not isinstance(opts[k], int) or isinstance(opts[k], bool)
                          or not 1 <= opts[k] <= 720):
            errors.append(f"zap.{k}: must be a whole number of minutes between 1 and 720")
    ex = opts.get("exclude")
    if ex is not None and (not isinstance(ex, list) or not ex or
                           not all(isinstance(x, str) and SAFE_RE_OK(x) for x in ex)):
        errors.append("zap.exclude: must be a list of URL regular expressions without spaces, "
                      "quotes or the characters ; | & < > $ ` \\")
    if "extra" in opts and not isinstance(opts["extra"], str):
        errors.append("zap.extra: must be a string of ZAP options")
    for k in opts:
        if k not in ZAP_KEYS:
            warnings.append(f"zap.{k}: unknown option (ignored)")


def _validate_wpscan(opts: dict, errors: list[str], warnings: list[str]) -> None:
    for k, (lo, hi) in WPSCAN_KEYS.items():
        if k in opts and (not isinstance(opts[k], int) or isinstance(opts[k], bool)
                          or not lo <= opts[k] <= hi):
            errors.append(f"wpscan.{k}: must be a whole number between {lo} and {hi}")
    for k in opts:
        if k not in WPSCAN_KEYS:
            warnings.append(f"wpscan.{k}: unknown option (ignored)")


# ------------------------------------------------------------ asset build
def _basic_asset(product: dict, ptype_names: dict[int, str],
                 manifests: dict[str, Manifest]) -> Asset:
    errors: list[str] = []
    warnings: list[str] = []
    name = product["name"]
    tags = sorted({str(t).strip().lower() for t in (product.get("tags") or [])})
    ptype = ptype_names.get(product.get("prod_type"), str(product.get("prod_type")))

    if not NAME_RE.match(name):
        warnings.append("product name should be lowercase letters, digits and hyphens")

    crit = (product.get("business_criticality") or "").strip().lower()
    if crit not in CRIT_WEIGHT:
        warnings.append("business criticality not set: using weight 1 (lowest)")
        crit = crit or "none"
    weight = CRIT_WEIGHT.get(crit, 1)

    kind = next((t.split(":", 1)[1] for t in tags if t in ("kind:app", "kind:server")), None)
    if not kind:
        kind = "server" if ptype.lower() == "infrastructure" else "app"
        warnings.append(f"no kind: tag; assuming kind:{kind}")

    data, block_errors = parse_block(product.get("description"))
    errors += block_errors

    targets: dict[str, Any] = {
        "prod_url": None, "preprod_url": None, "repo": None, "repo_ref": "main",
        "images": [], "servers": [], "hosts": [], "wazuh_agents": [],
    }
    tool_options: dict[str, Any] = {}
    overrides: dict[str, str] = {}

    for key, value in data.items():
        if key in manifests and isinstance(value, dict):     # e.g. zap: {exclude: [...]}
            tool_options[key] = value
        elif key not in KNOWN_KEYS:
            warnings.append(f"unknown key {key!r} in ---aspm--- block (ignored)")

    if "zap" in tool_options:
        _validate_zap(tool_options["zap"], errors, warnings)
    if "wpscan" in tool_options:
        _validate_wpscan(tool_options["wpscan"], errors, warnings)

    for field in ("prod_url", "preprod_url", "repo"):
        v = data.get(field)
        if v is None:
            continue
        v = str(v).strip()
        if not TARGET_VALIDATORS[field](v):
            errors.append(f"{field}: {v!r} is not a valid {'repository' if field == 'repo' else 'http(s) URL'}")
        else:
            targets[field] = v
    if data.get("repo_ref") is not None:
        ref = str(data["repo_ref"])
        if REF_RE.match(ref):
            targets["repo_ref"] = ref
        else:
            errors.append(f"repo_ref: {ref!r} is not a valid git ref")

    for field in ("images", "hosts"):
        items = _as_list(data.get(field), field, errors)
        good = []
        for it in items:
            if TARGET_VALIDATORS[field](it):
                good.append(it)
            else:
                errors.append(f"{field}: {it!r} is not a valid {'image reference' if field == 'images' else 'host or IP'}")
        targets[field] = good

    targets["servers"] = [s for s in _as_list(data.get("servers"), "servers", errors)]
    targets["wazuh_agents"] = _as_list(data.get("wazuh_agent"), "wazuh_agent", errors)

    cadence = data.get("cadence_override") or {}
    if not isinstance(cadence, dict):
        errors.append("cadence_override must be a mapping like {zap: 7d}")
        cadence = {}
    for tool, every in cadence.items():
        try:
            parse_duration(every)
            if tool not in manifests and tool != "wazuh":
                warnings.append(f"cadence_override for unknown tool {tool!r}")
            overrides[tool] = str(every)
        except ValueError as e:
            errors.append(f"cadence_override.{tool}: {e}")
    if overrides:
        tool_options["_cadence_override"] = overrides

    authorization = _parse_authorization(data["authorization"], warnings) if "authorization" in data else None
    return Asset(
        id=int(product["id"]), name=name, product_type=ptype, kind=kind,
        criticality=crit, criticality_weight=weight, tags=tags, targets=targets,
        credential_ref=(str(data["credential_ref"]) if data.get("credential_ref") else None),
        tool_options=tool_options, authorization=authorization, errors=errors, warnings=warnings)


def _parse_authorization(raw: Any, warnings: list[str]) -> Optional[dict[str, str]]:
    """authorization: {ref: <reference>, expires: YYYY-MM-DD}. A malformed value is ignored with a
    warning, so it can never make an asset invalid (which would stop its scheduled scans)."""
    from datetime import date, datetime as _dt
    if not isinstance(raw, dict):
        warnings.append("authorization must be a mapping {ref: ..., expires: YYYY-MM-DD} (ignored)")
        return None
    ref, exp = raw.get("ref"), raw.get("expires")
    if not isinstance(ref, str) or not ref.strip() or len(ref) > 200 or any(c in ref for c in "\r\n\t"):
        warnings.append("authorization.ref must be a short single-line text (ignored)")
        return None
    if isinstance(exp, _dt):
        exp = exp.date()
    if isinstance(exp, str):
        try:
            exp = date.fromisoformat(exp.strip())
        except ValueError:
            exp = None
    if not isinstance(exp, date):
        warnings.append("authorization.expires must be a date like 2027-06-30 (ignored)")
        return None
    return {"ref": ref.strip(), "expires": exp.isoformat()}


def _derive_schedule(asset: Asset, manifests: dict[str, Manifest], settings: Settings) -> None:
    tags = set(asset.tags)
    if "scan:off" in tags:
        return
    overrides = asset.tool_options.get("_cadence_override", {})

    def every(tool: str) -> str:
        m = manifests.get(tool)
        return (overrides.get(tool) or settings.cadence_defaults.get(tool)
                or (m.cadence if m else None) or "7d")

    scan_tools = sorted(t.split(":", 1)[1] for t in tags if t.startswith("scan:") and t != "scan:off")
    for tool in scan_tools:
        m = manifests.get(tool)
        if not m:
            asset.warnings.append(f"tag scan:{tool} but no manifest tools/{tool}.yml (skipped)")
            continue
        banned = [t for t in m.forbidden_tags if t in tags]
        if banned:
            asset.errors.append(f"scan:{tool} is not valid for assets tagged {', '.join(banned)}")
            continue
        applicable, reasons = [], []
        for pname, p in m.profiles.items():
            missing = [t for t in p.requires_tags if t not in tags]
            if missing:
                reasons.append(f"profile {pname} requires tag {', '.join(missing)}")
                continue
            if not asset.targets.get(p.applies_to):
                reasons.append(f"profile {pname} needs {p.applies_to}")
                continue
            applicable.append((pname, p))
        if not applicable:
            asset.errors.append(f"scan:{tool} is set but nothing can be scanned ({'; '.join(reasons)})")
            continue
        for pname, p in applicable:
            asset.schedule.append(Schedule(tool=tool, profile=pname, env=p.env,
                                           target=p.applies_to, every=every(tool)))

    # Wazuh is not a tag: any asset with wazuh_agent joins the daily pull.
    wz = manifests.get("wazuh")
    if asset.targets.get("wazuh_agents") and wz:
        pname = next(iter(wz.profiles))
        asset.schedule.append(Schedule(tool="wazuh", profile=pname, env=wz.profiles[pname].env,
                                       target="wazuh_agents", every=every("wazuh")))


def build_assets(products: list[dict], ptype_names: dict[int, str],
                 manifests: dict[str, Manifest], settings: Settings) -> list[Asset]:
    assets = [_basic_asset(p, ptype_names, manifests) for p in products]
    by_name = {a.name: a for a in assets}

    # GVM: include hosts of linked server assets.
    for a in assets:
        if "scan:gvm" in a.tags and a.targets["servers"]:
            hosts = list(a.targets["hosts"])
            for sname in a.targets["servers"]:
                srv = by_name.get(sname)
                if not srv:
                    a.warnings.append(f"servers: {sname!r} is not a known product")
                    continue
                hosts += [h for h in srv.targets["hosts"] if h not in hosts]
            a.targets["hosts"] = hosts
    for a in assets:
        _derive_schedule(a, manifests, settings)
    return sorted(assets, key=lambda a: a.name)


def content_hash(product: dict) -> str:
    blob = json.dumps([product.get("name"), product.get("description"),
                       sorted(product.get("tags") or []), product.get("business_criticality"),
                       product.get("prod_type")], sort_keys=True)
    return hashlib.sha256(blob.encode()).hexdigest()[:16]


# ------------------------------------------------------------ file output
def write_assets_json(path: Path, assets: list[Asset]) -> None:
    payload = {"generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
               "assets": [json.loads(a.model_dump_json()) for a in assets]}
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(payload, indent=2))
    os.replace(tmp, path)               # atomic: readers never see a half-written file


def read_assets_json(path: Path) -> tuple[str, list[Asset]]:
    data = json.loads(Path(path).read_text())
    return data.get("generated_at", "?"), [Asset(**a) for a in data["assets"]]
