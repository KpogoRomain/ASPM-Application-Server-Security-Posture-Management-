"""Asset writes (contract 1.2.6): create, update, pause, resume, scan tags, schedule cadence. Implements `AssetWriteService`.

An asset is a DefectDojo product. Everything is built from the orchestrator's PURE helpers, so the API produces exactly
what `aspm assets ...` produces and what the scheduler accepts: aspm.asset_admin (AssetSpec, field_errors, product_payload,
split_description, apply_edits, compose_description, change_scan_tags, set_paused) and aspm.assets.build_assets (the
scheduler's own validation). None of the interactive functions (wizard, terminal prompts) is used.

Rules enforced here:
  * ONLY the separate write client (ASPM_DOJO_WRITE_TOKEN) is used, for its reads as well as its writes;
  * one product create or one product PATCH per call, so a failed write leaves the asset unchanged;
  * every call ends with `audit_record` (action asset.create|update|pause|resume|scans.update, resource_type asset,
    resource_id the asset name). Metadata holds field names, tool names and a reason code, never values or bodies;
  * failures are VALIDATION_ERROR (ValidationFailed), CONFLICT (AlreadyExists), NOT_FOUND or UPSTREAM_UNAVAILABLE, with no
    upstream text. The API is stricter than the CLI on purpose: cadence is 1 to 6 digits (no leading zero) then m, h or d (contract 1.2.4 and 1.2.6;
    the CLI also accepts s and w); a create or edit that the scheduler would flag as an error is refused (no --force), but
    an edit is only refused for errors it INTRODUCES, so a broken asset can be repaired step by step. [PROPOSED]
  * the result is the contract Asset (5.1) with last_scan_at, next_scan_at and synced_at null: WP1 fills them.
"""
from __future__ import annotations

import logging
import re
import threading
from datetime import date
from typing import Any, Callable, Optional

from aspm import asset_admin as A
from aspm.assets import build_assets
from aspm.dojo import DojoError
from pydantic import ValidationError

from .interfaces import (Asset, AssetCreate, AssetScanTags, AssetUpdate, AlreadyExists, AuditRecorder, ErrorDetail,
                         NotFound, UpstreamUnavailable, ValidationFailed)

log = logging.getLogger("aspm_api.adapters.asset_write")
CADENCE_RE = re.compile(r"^[1-9][0-9]{0,5}[mhd]$")            # contract 1.2.6: no zero, no leading zero, at most 6 digits
TOOL_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
ENV_TO_API = {"prod": "production", "preprod": "preproduction"}
_ENV_ORDER = ("production", "preproduction")
_SENSITIVE_END = ("password", "secret", "api_key", "apikey")
_FIELD_PREFIXES = {"prod_url": "prod_url", "preprod_url": "preprod_url", "repo": "repo", "repo_ref": "repo_ref",
                   "wazuh_agent": "wazuh_agent", "image": "images", "host": "hosts", "server": "servers",
                   "images": "images", "hosts": "hosts", "servers": "servers", "tag": "tags", "scan tool": "scans",
                   "kind": "kind", "name": "name", "criticality": "criticality"}


# ------------------------------------------------------------------------------------------------ mapping
def _mask(obj: Any, key: str = "") -> Any:
    """Same masking rule as aspm.config.redacted: tool options can never carry a secret out."""
    if isinstance(obj, dict):
        return {k: _mask(v, str(k)) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_mask(v, key) for v in obj]
    k = key.lower()
    return "***" if obj and (k.endswith(_SENSITIVE_END) or k == "token") else obj


def to_contract_asset(a: Any) -> Asset:
    """aspm.models.Asset -> the contract Asset (5.1), the same rules as WP1's read mapping. Scan dates stay null."""
    defaults = {"prod_url": None, "preprod_url": None, "repo": None, "repo_ref": "main", "images": [], "hosts": [],
                "servers": [], "wazuh_agents": []}
    t = {k: a.targets.get(k, v) for k, v in defaults.items()}
    for k in ("images", "hosts", "servers", "wazuh_agents"):
        t[k] = list(t[k] or [])
    sched = [{"tool": e.tool, "profile": e.profile, "environment": ENV_TO_API.get(e.env, e.env),
              "target_field": e.target, "every": e.every} for e in a.schedule]
    envs = {s["environment"] for s in sched}
    auth = None
    if getattr(a, "authorization", None):
        try:
            auth = {"ref": a.authorization["ref"], "expires": date.fromisoformat(str(a.authorization["expires"]))}
        except (KeyError, ValueError):
            auth = None
    status = "invalid" if a.errors else ("paused" if "scan:off" in a.tags else "active")
    return Asset(
        id=a.name, external_id=str(a.id), name=a.name, type="server" if a.kind == "server" else "application",
        kind=a.kind, product_type=a.product_type, criticality=a.criticality, criticality_weight=a.criticality_weight,
        tags=list(a.tags), targets=t,
        tool_options=_mask({k: v for k, v in a.tool_options.items() if not str(k).startswith("_")}),
        has_credential=bool(a.credential_ref), status=status,
        environments=[e for e in _ENV_ORDER if e in envs] + sorted(envs - set(_ENV_ORDER)), schedule=sched,
        authorization=auth, errors=list(a.errors), warnings=list(a.warnings), last_scan_at=None, next_scan_at=None,
        source="defectdojo", synced_at=None)


def detail_from(message: str) -> ErrorDetail:
    """Orchestrator validators write sentences such as "prod_url: 'x' is not a valid ..."; recover the field name."""
    m = message.strip()
    lead = re.match(r"^(cadence for [A-Za-z0-9_-]+|scan tool|[a-z_]+)\b", m)
    key = lead.group(1) if lead else ""
    if key.startswith("cadence for"):
        return ErrorDetail("cadence", m)
    return ErrorDetail(_FIELD_PREFIXES.get(key), m)


def _server_names(products: list[dict], ptypes: dict) -> list[str]:
    return sorted(p["name"] for p in products
                  if "kind:server" in [str(t).lower() for t in (p.get("tags") or [])]
                  or str(ptypes.get(p.get("prod_type"), "")).lower() == "infrastructure")


def _tags(product: dict) -> list[str]:
    return [str(t).strip().lower() for t in (product.get("tags") or [])]


# ------------------------------------------------------------------------------------------------ the service
class DojoAssetWriteService:
    def __init__(self, client: Any, settings: Any, manifests: Callable[[], dict], audit: AuditRecorder):
        self._c, self._s, self._manifests, self._audit = client, settings, manifests, audit
        self._lock = threading.Lock()                       # one write at a time in this process (no lost updates)

    # ---------------------------------------------------------------- audit
    def _record(self, action: str, name: str, outcome: str, metadata: dict) -> None:
        """Success: the audit row is part of the write; if it cannot be stored the error propagates (never silent).
        Failure: the original error is what the caller must see, so a second failure is only logged."""
        if outcome == "success":
            self._audit(action, "asset", name, outcome, metadata)
            return
        try:
            self._audit(action, "asset", name, outcome, metadata)
        except Exception:
            log.exception("audit record for a failed %s of asset %s could not be stored", action, name)

    def _run(self, action: str, name: str, meta: dict, fn: Callable[[], tuple[Asset, dict]]) -> Asset:
        with self._lock:
            try:
                asset, extra = fn()
            except ValidationFailed as e:
                self._record(action, name, "failure", {**meta, "reason": "validation",
                                                       "fields": sorted({d.field for d in e.details if d.field})})
                raise
            except AlreadyExists:
                self._record(action, name, "failure", {**meta, "reason": "conflict"})
                raise
            except NotFound:
                self._record(action, name, "failure", {**meta, "reason": "not_found"})
                raise
            except UpstreamUnavailable as e:
                self._record(action, name, "failure", {**meta, "reason": f"upstream_{e.reason}"})
                raise
            except DojoError:
                log.warning("DefectDojo refused an asset operation (%s %s)", action, name)
                self._record(action, name, "failure", {**meta, "reason": "upstream_error"})
                raise UpstreamUnavailable("defectdojo", "error") from None
            self._record(action, name, "success", {**meta, **extra})
            return asset

    # ---------------------------------------------------------------- shared steps
    def _tool_names(self) -> set[str]:
        return set(self._manifests())

    def _snapshot(self) -> tuple[list[dict], dict]:
        return self._c.products(), self._c.product_type_names()

    def _build(self, products: list[dict], ptypes: dict, name: str) -> Any:
        assets = build_assets(products, ptypes, self._manifests(), self._s)
        for a in assets:
            if a.name == name:
                return a
        raise UpstreamUnavailable("defectdojo", "malformed")

    @staticmethod
    def _find(name: str, products: list[dict]) -> dict:
        """The full product (the list already carries description and tags) with exactly this name."""
        for p in products:
            if isinstance(name, str) and p.get("name") == name:
                return p
        raise NotFound("asset")

    def _refuse_new_errors(self, before: Any, after: Any) -> None:
        new = [e for e in after.errors if e not in set(before.errors)]
        if new:
            raise ValidationFailed([ErrorDetail(None, e) for e in new])

    def _patch(self, product: dict, products: list[dict], ptypes: dict, name: str, changes: dict) -> Asset:
        """Validate the product as it WOULD be, then one PATCH. Refuses edits that introduce scheduler errors."""
        before = self._build(products, ptypes, name)
        merged = [dict(p, **changes) if p.get("name") == name else p for p in products]
        after = self._build(merged, ptypes, name)
        self._refuse_new_errors(before, after)
        updated = self._c.update_product(product["id"], changes)
        final = dict(product, **{k: updated.get(k, v) for k, v in changes.items()}) if isinstance(updated, dict) else \
            dict(product, **changes)
        return to_contract_asset(self._build([final if p.get("name") == name else p for p in products], ptypes, name))

    # ---------------------------------------------------------------- create
    def create(self, body: AssetCreate) -> Asset:
        meta = {"kind": body.kind, "criticality": body.criticality,
                "fields": sorted(k for k in body.model_fields_set if k not in ("name", "kind", "criticality"))}
        return self._run("asset.create", body.name, meta, lambda: (self._create(body), {}))

    def _create(self, body: AssetCreate) -> Asset:
        spec = A.AssetSpec(kind=body.kind, name=body.name, criticality=body.criticality, prod_url=body.prod_url or "",
                           preprod_url=body.preprod_url or "", repo=body.repo or "", repo_ref=body.repo_ref or "",
                           images=list(body.images or []), hosts=list(body.hosts or []),
                           servers=list(body.servers or []), wazuh_agent=body.wazuh_agent or "",
                           scans=list(body.scans or []))
        products, ptypes = self._snapshot()
        names, servers = {p["name"] for p in products}, _server_names(products, ptypes)
        for t in spec.scans:
            if not TOOL_RE.match(t):
                raise ValidationFailed([ErrorDetail("scans", f"scan tool {t!r}: give the tool name (e.g. nuclei), not a tag")])
        errs = A.field_errors(spec, (), servers, self._tool_names())
        if errs:
            raise ValidationFailed([detail_from(e) for e in errs])
        if spec.name in names:
            raise AlreadyExists("asset")
        try:
            type_id = self._c.product_type_id(A.KINDS[spec.kind])
        except DojoError:
            log.warning("product type %s is missing in DefectDojo", A.KINDS[spec.kind])
            raise UpstreamUnavailable("defectdojo", "error") from None
        payload = A.product_payload(spec, type_id)
        cand = self._build(products + [dict(payload, id=-1)], {**ptypes, type_id: A.KINDS[spec.kind]}, spec.name)
        if cand.errors:
            raise ValidationFailed([ErrorDetail(None, e) for e in cand.errors])
        try:
            created = self._c.create_product(payload)
        except UpstreamUnavailable as e:
            if e.reason == "error" and self._c.product_by_name(spec.name):          # a concurrent create won the name
                raise AlreadyExists("asset") from None
            raise
        final = created if isinstance(created, dict) and created.get("id") is not None else dict(payload, id=-1)
        return to_contract_asset(self._build(products + [final], {**ptypes, type_id: A.KINDS[spec.kind]}, spec.name))

    # ---------------------------------------------------------------- update
    def update(self, asset_id: str, body: AssetUpdate) -> Asset:
        meta = {"fields": sorted(k for k in body.model_fields_set if getattr(body, k) is not None)}
        return self._run("asset.update", asset_id, meta, lambda: (self._update(asset_id, body), {}))

    def _update(self, name: str, body: AssetUpdate) -> Asset:
        products, ptypes = self._snapshot()
        p = self._find(name, products)
        text, data, block_errs = A.split_description(p.get("description"))
        if block_errs:
            raise ValidationFailed([ErrorDetail(None, "the asset's ---aspm--- block is broken in DefectDojo (" +
                                                "; ".join(block_errs) + "); fix it there first")])
        errs: list[ErrorDetail] = []
        cadence = None
        if body.cadence:
            cadence = {}
            tools = self._tool_names()
            for tool, every in body.cadence.items():
                if every is not None and not CADENCE_RE.match(str(every)):
                    errs.append(ErrorDetail("cadence", f"cadence for {tool}: {every!r} must be a whole number then m, h or d "
                                                       "(for example 30m, 12h, 7d)"))
                elif every is not None and tool not in tools:
                    errs.append(ErrorDetail("cadence", f"cadence for {tool}: {tool!r} is not an enabled scan tool"))
                else:
                    cadence[tool] = every
        if body.criticality is not None and body.criticality not in A.CRITICALITIES:
            errs.append(ErrorDetail("criticality", f"criticality must be one of: {', '.join(A.CRITICALITIES)}"))
        new_data, e2 = A.apply_edits(
            data, prod_url=body.prod_url, preprod_url=body.preprod_url, repo=body.repo, repo_ref=body.repo_ref,
            wazuh_agent=body.wazuh_agent, add_images=body.add_images or (), remove_images=body.remove_images or (),
            add_hosts=body.add_hosts or (), remove_hosts=body.remove_hosts or (), add_servers=body.add_servers or (),
            remove_servers=body.remove_servers or (), cadence=cadence or None,
            server_names=[n for n in _server_names(products, ptypes) if n != name])
        errs += [detail_from(e) for e in e2]
        if errs:
            raise ValidationFailed(errs)
        changes = {"description": A.compose_description(text, new_data)}
        if body.criticality is not None:
            changes["business_criticality"] = body.criticality
        if changes["description"] == (p.get("description") or "") and body.criticality in (None, p.get("business_criticality")):
            return to_contract_asset(self._build(products, ptypes, name))             # nothing to change: no write
        return self._patch(p, products, ptypes, name, changes)

    def set_cadence(self, asset_id: str, tool: str, every: Optional[str]) -> Asset:
        return self.update(asset_id, AssetUpdate(cadence={tool: every}))

    # ---------------------------------------------------------------- scans
    def set_scans(self, asset_id: str, body: AssetScanTags) -> Asset:
        meta = {"added": sorted(set(body.add)), "removed": sorted(set(body.remove))}
        return self._run("asset.scans.update", asset_id, meta, lambda: (self._set_scans(asset_id, body), {}))

    def _set_scans(self, name: str, body: AssetScanTags) -> Asset:
        errs: list[ErrorDetail] = []
        enabled = self._tool_names()
        for field, tools in (("add", body.add), ("remove", body.remove)):
            for t in tools:
                if not TOOL_RE.match(t) or t == "off":
                    errs.append(ErrorDetail(field, f"{t!r}: give a tool name such as nuclei or trivy (not a tag; "
                                                   "pausing is done with the pause action)"))
                elif field == "add" and t not in enabled:
                    errs.append(ErrorDetail(field, f"scan tool {t!r} is not enabled (enabled: "
                                                   f"{', '.join(sorted(enabled)) or 'none'})"))
        both = sorted(set(body.add) & set(body.remove))
        if both:
            errs.append(ErrorDetail("add", f"{', '.join(both)} appear in both add and remove"))
        if errs:
            raise ValidationFailed(errs)
        products, ptypes = self._snapshot()
        p = self._find(name, products)
        tags, _notes = A.change_scan_tags(_tags(p), add=body.add, remove=body.remove)
        if sorted(tags) == sorted(_tags(p)):
            return to_contract_asset(self._build(products, ptypes, name))
        return self._patch(p, products, ptypes, name, {"tags": tags})

    # ---------------------------------------------------------------- pause / resume
    def pause(self, asset_id: str) -> Asset:
        return self._run("asset.pause", asset_id, {}, lambda: (self._pause(asset_id, True), {}))

    def resume(self, asset_id: str) -> Asset:
        return self._run("asset.resume", asset_id, {}, lambda: (self._pause(asset_id, False), {}))

    def _pause(self, name: str, paused: bool) -> Asset:
        products, ptypes = self._snapshot()
        p = self._find(name, products)
        tags = A.set_paused(_tags(p), paused)
        if sorted(tags) == sorted(_tags(p)):
            return to_contract_asset(self._build(products, ptypes, name))             # already in that state
        updated = self._c.update_product(p["id"], {"tags": tags})                       # pausing never validates (as the CLI)
        final = dict(p, tags=updated.get("tags", tags) if isinstance(updated, dict) else tags)
        return to_contract_asset(self._build([final if x.get("name") == name else x for x in products], ptypes, name))
