"""The operations behind `aspm assets add / edit / scans / scan-add / scan-remove / pause / resume / tag`.

Everything external is injected through Env (the Dojo client, the scheduler's own validator, the terminal), so the same code
runs in the CLI and in tests. Functions return an exit code: 0 ok, 1 cancelled/refused, 2 invalid input.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Optional

from . import asset_admin as A
from .asset_admin import IO, AssetSpec


@dataclass
class Env:
    manifests: dict                               # enabled tool manifests (name -> Manifest)
    cadence_defaults: dict
    client: Any                                   # DojoClient (products, product_type_names, product_type_id, product_by_name, ...)
    io: IO
    validate: Callable[[list, dict], list]        # (all products, product type names) -> assets, using the scheduler's own rules
    refresh: Callable[[], list]                   # sync assets.json from Dojo now -> assets


# ------------------------------------------------------------------ helpers
def _names(products) -> set:
    return {p["name"] for p in products}


def _server_names(products, ptypes) -> list:
    return sorted(p["name"] for p in products
                  if "kind:server" in [str(t).lower() for t in (p.get("tags") or [])]
                  or ptypes.get(p.get("prod_type"), "").lower() == "infrastructure")


def _asset(assets, name):
    return next((a for a in assets if a.name == name), None)


def _show_problems(io: IO, asset) -> int:
    for e in asset.errors:
        io.say(f"  ERROR   {e}")
    for w in asset.warnings:
        io.say(f"  warning {w}")
    return len(asset.errors)


def _show_schedule(io: IO, asset) -> None:
    if not asset.schedule:
        io.say("  No scan is scheduled for this asset.")
        return
    io.say("  ASPM will run:")
    for s in asset.schedule:
        io.say(f"    {s.tool:<12}{s.env:<8}{s.target:<14}every {s.every}")


def _find(env: Env, name: str) -> Optional[dict]:
    p = env.client.product_by_name(name)
    if not p:
        env.io.say(f"No asset called {name!r}. See: aspm assets list")
    return p


def _tags(product) -> list:
    return [str(t).strip().lower() for t in (product.get("tags") or [])]


def _revalidate(env: Env, product: dict, changes: dict, name: str):
    """Run the scheduler's validation on the product as it WOULD be after `changes`. Returns (asset, products, ptypes)."""
    products = [dict(product, **changes) if p["name"] == name else p for p in env.client.products()]
    ptypes = env.client.product_type_names()
    return _asset(env.validate(products, ptypes), name), products, ptypes


# ------------------------------------------------------------------ add
def do_add(env: Env, spec: AssetSpec, interactive: bool, dry_run: bool = False, force: bool = False) -> int:
    io = env.io
    products, ptypes = env.client.products(), env.client.product_type_names()
    names, servers = _names(products), _server_names(products, ptypes)
    if interactive:
        spec = A.run_wizard(io, spec, env.manifests, env.cadence_defaults, names, servers)
        if spec is None:
            io.say("Cancelled: nothing was created.")
            return 1
    else:
        errs = A.field_errors(spec, names, servers, set(env.manifests))
        if errs:
            for e in errs:
                io.say(f"  ERROR   {e}")
            return 2
    type_id = env.client.product_type_id(A.KINDS[spec.kind])
    payload = A.product_payload(spec, type_id)
    candidate = dict(payload, id=-1)
    assets = env.validate(products + [candidate], {**ptypes, type_id: A.KINDS[spec.kind]})
    cand = _asset(assets, spec.name)
    if cand is None:
        io.say("  ERROR   the scheduler could not read this asset")
        return 2
    bad = _show_problems(io, cand)
    if bad and not force:
        io.say("Not created: fix the errors above (or use --force to create it anyway).")
        return 2
    if dry_run:
        io.say("Dry run: nothing was created. It would be created as:")
        io.say(A.summary(spec))
        _show_schedule(io, cand)
        return 0
    env.client.create_product(payload)
    created = _asset(env.refresh(), spec.name) or cand
    io.say(f"Created {spec.kind} {spec.name!r} in DefectDojo.")
    _show_schedule(io, created)
    first = created.schedule[0].tool if created.schedule else None
    io.say("Next:" + (f"  aspm run {spec.name} --tool {first} --dry-run    (then without --dry-run)" if first else
                      "  enable scans with: aspm assets scan-add " + spec.name + " <tool>"))
    return 0


# ------------------------------------------------------------------ edit
def do_edit(env: Env, name: str, *, criticality: Optional[str] = None, description: Optional[str] = None,
            force: bool = False, **edits: Any) -> int:
    io = env.io
    p = _find(env, name)
    if not p:
        return 1
    text, data, block_errs = A.split_description(p.get("description"))
    if block_errs and not force:
        io.say("  ERROR   the current ---aspm--- block is broken (" + "; ".join(block_errs) + "). Fix it in DefectDojo first, or use --force to rewrite it.")
        return 2
    servers = _server_names(env.client.products(), env.client.product_type_names())
    new_data, errs = A.apply_edits(data, server_names=servers, **edits)
    if criticality is not None and criticality not in A.CRITICALITIES:
        errs.append(f"criticality must be one of: {', '.join(A.CRITICALITIES)}")
    if errs:
        for e in errs:
            io.say(f"  ERROR   {e}")
        return 2
    changes = {"description": A.compose_description(description if description is not None else text, new_data)}
    if criticality is not None:
        changes["business_criticality"] = criticality
    if changes["description"] == (p.get("description") or "") and criticality in (None, p.get("business_criticality")):
        io.say("Nothing to change.")
        return 0
    asset, _, _ = _revalidate(env, p, changes, name)
    bad = _show_problems(io, asset) if asset else 0
    if bad and not force:
        io.say("Not saved: the edit would leave this asset invalid (use --force to save anyway).")
        return 2
    env.client.update_product(p["id"], changes)
    asset = _asset(env.refresh(), name) or asset
    io.say(f"Updated {name!r}.")
    _show_schedule(io, asset)
    return 0


# ------------------------------------------------------------------ scans
def _scan_table(env: Env, name: str):
    p = _find(env, name)
    if not p:
        return None
    asset, _, _ = _revalidate(env, p, {}, name)
    targets = dict(asset.targets) if asset else {}
    opts = A.scan_options(env.manifests, targets, set(_tags(p)), env.cadence_defaults,
                          (asset.tool_options or {}).get("_cadence_override", {}) if asset else {})
    return p, asset, opts


def do_scans(env: Env, name: str, interactive: bool = False) -> int:
    io = env.io
    got = _scan_table(env, name)
    if not got:
        return 1
    p, asset, opts = got
    tags = _tags(p)
    paused = "scan:off" in tags
    while True:
        current = set(A.scan_tools(tags))
        io.say(f"Scans for {name}" + ("   [PAUSED: scan:off is set, nothing runs]" if paused else "") + ":")
        for i, o in enumerate(opts, 1):
            mark = "[x]" if o.tool in current else "[ ]"
            note = "" if o.applicable else f"   (cannot run now: {o.why.replace('needs ', 'needs ')})"
            io.say(f"  {i:>2} {mark} {o.tool:<14}every {o.every}{note}")
        if "wazuh" in env.manifests:
            io.say("      (wazuh: automatic when the asset has a wazuh_agent)")
        if not interactive:
            return 0
        a = io.ask("Toggle scans: numbers separated by commas, or Enter to finish", "").strip()
        if not a:
            break
        picks = A.split_list(a)
        if not all(x.isdigit() and 1 <= int(x) <= len(opts) for x in picks):
            io.say("  choose numbers from the list")
            continue
        for x in picks:
            tool = opts[int(x) - 1].tool
            if tool in current:
                tags, _ = A.change_scan_tags(tags, remove=[tool])
            else:
                tags, _ = A.change_scan_tags(tags, add=[tool])
            current = set(A.scan_tools(tags))
    if sorted(tags) == sorted(_tags(p)):
        io.say("No change.")
        return 0
    if not io.yesno("Save these scan changes?", True):
        io.say("Cancelled: nothing was changed.")
        return 1
    return _save_tags(env, p, tags, name)


def _save_tags(env: Env, p: dict, tags: list, name: str, force: bool = False) -> int:
    io = env.io
    asset, _, _ = _revalidate(env, p, {"tags": tags}, name)
    bad = _show_problems(io, asset) if asset else 0
    if bad and not force:
        io.say("Not saved: that would leave the asset invalid (use --force to save anyway).")
        return 2
    env.client.update_product(p["id"], {"tags": tags})
    asset = _asset(env.refresh(), name) or asset
    io.say(f"Saved. Tags: {', '.join(tags)}")
    _show_schedule(io, asset)
    return 0


def do_scan_change(env: Env, name: str, add=(), remove=(), remove_all: bool = False, force: bool = False) -> int:
    io = env.io
    p = _find(env, name)
    if not p:
        return 1
    unknown = [t for t in add if t not in env.manifests]
    if unknown and not force:
        io.say(f"  ERROR   not an enabled tool: {', '.join(unknown)}. Enabled: {', '.join(sorted(env.manifests)) or 'none'} (see: aspm catalog)")
        return 2
    tags, notes = A.change_scan_tags(_tags(p), add=add, remove=remove, remove_all=remove_all)
    for n in notes:
        io.say(f"  note: {n}")
    if sorted(tags) == sorted(_tags(p)):
        io.say("No change.")
        return 0
    rc = _save_tags(env, p, tags, name, force)
    if rc == 0 and (remove or remove_all):
        io.say("  Those scans will not start again. Findings already in DefectDojo are kept.")
    return rc


def do_pause(env: Env, name: str, paused: bool) -> int:
    io = env.io
    p = _find(env, name)
    if not p:
        return 1
    tags = A.set_paused(_tags(p), paused)
    if sorted(tags) == sorted(_tags(p)):
        io.say("Already " + ("paused." if paused else "running."))
        return 0
    rc = _save_tags(env, p, tags, name, force=True)
    io.say("  All scans of this asset are " + ("paused (scan:off); resume with: aspm assets resume " + name
                                                if paused else "active again."))
    return rc


def do_tags(env: Env, name: str, add=(), remove=()) -> int:
    io = env.io
    p = _find(env, name)
    if not p:
        return 1
    bad = [t for t in list(add) + list(remove) if t.lower().startswith(A.MANAGED_PREFIXES)]
    if bad:
        io.say(f"  ERROR   {', '.join(bad)}: scan:* and kind:* tags are changed with `aspm assets scan-add / scan-remove`")
        return 2
    invalid = [t for t in add if not A.TAG_RE.match(t.lower())]
    if invalid:
        io.say(f"  ERROR   invalid tag(s): {', '.join(invalid)} (lowercase letters, digits and : _ . / -)")
        return 2
    cur = _tags(p)
    for t in remove:
        t = t.lower()
        if t in cur:
            cur.remove(t)
        else:
            io.say(f"  note: tag {t} was not set")
    for t in add:
        t = t.lower()
        if t not in cur:
            cur.append(t)
    if sorted(cur) == sorted(_tags(p)):
        io.say("No change.")
        return 0
    env.client.update_product(p["id"], {"tags": cur})
    io.say(f"Saved. Tags: {', '.join(cur)}")
    return 0
