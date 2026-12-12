"""Asset management from the command line: the logic behind `aspm assets add / edit / scans / scan-add / scan-remove ...`.

An asset is a DefectDojo product: product type (Applications | Infrastructure), business criticality, tags (kind:*, type:*,
scan:*) and a small ---aspm--- block in the description that says WHAT to scan (URLs, repository, images, hosts ...).
This module only builds and checks those values; talking to Dojo and to the terminal is done by the callers.
It uses the same validators as the scheduler (validators.py), so what is created here is what the scheduler accepts.

No dependency except PyYAML: manifests are duck-typed (they only need .profiles, .forbidden_tags, .cadence).
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Callable, Optional

import yaml

from .validators import (CRIT_WEIGHT, NAME_RE, REF_RE, TARGET_VALIDATORS, parse_block, valid_host, valid_image,
                         valid_repo, valid_url, BLOCK_RE)

KINDS = {"app": "Applications", "server": "Infrastructure"}
CRITICALITIES = ("very high", "high", "medium", "low", "very low")
TAG_RE = re.compile(r"^[a-z0-9][a-z0-9:_./-]{0,63}$")
AGENT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
MANAGED_PREFIXES = ("scan:", "kind:")        # handled through scans / kind, never as free-form tags
BLOCK_FIELDS = ("prod_url", "preprod_url", "repo", "repo_ref", "images", "hosts", "servers", "wazuh_agent")


# ------------------------------------------------------------------ the thing being created
@dataclass
class AssetSpec:
    kind: str = ""                           # app | server
    name: str = ""
    criticality: str = "medium"
    description: str = ""                     # free text above the block
    prod_url: str = ""
    preprod_url: str = ""
    repo: str = ""
    repo_ref: str = ""
    images: list = field(default_factory=list)
    hosts: list = field(default_factory=list)
    servers: list = field(default_factory=list)
    wazuh_agent: str = ""
    wordpress: bool = False
    scans: list = field(default_factory=list)        # tool names -> scan:<tool> tags
    extra_tags: list = field(default_factory=list)
    cadence: dict = field(default_factory=dict)      # tool -> "7d"
    tool_options: dict = field(default_factory=dict)  # e.g. {"zap": {"exclude": [...]}}


def split_list(text: str) -> list:
    return [x for x in re.split(r"[,\s]+", (text or "").strip()) if x]


def targets_of(spec: AssetSpec) -> dict:
    return {"prod_url": spec.prod_url or None, "preprod_url": spec.preprod_url or None, "repo": spec.repo or None,
            "images": list(spec.images), "hosts": list(spec.hosts), "servers": list(spec.servers)}


# ------------------------------------------------------------------ validation
def field_errors(spec: AssetSpec, existing_names=(), server_names=None, tool_names=None) -> list:
    """Every problem that would make the scheduler reject (or the person regret) this asset."""
    errs = []
    if spec.kind not in KINDS:
        errs.append("kind must be 'app' or 'server'")
    if not NAME_RE.match(spec.name or ""):
        errs.append("name must be lowercase letters, digits and hyphens, starting with a letter or digit (e.g. billing-portal)")
    elif spec.name in set(existing_names):
        errs.append(f"an asset called {spec.name!r} already exists")
    if spec.criticality not in CRITICALITIES:
        errs.append(f"criticality must be one of: {', '.join(CRITICALITIES)}")
    for f in ("prod_url", "preprod_url"):
        v = getattr(spec, f)
        if v and not valid_url(v):
            errs.append(f"{f}: {v!r} is not a valid http(s) URL")
    if spec.repo and not valid_repo(spec.repo):
        errs.append(f"repo: {spec.repo!r} must look like https://github.com/owner/name")
    if spec.repo_ref and not REF_RE.match(spec.repo_ref):
        errs.append(f"repo_ref: {spec.repo_ref!r} is not a valid git ref")
    for im in spec.images:
        if not valid_image(im):
            errs.append(f"image: {im!r} is not a valid image reference")
    for h in spec.hosts:
        if not valid_host(h):
            errs.append(f"host: {h!r} is not a valid IP or host name")
    if spec.wazuh_agent and not AGENT_RE.match(spec.wazuh_agent):
        errs.append(f"wazuh_agent: {spec.wazuh_agent!r} is not a valid agent name")
    if server_names is not None:
        for s in spec.servers:
            if s not in server_names:
                errs.append(f"server {s!r} is not an existing server asset")
    for t in spec.extra_tags:
        if not TAG_RE.match(t):
            errs.append(f"tag {t!r}: use lowercase letters, digits and : _ . / - (e.g. team:payments)")
        elif t.startswith(MANAGED_PREFIXES):
            errs.append(f"tag {t!r}: scan:* and kind:* tags are managed through the scans question / `aspm assets scan-add`")
    if tool_names is not None:
        for t in spec.scans:
            if t not in tool_names:
                errs.append(f"scan tool {t!r} is not enabled (enabled: {', '.join(sorted(tool_names)) or 'none'})")
    for tool, every in spec.cadence.items():
        if not re.fullmatch(r"\d+[smhdw]", str(every)):
            errs.append(f"cadence for {tool}: {every!r} must look like 12h or 7d")
    return errs


# ------------------------------------------------------------------ tags + description
def tags_for(spec: AssetSpec) -> list:
    tags = [f"kind:{spec.kind}"]
    if spec.wordpress:
        tags.append("type:wordpress")
    tags += [f"scan:{t}" for t in spec.scans]
    tags += list(spec.extra_tags)
    seen, out = set(), []
    for t in tags:
        t = t.strip().lower()
        if t and t not in seen:
            seen.add(t)
            out.append(t)
    return out


def block_data(spec: AssetSpec) -> dict:
    d: dict[str, Any] = {}
    if spec.prod_url:
        d["prod_url"] = spec.prod_url
    if spec.preprod_url:
        d["preprod_url"] = spec.preprod_url
    if spec.repo:
        d["repo"] = spec.repo
        if spec.repo_ref and spec.repo_ref != "main":
            d["repo_ref"] = spec.repo_ref
    if spec.images:
        d["images"] = list(spec.images)
    if spec.hosts:
        d["hosts"] = list(spec.hosts)
    if spec.servers:
        d["servers"] = list(spec.servers)
    if spec.wazuh_agent:
        d["wazuh_agent"] = spec.wazuh_agent
    if spec.cadence:
        d["cadence_override"] = dict(spec.cadence)
    for tool, opts in spec.tool_options.items():
        d[tool] = opts
    return d


def render_block(data: dict) -> str:
    body = yaml.safe_dump(data, sort_keys=False, default_flow_style=False, allow_unicode=True) if data else ""
    return "---aspm---\n" + body + "---end---"


def compose_description(text: str, data: dict) -> str:
    text = (text or "").strip()
    return (text + "\n\n" if text else "ASPM asset.\n\n") + render_block(data)


def split_description(desc: Optional[str]) -> tuple:
    """(free text without the block, block data, errors). Text outside the block is preserved when editing."""
    desc = (desc or "").replace("\r\n", "\n")
    data, errors = parse_block(desc)
    text = BLOCK_RE.sub("", desc).strip()
    if "---aspm---" in text:                      # an unterminated block: keep it visible instead of silently dropping data
        errors = errors or ["description has an unterminated ---aspm--- block"]
    return text, data, errors


def product_payload(spec: AssetSpec, prod_type_id: int) -> dict:
    return {"name": spec.name, "description": compose_description(spec.description, block_data(spec)),
            "prod_type": prod_type_id, "business_criticality": spec.criticality, "tags": tags_for(spec)}


# ------------------------------------------------------------------ which scans make sense
@dataclass
class ScanOption:
    tool: str
    applicable: bool
    why: str                  # what it will scan, or what is missing
    every: str = ""


def scan_options(manifests: dict, targets: dict, tags: set, cadence_defaults: Optional[dict] = None,
                 overrides: Optional[dict] = None) -> list:
    """Same rules as the scheduler (assets._derive_schedule): a tool applies when one of its profiles has its target and tags."""
    cadence_defaults, overrides = cadence_defaults or {}, overrides or {}

    def have(applies_to: str) -> bool:
        if applies_to == "hosts":
            return bool(targets.get("hosts") or targets.get("servers"))
        return bool(targets.get(applies_to))

    out = []
    for tool in sorted(manifests):
        if tool == "wazuh":                       # not a tag: any asset with wazuh_agent joins the daily pull
            continue
        m = manifests[tool]
        every = overrides.get(tool) or cadence_defaults.get(tool) or getattr(m, "cadence", None) or "7d"
        banned = [t for t in getattr(m, "forbidden_tags", []) if t in tags]
        if banned:
            out.append(ScanOption(tool, False, f"not for assets tagged {', '.join(banned)}", every))
            continue
        ok, missing = [], []
        for pname, p in m.profiles.items():
            need_tags = [t for t in getattr(p, "requires_tags", []) if t not in tags]
            if need_tags:
                missing.append(f"tag {', '.join(need_tags)}")
            elif not have(p.applies_to):
                missing.append(p.applies_to)
            else:
                ok.append(p.applies_to)
        if ok:
            out.append(ScanOption(tool, True, "scans " + ", ".join(dict.fromkeys(ok)), every))
        else:
            out.append(ScanOption(tool, False, "needs " + " or ".join(dict.fromkeys(missing)), every))
    return out


def scan_tools(tags) -> list:
    return sorted(t.split(":", 1)[1] for t in tags if t.startswith("scan:") and t != "scan:off")


def change_scan_tags(tags, add=(), remove=(), remove_all=False) -> tuple:
    """(new tags, notes). `scan:off` is a pause switch and is left alone unless pause/resume asks for it."""
    cur = [t.strip().lower() for t in tags]
    notes = []
    if remove_all:
        remove = scan_tools(cur)
    for tool in remove:
        t = f"scan:{tool}"
        if t in cur:
            cur.remove(t)
        else:
            notes.append(f"{t} was not set")
    for tool in add:
        t = f"scan:{tool}"
        if t in cur:
            notes.append(f"{t} was already set")
        else:
            cur.append(t)
    return cur, notes


def set_paused(tags, paused: bool) -> list:
    cur = [t for t in (x.strip().lower() for x in tags) if t != "scan:off"]
    return cur + ["scan:off"] if paused else cur


# ------------------------------------------------------------------ edits of the block
def apply_edits(data: dict, *, prod_url=None, preprod_url=None, repo=None, repo_ref=None, wazuh_agent=None,
                add_images=(), remove_images=(), add_hosts=(), remove_hosts=(), add_servers=(), remove_servers=(),
                cadence: Optional[dict] = None, server_names=None) -> tuple:
    """(new block data, errors). A scalar given as '' removes the key; None leaves it alone."""
    d = {k: (list(v) if isinstance(v, list) else v) for k, v in data.items()}
    errs = []

    def scalar(key, value, check, label):
        if value is None:
            return
        if value == "":
            d.pop(key, None)
        elif check(value):
            d[key] = value
        else:
            errs.append(f"{key}: {value!r} is not a valid {label}")
    scalar("prod_url", prod_url, valid_url, "http(s) URL")
    scalar("preprod_url", preprod_url, valid_url, "http(s) URL")
    scalar("repo", repo, valid_repo, "repository (https://host/owner/name)")
    scalar("repo_ref", repo_ref, lambda v: bool(REF_RE.match(v)), "git ref")
    scalar("wazuh_agent", wazuh_agent, lambda v: bool(AGENT_RE.match(v)), "agent name")

    def listed(key, add, remove, check, label):
        cur = d.get(key) or []
        cur = [cur] if isinstance(cur, str) else list(cur)
        for x in remove:
            if x in cur:
                cur.remove(x)
        for x in add:
            if not check(x):
                errs.append(f"{key}: {x!r} is not a valid {label}")
            elif x not in cur:
                cur.append(x)
        if cur:
            d[key] = cur
        else:
            d.pop(key, None)
    listed("images", add_images, remove_images, valid_image, "image reference")
    listed("hosts", add_hosts, remove_hosts, valid_host, "IP or host name")
    listed("servers", add_servers, remove_servers,
           lambda s: server_names is None or s in server_names, "existing server asset")
    if cadence:
        cur = dict(d.get("cadence_override") or {})
        for tool, every in cadence.items():
            if every in (None, ""):
                cur.pop(tool, None)
            elif re.fullmatch(r"\d+[smhdw]", str(every)):
                cur[tool] = str(every)
            else:
                errs.append(f"cadence for {tool}: {every!r} must look like 12h or 7d")
        if cur:
            d["cadence_override"] = cur
        else:
            d.pop("cadence_override", None)
    return d, errs


# ------------------------------------------------------------------ the interactive wizard
class IO:
    """What the wizard needs from the terminal. The CLI provides a typer-based one; tests provide a scripted one."""
    def say(self, text: str = "") -> None: ...
    def ask(self, question: str, default: str = "") -> str: ...
    def yesno(self, question: str, default: bool = True) -> bool: ...


def _ask_valid(io: IO, question: str, default: str, check: Callable[[str], bool], problem: str, required: bool = False) -> str:
    while True:
        v = io.ask(question, default).strip()
        if not v and not required:
            return ""
        if v and check(v):
            return v
        io.say(f"  {problem}" if v else "  this one is required")


def _ask_list(io: IO, question: str, check: Callable[[str], bool], problem: str) -> list:
    while True:
        items = split_list(io.ask(question, ""))
        bad = [i for i in items if not check(i)]
        if not bad:
            return items
        io.say(f"  {problem}: {', '.join(bad)}")


def describe_scan_line(o: ScanOption) -> str:
    return f"{o.tool:<14}{'yes' if o.applicable else 'no ':<5}{o.why}" + (f", every {o.every}" if o.applicable else "")


def run_wizard(io: IO, spec: AssetSpec, manifests: dict, cadence_defaults: dict, existing_names, server_names: list) -> Optional[AssetSpec]:
    """Ask for whatever is not already in `spec`. Returns the completed spec, or None if the person cancels."""
    existing = set(existing_names)
    io.say()
    if spec.kind not in KINDS:
        while True:
            a = io.ask("What are you adding?  1) an application / website   2) a server / host", "1").strip().lower()
            if a in ("1", "app", "application", "website"):
                spec.kind = "app"; break
            if a in ("2", "server", "host"):
                spec.kind = "server"; break
            io.say("  answer 1 or 2")
    if not spec.name:
        spec.name = _ask_valid(io, "Name (lowercase, hyphens: billing-portal)", "",
                               lambda v: bool(NAME_RE.match(v)) and v not in existing,
                               "invalid, or an asset with that name already exists", required=True)
    if not spec.criticality or spec.criticality not in CRITICALITIES:
        spec.criticality = "medium"
    spec.criticality = _ask_valid(io, f"Business criticality ({' / '.join(CRITICALITIES)})", spec.criticality,
                                  lambda v: v.lower() in CRITICALITIES, "pick one of the listed values", required=True).lower()
    if not spec.description:
        spec.description = io.ask("Short description (optional)", "").strip()

    if spec.kind == "app":
        if not (spec.prod_url or spec.preprod_url or spec.repo or spec.images):
            io.say("  Give at least one thing to scan; press Enter to skip the others.")
        if not spec.prod_url:
            spec.prod_url = _ask_valid(io, "Production URL (https://app.example.com)", "", valid_url, "not a valid http(s) URL")
        if not spec.preprod_url:
            spec.preprod_url = _ask_valid(io, "Pre-production / staging URL (full scans like ZAP only run here)", "",
                                          valid_url, "not a valid http(s) URL")
        if not spec.repo:
            spec.repo = _ask_valid(io, "Source repository (https://github.com/owner/name)", "", valid_repo, "not a valid repository URL")
        if spec.repo and not spec.repo_ref:
            spec.repo_ref = _ask_valid(io, "Branch or tag to scan", "main", lambda v: bool(REF_RE.match(v)), "not a valid git ref") or "main"
        if not spec.images:
            spec.images = _ask_list(io, "Container images, comma separated (registry/name:1.2.3), or Enter", valid_image,
                                    "not valid image references")
        if "wpscan" in manifests and (spec.prod_url or spec.preprod_url) and not spec.wordpress:
            spec.wordpress = io.yesno("Is this a WordPress site? (adds type:wordpress; WPScan applies, Trivy is skipped)", False)
        if server_names and not spec.servers:
            io.say("  Existing servers: " + ", ".join(server_names))
            spec.servers = [s for s in _ask_list(io, "Which of them does it run on? (names, comma separated, or Enter)",
                                                 lambda v: v in server_names, "not an existing server")]
    else:
        if not spec.hosts:
            spec.hosts = _ask_list(io, "IP addresses or host names to scan, comma separated", valid_host, "not valid hosts")
            if not spec.hosts:
                io.say("  No host given: network scans (GVM) will not apply until you add one (aspm assets edit).")
        if "wazuh" in manifests and not spec.wazuh_agent:
            spec.wazuh_agent = _ask_valid(io, "Wazuh agent name, exactly as in the Wazuh dashboard (or Enter)", "",
                                          lambda v: bool(AGENT_RE.match(v)), "not a valid agent name")

    # scans
    if not spec.scans:
        tags = set(tags_for(spec))
        opts = scan_options(manifests, targets_of(spec), tags, cadence_defaults, spec.cadence)
        if not opts:
            io.say("  No scanner is enabled yet (add some with: aspm catalog).")
        else:
            io.say()
            io.say("  Scans from your enabled tools:")
            for i, o in enumerate(opts, 1):
                io.say(f"   {i:>2}  {describe_scan_line(o)}")
            usable = {str(i): o.tool for i, o in enumerate(opts, 1) if o.applicable}
            while True:
                a = io.ask("Which scans should run? Enter = all that apply, 'none', or numbers (e.g. 1,3)", "").strip().lower()
                if a in ("", "all"):
                    spec.scans = [o.tool for o in opts if o.applicable]; break
                if a == "none":
                    spec.scans = []; break
                picks = split_list(a)
                if picks and all(p in usable for p in picks):
                    spec.scans = [usable[p] for p in picks]; break
                io.say("  choose numbers of scans marked yes, or Enter / none")
    if not spec.extra_tags:
        spec.extra_tags = _ask_list(io, "Other tags (optional, comma separated, e.g. team:payments)",
                                    lambda v: bool(TAG_RE.match(v)) and not v.startswith(MANAGED_PREFIXES), "invalid tags")

    errs = field_errors(spec, existing, server_names)
    if errs:
        io.say("  Problems: " + "; ".join(errs))
        return None
    io.say()
    io.say(summary(spec))
    return spec if io.yesno("Create this asset in DefectDojo?", True) else None


def summary(spec: AssetSpec) -> str:
    lines = [f"  {KINDS[spec.kind]}: {spec.name}   (criticality {spec.criticality})",
             f"  tags: {', '.join(tags_for(spec))}"]
    for k, v in block_data(spec).items():
        lines.append(f"  {k}: {v}")
    return "\n".join(lines)
