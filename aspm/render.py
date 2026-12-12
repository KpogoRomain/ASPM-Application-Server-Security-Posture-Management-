"""Render manifest profiles into concrete commands (used by `aspm run --dry-run`).

Rules (handoff file 2): commands are arg arrays; targets are validated before
substitution; optional placeholders (secret.*, opts.*) that resolve to nothing
are dropped together with their flag.
"""
from __future__ import annotations

import re
import shlex
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Optional
from urllib.parse import urlparse

from .assets import TARGET_VALIDATORS
from .config import Secrets, parse_duration
from .models import Asset, Manifest, Profile

PLACEHOLDER = re.compile(r"\{\{\s*([A-Za-z0-9_.]+)\s*(?:\|([^}]*))?\}\}")   # {{key}} or {{key|default}}
OPTIONAL_PREFIXES = ("secret.", "opts.")


class RenderError(Exception):
    pass


@dataclass
class Plan:
    asset: str
    tool: str
    profile: str
    env: str
    target: str
    out_dir: Path
    runner: str
    commands: list[tuple[str, list[str]]] = field(default_factory=list)   # (label, argv)
    outputs: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    env_names: list[str] = field(default_factory=list)      # passed via process env, never in argv
    src_volume: Optional[str] = None                         # shared clone volume to purge around the job
    timeout_s: int = 0
    ok_exit_codes: list[int] = field(default_factory=lambda: [0])
    output_specs: list[dict] = field(default_factory=list)
    stdout_to: dict[str, str] = field(default_factory=dict)  # step label -> file name in the run folder


def slug(text: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", text).strip("_")[:80] or "target"


class Resolver:
    """Resolves {{placeholders}}. Secrets are always masked (dry-run only)."""

    def __init__(self, asset: Asset, tool: str, target: str, out: str,
                 secrets: Secrets, mask: bool = True):
        self.asset, self.tool, self.target, self.out = asset, tool, target, out
        self.secrets, self.mask = secrets, mask

    def get(self, key: str) -> Optional[str]:
        if key == "target":
            return self.target
        if key == "out":
            return self.out
        if key == "asset.name":
            return self.asset.name
        if key == "asset.repo_ref":
            return self.asset.targets.get("repo_ref") or "main"
        if key == "asset.wazuh_agents":
            return str(self.asset.targets.get("wazuh_agents") or [])
        if key.startswith("secret."):
            name = key.split(".", 1)[1]
            if name == "repo_clone_url":
                return self._clone_url()
            val = self.secrets.get(name)
            return ("***" if self.mask else val) if val else None
        if key.startswith("opts."):
            parts = key.split(".")
            if key == "opts.zap.exclude_config":          # URL regexes -> ZAP global exclude settings
                ex = (self.asset.tool_options.get("zap") or {}).get("exclude") or []
                return " ".join(
                    f"-config globalexcludeurl.url_list.url({i}).regex={rx} "
                    f"-config globalexcludeurl.url_list.url({i}).enabled=true"
                    for i, rx in enumerate(ex)) or None
            node = self.asset.tool_options
            for p in parts[1:]:
                node = node.get(p) if isinstance(node, dict) else None
            if node in (None, "", [], {}):
                return None
            return node if isinstance(node, str) else ",".join(map(str, node)) if isinstance(node, list) else str(node)
        raise RenderError(f"unknown placeholder {{{{{key}}}}}")

    def _clone_url(self) -> Optional[str]:
        repo = self.asset.targets.get("repo")
        if not repo:
            return None
        token = self.secrets.get("GITHUB_TOKEN")
        u = urlparse(repo)
        if not token:
            return repo
        cred = "***" if self.mask else token
        return f"{u.scheme}://x-access-token:{cred}@{u.netloc}{u.path}"


def _value(r: Resolver, key: str, default: Optional[str]) -> Optional[str]:
    v = r.get(key)
    if v in (None, "") and default is not None:
        return default.strip()
    return v


def render_text(text: str, r: Resolver) -> str:
    def _sub(m: re.Match) -> str:
        v = _value(r, m.group(1), m.group(2))
        if v is None or (v == "" and m.group(2) is None):
            raise RenderError(f"{{{{{m.group(1)}}}}} resolves to nothing in {text!r}")
        return v
    return PLACEHOLDER.sub(_sub, text)


def render_args(args: list[str], r: Resolver, warnings: list[str]) -> list[str]:
    """Placeholders may carry a default ({{opts.zap.scan_minutes|180}}). An optional placeholder
    (secret.*, opts.*) without value or default is dropped with its flag; so is an argument that
    renders to nothing but whitespace."""
    out: list[str] = []

    def drop(a: str, why: str) -> None:
        note = f"{why}: argument {a!r} dropped"
        if out and out[-1].startswith("-") and not a.startswith("-"):
            note += f" together with its flag {out.pop()}"
        warnings.append(note)

    for a in args:
        ms = list(PLACEHOLDER.finditer(a))
        if not ms:
            out.append(a)
            continue
        missing = [m.group(1) for m in ms if m.group(2) is None and r.get(m.group(1)) in (None, "")]
        if missing:
            if not all(k.startswith(OPTIONAL_PREFIXES) for k in missing):
                raise RenderError(f"required placeholder(s) {missing} resolve to nothing in {a!r}")
            drop(a, f"{', '.join(missing)} not set")
            continue
        rendered = PLACEHOLDER.sub(lambda m: _value(r, m.group(1), m.group(2)) or "", a).strip()
        if not rendered:
            drop(a, "renders to nothing")
            continue
        out.append(rendered)
    return out


def targets_for(asset: Asset, profile: Profile, only: Optional[str] = None,
                field_name: Optional[str] = None) -> list[str]:
    """Concrete target values for a profile (after validation)."""
    value = asset.targets.get(field_name or profile.applies_to)
    items = value if isinstance(value, list) else ([value] if value else [])
    if not items:
        raise RenderError(f"asset {asset.name} has no {field_name or profile.applies_to}")
    validator = TARGET_VALIDATORS.get(profile.applies_to)
    for it in items:
        if validator and not validator(it):
            raise RenderError(f"refusing invalid target {it!r}")
    if only:
        if only not in items:
            raise RenderError(f"--target {only!r} is not one of {items}")
        return [only]
    if isinstance(value, list) and not profile.foreach:
        return [",".join(items)]                 # one job for the whole list (e.g. GVM)
    return items


def build_plan(asset: Asset, manifest: Manifest, profile_name: str, target: str,
               secrets: Secrets, data_dir: Path, now: Optional[datetime] = None,
               mask: bool = True) -> Plan:
    profile = manifest.profiles[profile_name]
    now = now or datetime.now()
    out_dir = (data_dir / "runs" / now.strftime("%Y%m%d") / asset.name /
               manifest.name / profile_name / slug(target))
    plan = Plan(asset.name, manifest.name, profile_name, profile.env, target, out_dir,
                manifest.runner)
    res = Resolver(asset, manifest.name, target, "/out", secrets, mask=mask)
    plan.ok_exit_codes = list(manifest.ok_exit_codes)
    if manifest.limits.get("timeout"):
        plan.timeout_s = parse_duration(str(manifest.limits["timeout"]))
    override = (asset.tool_options.get(manifest.name) or {}).get("timeout_minutes")
    if isinstance(override, int) and not isinstance(override, bool) and override > 0:
        plan.timeout_s = override * 60                 # per-asset limit, e.g. a slow WordPress site
    engagement = f"{manifest.name}-{profile.env}"

    # outputs (the import mapping we would send to Dojo / Dependency-Track)
    for o in profile.outputs:
        plan.output_specs.append({
            "file": o.file, "sink": o.sink, "scan_type": o.dojo_scan_type,
            "test_title": render_text(o.test_title or "{{target}}", res) if o.sink == "defectdojo" else None,
            "project": render_text(o.project, res) if o.project else None,
            "engagement": engagement, "empty_content": o.empty_content,
            "fail_if_json_keys": list(o.fail_if_json_keys)})
        if o.sink == "defectdojo":
            plan.outputs.append(
                f"{o.file} -> DefectDojo reimport: product={asset.name} engagement={engagement} "
                f"scan_type={o.dojo_scan_type!r} test_title={render_text(o.test_title or '{{target}}', res)!r} "
                f"close_old_findings=true")
        else:
            plan.outputs.append(
                f"{o.file} -> Dependency-Track: project={render_text(o.project or '', res)!r}")

    if manifest.runner != "docker":
        plan.notes += _describe_non_docker(manifest, profile_name, asset)
        return plan

    limits = manifest.limits
    uses_src = any("/src" in a for s in profile.steps for a in s.args)
    base = ["docker", "run", "--rm"]
    if limits.get("cpu"):
        base += ["--cpus", str(limits["cpu"])]
    if limits.get("memory"):
        base += ["--memory", str(limits["memory"])]
    for v in manifest.volumes:
        base += ["-v", f"{v['name']}:{v['mount']}"]
    unset_env = []
    for name in manifest.env:
        if secrets.get(name):
            base += ["-e", name]
            plan.env_names.append(name)
        else:
            unset_env.append(name)
    if unset_env:
        plan.notes.append(f"optional env not set, not passed: {', '.join(unset_env)}")
    if uses_src:
        plan.src_volume = f"aspm-src-{slug(asset.name)}"
        base += ["-v", f"{plan.src_volume}:/src"]

    for p in manifest.prepare:
        argv = base + ["-v", f"{out_dir}:/out", manifest.image or ""] + \
            render_args(p["args"], res, plan.warnings)
        plan.commands.append(("prepare", argv))
    for s in profile.steps:
        mount = s.workdir_mount or "/out"
        argv = base + ["-v", f"{out_dir}:{mount}"]
        if s.workdir_mount:
            argv += ["-w", s.workdir_mount]
        argv += [s.image or manifest.image or ""]
        argv += render_args(s.args, res, plan.warnings)
        plan.commands.append((s.name, argv))
        if s.stdout_to:
            if not re.fullmatch(r"[A-Za-z0-9._-]+", s.stdout_to) or s.stdout_to.startswith("."):
                raise RenderError(f"step {s.name!r}: stdout_to must be a plain file name, got {s.stdout_to!r}")
            plan.stdout_to[s.name] = s.stdout_to
    plan.notes.append(f"timeout {plan.timeout_s // 60} min{' (asset override)' if plan.timeout_s != parse_duration(str(limits['timeout'])) else ''}"
                      f"; success exit codes {manifest.ok_exit_codes}" if limits.get("timeout") else
                      f"success exit codes {manifest.ok_exit_codes}")
    if manifest.window:
        plan.notes.append(f"start window {manifest.window} (scheduler timezone)")
    return plan


def _describe_non_docker(m: Manifest, profile_name: str, asset: Asset) -> list[str]:
    p = m.profiles[profile_name]
    if m.runner == "gmp":
        g = (p.model_extra or {}).get("gmp", {})
        return [f"runner=gmp (Greenbone, on demand): compose project "
                f"{(m.model_extra or {}).get('stack', {}).get('compose_project')}",
                f"scan config={g.get('scan_config')!r} port list={g.get('port_list')!r}",
                "flow: compose up -> wait feeds -> create target/task -> poll -> "
                "fetch XML -> delete -> compose down (always)",
                "execution arrives in phase 6c"]
    src = (m.model_extra or {}).get("source", {})
    return [f"runner=http_pull: index {src.get('index')!r} on the Wazuh indexer",
            f"agents: {asset.targets.get('wazuh_agents')}",
            "normalize to Dojo Generic Findings JSON; execution arrives in phase 6d"]


def format_plan(plan: Plan) -> str:
    lines = [f"JOB  {plan.asset} / {plan.tool} / {plan.profile}   env={plan.env}  runner={plan.runner}",
             f"     target : {plan.target}",
             f"     out dir: {plan.out_dir}"]
    for i, (label, argv) in enumerate(plan.commands, 1):
        lines.append(f"  [{i}] {label}")
        lines.append("      " + shlex.join(argv) + (f"  > {plan.out_dir}/{plan.stdout_to[label]}"
                                                   if label in plan.stdout_to else ""))
    if plan.outputs:
        lines.append("  outputs:")
        lines += [f"    - {o}" for o in plan.outputs]
    for n in plan.notes:
        lines.append(f"  note: {n}")
    for w in plan.warnings:
        lines.append(f"  WARNING: {w}")
    return "\n".join(lines)
