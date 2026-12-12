"""Typer commands for asset management: `aspm assets add | edit | scans | scan-add | scan-remove | pause | resume | tag`.

Thin layer: parses options, builds the Env (Dojo client, the scheduler's own validator, the terminal) and calls asset_ops.
"""
from __future__ import annotations

from typing import List, Optional

import typer

from . import asset_admin as A
from . import asset_ops as O
from .assets import build_assets
from .dojo import DojoClient, DojoError
from .state import connect
from .sync import sync_assets


class TyperIO(A.IO):
    def say(self, text: str = "") -> None:
        typer.echo(text)

    def ask(self, question: str, default: str = "") -> str:
        return typer.prompt(question, default=default, show_default=bool(default))

    def yesno(self, question: str, default: bool = True) -> bool:
        return typer.confirm(question, default=default)


def _parse_cadence(items) -> dict:
    out = {}
    for it in items or []:
        tool, _, every = it.partition("=")
        if not tool or not _:
            raise typer.BadParameter(f"--cadence expects tool=7d (or tool= to remove), got {it!r}")
        out[tool.strip()] = every.strip() or None
    return out


def register_asset_admin(assets_app: typer.Typer, get_settings, get_manifests) -> None:
    """Attach the commands to `aspm assets`. get_settings(ctx) and get_manifests(settings) come from cli.py."""

    def make_env(ctx: typer.Context, ask_token: bool) -> O.Env:
        s = get_settings(ctx)
        manifests, _ = get_manifests(s)
        try:
            if ask_token:
                token = typer.prompt("DefectDojo administrator API token (used for this command only, never stored)", hide_input=True)
                client = DojoClient(s.dojo.url, token, s.dojo.verify_tls)
            else:
                client = DojoClient.from_settings(s)
        except DojoError as e:
            typer.secho(f"Dojo error: {e}", fg="red", err=True)
            raise typer.Exit(1)
        return O.Env(manifests=manifests, cadence_defaults=dict(s.cadence_defaults), client=client, io=TyperIO(),
                     validate=lambda products, ptypes: build_assets(products, ptypes, manifests, s),
                     refresh=lambda: sync_assets(s, connect(s.state_db), client, manifests))

    def run(fn, *a, **kw):
        try:
            rc = fn(*a, **kw)
        except DojoError as e:
            typer.secho(f"Dojo error: {e}", fg="red", err=True)
            raise typer.Exit(1)
        raise typer.Exit(rc)

    def TOKEN():
        return typer.Option(False, "--ask-token", help="prompt for an administrator's DefectDojo API token for this command only (not stored)")

    @assets_app.command("add")
    def assets_add(
        ctx: typer.Context,
        kind: Optional[str] = typer.Option(None, "--kind", help="app | server (asked when omitted)"),
        name: Optional[str] = typer.Option(None, "--name", help="lowercase letters, digits, hyphens"),
        criticality: str = typer.Option("", "--criticality", help="very high | high | medium | low | very low"),
        description: str = typer.Option("", "--description"),
        prod_url: str = typer.Option("", "--prod-url"),
        preprod_url: str = typer.Option("", "--preprod-url"),
        repo: str = typer.Option("", "--repo", help="https://github.com/owner/name"),
        repo_ref: str = typer.Option("", "--repo-ref", help="branch or tag (default main)"),
        image: Optional[List[str]] = typer.Option(None, "--image", help="container image; repeat for several"),
        host: Optional[List[str]] = typer.Option(None, "--host", help="IP or host name; repeat for several"),
        server: Optional[List[str]] = typer.Option(None, "--server", help="existing server asset this app runs on; repeatable"),
        wazuh_agent: str = typer.Option("", "--wazuh-agent"),
        wordpress: bool = typer.Option(False, "--wordpress", help="adds type:wordpress (WPScan applies, Trivy is skipped)"),
        scan: Optional[List[str]] = typer.Option(None, "--scan", help="scan tool to enable (scan:<tool>); repeatable"),
        tag: Optional[List[str]] = typer.Option(None, "--tag", help="extra tag; repeatable"),
        cadence: Optional[List[str]] = typer.Option(None, "--cadence", help="tool=7d; repeatable"),
        yes: bool = typer.Option(False, "--yes", "-y", help="no questions: create from the options given"),
        dry_run: bool = typer.Option(False, "--dry-run", help="validate and show what would be created"),
        force: bool = typer.Option(False, "--force", help="create even if the scheduler reports errors"),
        ask_token: bool = TOKEN(),
    ):
        """Create an asset (a DefectDojo product) with its tags and scan settings. Without options it asks everything."""
        if yes and (not kind or not name):
            typer.secho("--yes needs at least --kind and --name", fg="red", err=True)
            raise typer.Exit(2)
        spec = A.AssetSpec(kind=(kind or "").lower(), name=name or "", criticality=(criticality or "").lower(), description=description,
                           prod_url=prod_url, preprod_url=preprod_url, repo=repo, repo_ref=repo_ref, images=list(image or []),
                           hosts=list(host or []), servers=list(server or []), wazuh_agent=wazuh_agent, wordpress=wordpress,
                           scans=list(scan or []), extra_tags=[t.lower() for t in (tag or [])], cadence=_parse_cadence(cadence))
        if yes and not spec.criticality:
            spec.criticality = "medium"
        run(O.do_add, make_env(ctx, ask_token), spec, not yes, dry_run, force)

    @assets_app.command("edit")
    def assets_edit(
        ctx: typer.Context, name: str = typer.Argument(..., help="asset name"),
        criticality: Optional[str] = typer.Option(None, "--criticality"),
        description: Optional[str] = typer.Option(None, "--description", help="replaces the free text above the ---aspm--- block"),
        prod_url: Optional[str] = typer.Option(None, "--prod-url", help='"" removes it'),
        preprod_url: Optional[str] = typer.Option(None, "--preprod-url"),
        repo: Optional[str] = typer.Option(None, "--repo"),
        repo_ref: Optional[str] = typer.Option(None, "--repo-ref"),
        wazuh_agent: Optional[str] = typer.Option(None, "--wazuh-agent"),
        add_image: Optional[List[str]] = typer.Option(None, "--add-image"),
        remove_image: Optional[List[str]] = typer.Option(None, "--remove-image"),
        add_host: Optional[List[str]] = typer.Option(None, "--add-host"),
        remove_host: Optional[List[str]] = typer.Option(None, "--remove-host"),
        add_server: Optional[List[str]] = typer.Option(None, "--add-server"),
        remove_server: Optional[List[str]] = typer.Option(None, "--remove-server"),
        cadence: Optional[List[str]] = typer.Option(None, "--cadence", help="tool=7d to set, tool= to remove; repeatable"),
        force: bool = typer.Option(False, "--force"),
        ask_token: bool = TOKEN(),
    ):
        """Change an asset's targets, criticality or description. Text outside the ---aspm--- block is preserved."""
        run(O.do_edit, make_env(ctx, ask_token), name, criticality=criticality, description=description, force=force,
            prod_url=prod_url, preprod_url=preprod_url, repo=repo, repo_ref=repo_ref, wazuh_agent=wazuh_agent,
            add_images=list(add_image or []), remove_images=list(remove_image or []),
            add_hosts=list(add_host or []), remove_hosts=list(remove_host or []),
            add_servers=list(add_server or []), remove_servers=list(remove_server or []), cadence=_parse_cadence(cadence))

    @assets_app.command("scans")
    def assets_scans(ctx: typer.Context, name: str = typer.Argument(...),
                     interactive: bool = typer.Option(False, "--interactive", "-i", help="toggle scans on and off by number"),
                     ask_token: bool = TOKEN()):
        """Show which scans an asset has and which could run; -i lets you switch them on and off."""
        run(O.do_scans, make_env(ctx, ask_token), name, interactive)

    @assets_app.command("scan-add")
    def assets_scan_add(ctx: typer.Context, name: str = typer.Argument(...), tools: List[str] = typer.Argument(..., help="tool names"),
                        force: bool = typer.Option(False, "--force"), ask_token: bool = TOKEN()):
        """Enable scans on an asset (adds the scan:<tool> tags)."""
        run(O.do_scan_change, make_env(ctx, ask_token), name, add=tools, force=force)

    @assets_app.command("scan-remove")
    def assets_scan_remove(ctx: typer.Context, name: str = typer.Argument(...),
                           tools: Optional[List[str]] = typer.Argument(None, help="tool names"),
                           all_scans: bool = typer.Option(False, "--all", help="remove every scan:<tool> tag"),
                           ask_token: bool = TOKEN()):
        """Stop particular scans on an asset (removes the scan:<tool> tags). Findings already in Dojo are kept."""
        if not tools and not all_scans:
            typer.secho("name the tools to remove, or use --all", fg="red", err=True)
            raise typer.Exit(2)
        run(O.do_scan_change, make_env(ctx, ask_token), name, remove=tools or [], remove_all=all_scans)

    @assets_app.command("pause")
    def assets_pause(ctx: typer.Context, name: str = typer.Argument(...), ask_token: bool = TOKEN()):
        """Stop ALL scans of an asset without losing its settings (adds scan:off)."""
        run(O.do_pause, make_env(ctx, ask_token), name, True)

    @assets_app.command("resume")
    def assets_resume(ctx: typer.Context, name: str = typer.Argument(...), ask_token: bool = TOKEN()):
        """Undo `pause` (removes scan:off)."""
        run(O.do_pause, make_env(ctx, ask_token), name, False)

    @assets_app.command("tag")
    def assets_tag(ctx: typer.Context, name: str = typer.Argument(...),
                   add: Optional[List[str]] = typer.Option(None, "--add"), remove: Optional[List[str]] = typer.Option(None, "--remove"),
                   ask_token: bool = TOKEN()):
        """Add or remove free-form tags (team:payments ...). scan:* and kind:* tags have their own commands."""
        run(O.do_tags, make_env(ctx, ask_token), name, add=add or [], remove=remove or [])
