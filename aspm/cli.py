"""ASPM command line interface (Typer)."""
from __future__ import annotations

import json
import logging
import shutil
import signal
import subprocess
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

import typer

from . import __version__
from .assets import build_assets, content_hash, read_assets_json, write_assets_json
from .config import Secrets, default_config_path, load_settings, redacted
from .dojo import DojoClient, DojoError
from .dtrack import DTrackClient, DTrackError
from .enrich import Enricher, sync_severity_enabled
from .feeds import FeedError, feed_ages, load_feeds, refresh_feeds
from .manifests import load_manifests
from .models import Settings
from .cleanup import purge_old_runs
from .gate import GateError
from .notify import Notifier
from .scheduler import Scheduler, Services, evaluate, expand_jobs
from .state import job_history
from .sync import sync_assets
from .pipeline import execute_with_retries
from .render import RenderError, build_plan, format_plan, targets_for
from .runner_docker import DockerRunner
from .scoring import (SEVERITY_CVSS, apply_guard, band_rank, band_tag, normalize_severity,
                      score_cve, score_noncve)
from .state import connect, get_run, list_runs, upsert_asset_cache

app = typer.Typer(help="ASPM - Application Security Posture Management orchestrator",
                  no_args_is_help=True, add_completion=False)
assets_app = typer.Typer(help="Asset sync and validation", no_args_is_help=True)
tools_app = typer.Typer(help="Tool manifests", no_args_is_help=True)
schedule_app = typer.Typer(help="Schedule inspection", no_args_is_help=True)
config_app = typer.Typer(help="Configuration", no_args_is_help=True)
runs_app = typer.Typer(help="Run history", no_args_is_help=True)
enrich_app = typer.Typer(help="EPSS/KEV enrichment and priority scoring", no_args_is_help=True)
notify_app = typer.Typer(help="Alert emails", no_args_is_help=True)
app.add_typer(assets_app, name="assets")
app.add_typer(tools_app, name="tools")
app.add_typer(schedule_app, name="schedule")
app.add_typer(config_app, name="config")
app.add_typer(runs_app, name="runs")
app.add_typer(enrich_app, name="enrich")
app.add_typer(notify_app, name="notify")


def make_runner():
    """Factory kept separate so tests can swap in a fake runner."""
    return DockerRunner()


@app.callback()
def main(ctx: typer.Context,
         config: Path = typer.Option(default_config_path(), "--config", "-c",
                                     help="Path to aspm.yml (env ASPM_CONFIG)")):
    ctx.obj = {"config": config}


def _settings(ctx: typer.Context) -> Settings:
    try:
        return load_settings(ctx.obj["config"])
    except Exception as e:
        typer.secho(f"Cannot load config: {e}", fg="red", err=True)
        raise typer.Exit(2)


def _manifests(settings: Settings):
    manifests, errors = load_manifests(settings.tools_dir)
    for f, e in errors.items():
        typer.secho(f"manifest {f}: {e}", fg="yellow", err=True)
    return manifests, errors


def _load_assets(settings: Settings):
    if not settings.assets_file.exists():
        typer.secho("No assets.json yet. Run: aspm assets sync", fg="red", err=True)
        raise typer.Exit(1)
    return read_assets_json(settings.assets_file)


def _fetch_and_build(settings: Settings):
    manifests, _ = _manifests(settings)
    try:
        client = DojoClient.from_settings(settings)
        products, ptypes = client.products(), client.product_type_names()
    except DojoError as e:
        typer.secho(f"Dojo error: {e}", fg="red", err=True)
        raise typer.Exit(1)
    return products, build_assets(products, ptypes, manifests, settings)


# ------------------------------------------------------------------ assets
@assets_app.command("sync")
def assets_sync(ctx: typer.Context):
    """Fetch products from Dojo and write data/assets.json."""
    s = _settings(ctx)
    manifests, _ = _manifests(s)
    try:
        assets = sync_assets(s, connect(s.state_db), DojoClient.from_settings(s), manifests)
    except DojoError as e:
        typer.secho(f"Dojo error: {e}", fg="red", err=True)
        raise typer.Exit(1)
    bad = [a for a in assets if a.errors]
    jobs = sum(len(a.schedule) for a in assets)
    typer.echo(f"Synced {len(assets)} assets, {jobs} scheduled jobs -> {s.assets_file}")
    for a in bad:
        typer.secho(f"  INVALID {a.name} (skipped): " + " | ".join(a.errors), fg="red")


@assets_app.command("validate")
def assets_validate(ctx: typer.Context):
    """Check every product in Dojo (live). Exit 1 if any has errors."""
    s = _settings(ctx)
    _, assets = _fetch_and_build(s)
    errs = 0
    for a in assets:
        for e in a.errors:
            typer.secho(f"ERROR   {a.name}: {e}", fg="red")
            errs += 1
        for w in a.warnings:
            typer.secho(f"warning {a.name}: {w}", fg="yellow")
    typer.echo(f"{len(assets)} assets checked, {errs} error(s).")
    raise typer.Exit(1 if errs else 0)


@assets_app.command("list")
def assets_list(ctx: typer.Context, as_json: bool = typer.Option(False, "--json")):
    """List assets from the last sync."""
    s = _settings(ctx)
    generated, assets = _load_assets(s)
    if as_json:
        typer.echo(json.dumps([json.loads(a.model_dump_json()) for a in assets], indent=2))
        return
    typer.echo(f"(synced {generated})")
    typer.echo(f"{'NAME':26}{'KIND':8}{'CRIT':11}{'JOBS':6}{'STATUS'}")
    for a in assets:
        status = "INVALID" if a.errors else ("off" if "scan:off" in a.tags else "ok")
        typer.echo(f"{a.name:26}{a.kind:8}{a.criticality:11}{len(a.schedule):<6}{status}")


@assets_app.command("show")
def assets_show(ctx: typer.Context, name: str):
    """Show one asset in full."""
    _, assets = _load_assets(_settings(ctx))
    for a in assets:
        if a.name == name:
            typer.echo(a.model_dump_json(indent=2))
            return
    typer.secho(f"asset {name!r} not found", fg="red", err=True)
    raise typer.Exit(1)


# ------------------------------------------------------------------- tools
@tools_app.command("list")
def tools_list(ctx: typer.Context):
    """List loaded manifests."""
    manifests, _ = _manifests(_settings(ctx))
    typer.echo(f"{'TOOL':10}{'RUNNER':11}{'IMAGE':44}PROFILES")
    for m in manifests.values():
        typer.echo(f"{m.name:10}{m.runner:11}{(m.image or '-'):44}{', '.join(m.profiles)}")


@tools_app.command("validate")
def tools_validate(ctx: typer.Context):
    """Validate all manifests. Exit 1 on errors."""
    s = _settings(ctx)
    manifests, errors = load_manifests(s.tools_dir)
    for f, e in errors.items():
        typer.secho(f"FAIL {f}: {e}", fg="red")
    for name in manifests:
        typer.secho(f"OK   {name}", fg="green")
    raise typer.Exit(1 if errors else 0)


# ---------------------------------------------------------------- schedule
@schedule_app.command("list")
def schedule_list(ctx: typer.Context):
    """Show every scheduled job derived from assets + manifests."""
    generated, assets = _load_assets(_settings(ctx))
    typer.echo(f"(synced {generated})")
    typer.echo(f"{'ASSET':26}{'TOOL':9}{'PROFILE':13}{'ENV':9}{'TARGET':14}EVERY")
    for a in assets:
        for j in a.schedule:
            typer.echo(f"{a.name:26}{j.tool:9}{j.profile:13}{j.env:9}{j.target:14}{j.every}")


@schedule_app.command("due")
def schedule_due(ctx: typer.Context, only_due: bool = typer.Option(False, "--only-due")):
    """For every job: would the scheduler start it now, and if not, why not?"""
    s = _settings(ctx)
    manifests, _ = _manifests(s)
    _, assets = _load_assets(s)
    jobs, warns = expand_jobs(assets, manifests)
    conn = connect(s.state_db)
    now = datetime.now(timezone.utc)
    typer.echo(f"{'ASSET':20}{'TOOL':8}{'PROFILE':10}{'TARGET':34}{'ACTION':7} REASON")
    for j in jobs:
        d = evaluate(j, job_history(conn, *j.key), now, s)
        if only_due and d.action != "run":
            continue
        typer.echo(f"{j.asset.name:20}{j.tool:8}{j.profile:10}{j.target[:32]:34}{d.action:7} {d.reason}")
    for w in warns:
        typer.secho(f"warning: {w}", fg="yellow")


# --------------------------------------------------------------------- run
def _execute_entries(s: Settings, manifests, assets, asset_name: str, tool: str,
                     profile: Optional[str], target: Optional[str], dry_run: bool,
                     no_import: bool, retries: int, force: bool) -> int:
    a = next((x for x in assets if x.name == asset_name), None)
    if not a:
        typer.secho(f"asset {asset_name!r} not found", fg="red", err=True)
        return 1
    if a.errors:
        typer.secho(f"asset {asset_name} is invalid: {' | '.join(a.errors)}", fg="red", err=True)
        return 1
    m = manifests.get(tool)
    if not m:
        typer.secho(f"no manifest for tool {tool!r}", fg="red", err=True)
        return 1
    entries = [j for j in a.schedule if j.tool == tool and (not profile or j.profile == profile)]
    if not entries:
        typer.secho(f"{asset_name} has no scheduled {tool} profile"
                    f"{' ' + profile if profile else ''} (check its tags and targets)",
                    fg="red", err=True)
        return 1
    secrets = Secrets(s.secrets_file)
    exit_code = 0
    dojo = conn = runner = enricher = dtrack = None
    if not dry_run:
        conn = connect(s.state_db)
        runner = make_runner()
        if not no_import:
            try:
                dojo = DojoClient.from_settings(s)
            except DojoError as e:
                typer.secho(f"Dojo error: {e} (use --no-import to skip importing)", fg="red", err=True)
                return 1
            try:
                dtrack = DTrackClient.from_settings(s)
            except DTrackError as e:
                typer.secho(f"note: Dependency-Track upload disabled ({e})", fg="yellow")
            try:
                enricher = Enricher(dojo, load_feeds(s), conn, sync_severity_enabled(s))
            except FeedError:
                typer.secho("note: no EPSS/KEV cache yet, findings will not be enriched "
                            "(run: aspm enrich refresh)", fg="yellow")
    try:
        for j in entries:
            prof = m.profiles[j.profile]
            for t in targets_for(a, prof, target, j.target):
                if dry_run:
                    typer.echo(format_plan(build_plan(a, m, j.profile, t, secrets, s.data_dir)))
                    typer.echo("")
                    continue
                typer.echo(f"Running {asset_name} / {tool} / {j.profile} / {t} ...")
                res = execute_with_retries(retries=retries, settings=s, conn=conn, secrets=secrets,
                                           asset=a, manifest=m, profile_name=j.profile, target=t,
                                           runner=runner, dojo=dojo, do_import=not no_import,
                                           force=force, enricher=enricher, dtrack=dtrack,
                                           trigger="cli")
                color = "green" if res.status == "success" else "red"
                typer.secho(f"  [{res.status}] run {res.run_id} (attempt {res.attempt})", fg=color)
                for n in res.notes or []:
                    typer.echo(f"    {n}")
                if res.error:
                    typer.secho(f"    {res.error}", fg="red")
                    typer.echo(f"    log: aspm runs logs {res.run_id}")
                if res.status != "success":
                    exit_code = 1
    except RenderError as e:
        typer.secho(f"render error: {e}", fg="red", err=True)
        return 1
    except GateError as e:
        typer.secho(f"not started: {e} (use --force to override)", fg="yellow", err=True)
        return 1
    return exit_code


@app.command("run")
def run(ctx: typer.Context, asset: str,
        tool: str = typer.Option(..., "--tool", "-t"),
        profile: Optional[str] = typer.Option(None, "--profile", "-p"),
        target: Optional[str] = typer.Option(None, "--target"),
        dry_run: bool = typer.Option(False, "--dry-run", help="Print commands, run nothing"),
        no_import: bool = typer.Option(False, "--no-import", help="Scan but do not send to Dojo"),
        retries: int = typer.Option(0, "--retries", min=0, max=5,
                                    help="Retry failed runs (10 min, then 30 min apart)"),
        force: bool = typer.Option(False, "--force", help="Ignore the concurrency limits")):
    """Run a scan now: scan -> collect -> import into Dojo."""
    s = _settings(ctx)
    manifests, _ = _manifests(s)
    _, assets = _load_assets(s)
    raise typer.Exit(_execute_entries(s, manifests, assets, asset, tool, profile, target,
                                      dry_run, no_import, retries, force))


@app.command("sbom")
def sbom_refresh(ctx: typer.Context, action: str = typer.Argument(..., help="refresh"),
                 asset: str = typer.Argument(...)):
    """aspm sbom refresh <asset>: rerun the Trivy jobs (they regenerate and upload the SBOMs)."""
    if action != "refresh":
        typer.secho("usage: aspm sbom refresh <asset>", fg="red", err=True)
        raise typer.Exit(2)
    s = _settings(ctx)
    manifests, _ = _manifests(s)
    _, assets = _load_assets(s)
    raise typer.Exit(_execute_entries(s, manifests, assets, asset, "trivy", None, None,
                                      False, False, 0, False))


# -------------------------------------------------------------------- runs
@runs_app.command("list")
def runs_list(ctx: typer.Context, asset: Optional[str] = None, tool: Optional[str] = None,
              limit: int = typer.Option(20, "--limit", "-n")):
    """Recent runs."""
    s = _settings(ctx)
    rows = list_runs(connect(s.state_db), asset, tool, limit)
    typer.echo(f"{'ID':>4}  {'STATUS':8} {'ASSET':20}{'TOOL':8}{'PROFILE':10}{'FINDINGS':>9}  STARTED")
    for r in rows:
        f = "-" if r["findings_total"] is None else r["findings_total"]
        typer.echo(f"{r['id']:>4}  {r['status']:8} {r['asset']:20}{r['tool']:8}"
                   f"{r['profile']:10}{f:>9}  {r['started'] or ''}")


@runs_app.command("show")
def runs_show(ctx: typer.Context, run_id: int):
    """All details of one run."""
    r = get_run(connect(_settings(ctx).state_db), run_id)
    if not r:
        typer.secho(f"run {run_id} not found", fg="red", err=True)
        raise typer.Exit(1)
    for k in r.keys():
        typer.echo(f"{k:15} {r[k]}")


@runs_app.command("logs")
def runs_logs(ctx: typer.Context, run_id: int):
    """Print the run log (commands with masked secrets + tool output)."""
    r = get_run(connect(_settings(ctx).state_db), run_id)
    log = Path(r["raw_path"]) / "run.log" if r and r["raw_path"] else None
    if not log or not log.exists():
        typer.secho("no log found for this run", fg="red", err=True)
        raise typer.Exit(1)
    typer.echo(log.read_text(errors="replace"))


@runs_app.command("retry")
def runs_retry(ctx: typer.Context, run_id: int, no_import: bool = typer.Option(False, "--no-import")):
    """Run the same asset/tool/profile/target again."""
    s = _settings(ctx)
    r = get_run(connect(s.state_db), run_id)
    if not r:
        typer.secho(f"run {run_id} not found", fg="red", err=True)
        raise typer.Exit(1)
    manifests, _ = _manifests(s)
    _, assets = _load_assets(s)
    raise typer.Exit(_execute_entries(s, manifests, assets, r["asset"], r["tool"], r["profile"],
                                      r["target"], False, no_import, 0, False))


# ------------------------------------------------------------------ enrich
@enrich_app.command("refresh")
def enrich_refresh(ctx: typer.Context):
    """Download the EPSS and CISA KEV feeds into the local cache."""
    s = _settings(ctx)
    try:
        for m in refresh_feeds(s, connect(s.state_db)):
            typer.echo(m)
    except FeedError as e:
        typer.secho(f"Feed refresh failed: {e}", fg="red", err=True)
        raise typer.Exit(1)


@enrich_app.command("run")
def enrich_run(ctx: typer.Context,
               dry_run: bool = typer.Option(False, "--dry-run", help="Compute and show, change nothing"),
               refresh: bool = typer.Option(True, "--refresh/--no-refresh",
                                            help="Refresh feeds first (default)")):
    """Score every open finding and write EPSS/KEV/priority back to Dojo."""
    s = _settings(ctx)
    conn = connect(s.state_db)
    if refresh:
        try:
            for m in refresh_feeds(s, conn):
                typer.echo(m)
        except FeedError as e:
            typer.secho(f"Feed refresh failed ({e}); continuing with the cache", fg="yellow")
    try:
        feeds = load_feeds(s)
        dojo = DojoClient.from_settings(s)
    except (FeedError, DojoError) as e:
        typer.secho(str(e), fg="red", err=True)
        raise typer.Exit(1)
    _, assets = _load_assets(s)
    try:
        st = Enricher(dojo, feeds, conn, sync_severity_enabled(s)).run_all(assets, dry_run=dry_run)
    except DojoError as e:
        typer.secho(f"Dojo error: {e}", fg="red", err=True)
        raise typer.Exit(1)
    typer.echo(("[dry-run] " if dry_run else "") + st.summary())
    for line in st.samples:
        typer.echo("  " + line)
    raise typer.Exit(1 if st.patch_errors else 0)


@enrich_app.command("status")
def enrich_status(ctx: typer.Context):
    """Age and size of the cached feeds."""
    s = _settings(ctx)
    conn = connect(s.state_db)
    ages = feed_ages(conn)
    if not ages:
        typer.echo("no feeds fetched yet (run: aspm enrich refresh)")
    for r in conn.execute("SELECT feed, fetched_at, record_count FROM feed_state"):
        typer.echo(f"{r['feed']:6} {r['record_count']:>8} records, fetched {r['fetched_at']} "
                   f"({ages[r['feed']]:.1f} h ago)")
    row = conn.execute("SELECT count(*) c, max(updated) u FROM enrich_state").fetchone()
    typer.echo(f"enriched findings tracked: {row['c']} (last update {row['u']})")


@enrich_app.command("explain")
def enrich_explain(ctx: typer.Context,
                   severity: str = typer.Option(..., "--severity", help="critical|high|medium|low|info"),
                   weight: int = typer.Option(3, "--weight", min=1, max=5, help="asset criticality 1-5"),
                   cve: Optional[str] = typer.Option(None, "--cve"),
                   cvss: Optional[float] = typer.Option(None, "--cvss")):
    """Show how a score is computed (uses the cached feeds for --cve)."""
    sev = normalize_severity(severity)
    if cve:
        feeds = load_feeds(_settings(ctx))
        c = cve.upper()
        e, k = feeds.epss.get(c), feeds.kev.get(c)
        pct = e[1] if e else 0.0
        base = cvss if cvss is not None else SEVERITY_CVSS[sev]
        score = score_cve(base, pct, bool(k), weight)
        typer.echo(f"{c}: cvss={base} epss={e[0] if e else 'n/a'} percentile={e[1] if e else 'n/a'} "
                   f"KEV={'yes (' + str(k['date']) + ')' if k else 'no'}")
    else:
        score = score_noncve(sev, weight)
        typer.echo("no CVE: severity-based fallback")
    raw = band_rank(score)
    final = apply_guard(raw, sev)
    typer.echo(f"score {score:.1f} -> raw band p{raw}; after guard (tool severity {sev}) -> {band_tag(final)}")


# ------------------------------------------------------------ daemon etc.
@app.command("daemon")
def daemon(ctx: typer.Context, once: bool = typer.Option(False, "--once",
           help="Run a single scheduling pass, wait for the jobs it started, then exit")):
    """Run the scheduler (what the systemd service runs)."""
    s = _settings(ctx)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    sched = Scheduler(s, Services(s))
    if once:
        summary = sched.tick()
        typer.echo(f"started {len(summary['started'])} job(s); system: {summary['system'] or 'none'}; "
                   f"waiting: {summary['waiting']}; not executable yet: {summary['skipped']}")
        sched.close(wait_s=None)
        return
    stop = threading.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stop.set())
    sched.run_forever(stop)


@app.command("cleanup")
def cleanup(ctx: typer.Context, dry_run: bool = typer.Option(False, "--dry-run")):
    """Delete raw outputs older than retention.raw_outputs_days and prune old run history."""
    s = _settings(ctx)
    r = purge_old_runs(s, DockerRunner(), dry_run=dry_run)
    typer.echo(("[dry-run] would remove" if dry_run else "removed") +
               f" {len(r['removed'])} day folder(s) ({r['bytes'] / 1e6:.1f} MB), kept {r['kept']}"
               + ("" if dry_run else f", pruned {r['history_rows']} old run record(s)"))
    for name in r["failed"]:
        typer.secho(f"could not delete {name} (check permissions)", fg="red")
    raise typer.Exit(1 if r["failed"] else 0)


@notify_app.command("test")
def notify_test(ctx: typer.Context):
    """Send a test alert email to the configured support list."""
    s = _settings(ctx)
    n = Notifier(s)
    if not n.configured():
        typer.secho("Email is not configured: set notify.smtp.host / notify.to in config/aspm.yml "
                    "(example.com values count as unconfigured). The alert was only logged to "
                    "data/alerts.log.", fg="yellow")
    result = n.send("test", "Test alert", "This is a test alert from the ASPM orchestrator.", force=True)
    typer.echo(f"result: {result}")
    if result == "failed":
        typer.secho(f"reason: {n.last_error}", fg="red")
        host = (s.notify.get("smtp") or {}).get("host", "?")
        port = (s.notify.get("smtp") or {}).get("port", 587)
        err = (n.last_error or "").lower()
        if "google.com" in str(host) and "gmail" not in str(host):
            typer.echo("hint: Gmail's SMTP server is smtp.gmail.com (not smtp.google.com).")
        if "unreachable" in err or "timed out" in err or "refused" in err or "resolution" in err:
            typer.echo(f"hint: this VM cannot open a connection to {host}:{port}. Check outbound "
                       f"firewall rules/DNS (try: nc -vz {host} {port}). Many cloud providers block "
                       f"outbound SMTP; port 465 or a relay may be needed.")
        elif "authentication" in err or "535" in err or "username" in err:
            typer.echo("hint: login rejected. With Gmail use an App Password (needs 2-Step "
                       "Verification), and SMTP_USER must be the full address.")
        elif not (__import__("os").environ.get(s.notify.get("smtp", {}).get("password_env", "SMTP_PASSWORD"))):
            typer.echo("hint: SMTP_PASSWORD is not set in this shell.")
    raise typer.Exit(0 if result in ("sent", "logged") else 1)


# ------------------------------------------------------------------ doctor
@app.command("doctor")
def doctor(ctx: typer.Context):
    """Check config, manifests, Dojo, Docker, disk and secrets."""
    results: list[tuple[str, str, str]] = []

    def add(level: str, name: str, detail: str = ""):
        results.append((level, name, detail))

    try:
        s = load_settings(ctx.obj["config"])
        add("OK", "config", str(ctx.obj["config"]))
    except Exception as e:
        add("FAIL", "config", str(e))
        _print_doctor(results)
        raise typer.Exit(1)

    manifests, merr = load_manifests(s.tools_dir)
    add("FAIL" if merr else "OK", "manifests",
        "; ".join(f"{f}: {e}" for f, e in merr.items()) if merr
        else f"{len(manifests)} valid ({', '.join(manifests)})")

    try:
        s.data_dir.mkdir(parents=True, exist_ok=True)
        conn = connect(s.state_db)
        conn.execute("SELECT 1 FROM runs LIMIT 1")
        add("OK", "state db", str(s.state_db))
    except Exception as e:
        add("FAIL", "state db", str(e))

    try:
        n = DojoClient.from_settings(s).ping()
        add("OK", "defectdojo", f"{s.dojo.url} reachable, token valid, {n} product(s) visible")
    except DojoError as e:
        add("FAIL", "defectdojo", str(e))

    if not s.dtrack:
        add("OK", "dependency-trk", "not enabled (SBOMs are kept, nothing is uploaded)")
    else:
        try:
            n = DTrackClient.from_settings(s).ping()
            add("OK", "dependency-trk", f"{s.dtrack['url']} reachable, key valid, {n} project(s)")
        except DTrackError as e:
            add("WARN", "dependency-trk", str(e))

    docker = shutil.which("docker")
    if not docker:
        add("WARN", "docker", "docker CLI not found in PATH (needed from phase 3)")
    else:
        try:
            p = subprocess.run([docker, "version", "--format", "{{.Server.Version}}"],
                               capture_output=True, text=True, timeout=10)
            add("OK" if p.returncode == 0 else "WARN", "docker",
                p.stdout.strip() or p.stderr.strip()[:120])
        except Exception as e:
            add("WARN", "docker", str(e))

    try:
        du = shutil.disk_usage(s.data_dir)
        pct = du.used / du.total * 100
        add("WARN" if pct > 85 else "OK", "disk", f"{pct:.0f}% used on data volume")
    except Exception as e:
        add("WARN", "disk", str(e))

    add("OK" if Notifier(s).configured() else "WARN", "alert email",
        "SMTP + recipients configured" if Notifier(s).configured()
        else "not configured (alerts only go to data/alerts.log)")
    sec = Secrets(s.secrets_file)
    add("OK", "secrets file", str(s.secrets_file) if sec.exists()
        else "not used (credentials come from the environment / .env)")
    for name, tool, why in (("WPSCAN_API_TOKEN", "wpscan", "WPScan returns no vulnerability data without it"),
                            ("GITHUB_TOKEN", "trivy", "needed to clone private repos for Trivy")):
        if tool not in manifests:
            continue
        add("OK" if sec.get(name) or name == "GITHUB_TOKEN" else "WARN", name,
            "set" if sec.get(name) else f"not set - {why}")
    w = {n: sec.get(n) for n in ("WAZUH_INDEXER_URL", "WAZUH_USER", "WAZUH_PASS")}
    if "wazuh" not in manifests:
        pass
    elif not all(w.values()):
        add("WARN", "wazuh indexer", "WAZUH_INDEXER_URL / WAZUH_USER / WAZUH_PASS not all set "
                                     "(needed for the Wazuh pull)")
    else:
        try:
            from .pull import PullError, tls_setting, wazuh_ping
            n = wazuh_ping(w["WAZUH_INDEXER_URL"], w["WAZUH_USER"], w["WAZUH_PASS"], verify=tls_setting(s))
            add("OK" if n else "WARN", "wazuh indexer",
                f"reachable, {n} vulnerability document(s) visible" + ("" if n else " (is the agent reporting?)"))
        except PullError as e:
            add("WARN", "wazuh indexer", str(e))
    g = s.gvm or {}
    if "gvm" not in manifests:
        pass
    elif not g:
        add("WARN", "gvm", "not configured (add a `gvm:` block to config/aspm.yml to use GVM)")
    else:
        cf = Path(g.get("compose_dir") or "") / "docker-compose.yml"
        creds = bool(sec.get("GVM_USER") and sec.get("GVM_PASS"))
        try:
            import gvm  # noqa: F401
            lib = True
        except ImportError:
            lib = False
        problems = [m for ok, m in ((cf.exists(), f"{cf} not found"), (creds, "GVM_USER/GVM_PASS not set"),
                                    (lib, "python-gvm not installed (pip install python-gvm)")) if not ok]
        add("WARN" if problems else "OK", "gvm",
            "; ".join(problems) if problems else "configured (the stack is started on demand for each scan)")
    try:
        ages = feed_ages(connect(s.state_db))
        if not ages:
            add("WARN", "epss/kev feeds", "not fetched yet (aspm enrich refresh)")
        else:
            old_h = max(ages.values())
            add("WARN" if old_h > 72 else "OK", "epss/kev feeds",
                f"oldest feed {old_h:.0f} h old" + (" - STALE (>3 days)" if old_h > 72 else ""))
    except Exception as e:
        add("WARN", "epss/kev feeds", str(e))
    add("OK" if s.assets_file.exists() else "WARN", "assets.json",
        str(s.assets_file) if s.assets_file.exists() else "not yet synced (aspm assets sync)")

    _print_doctor(results)
    raise typer.Exit(1 if any(r[0] == "FAIL" for r in results) else 0)


def _print_doctor(results):
    color = {"OK": "green", "WARN": "yellow", "FAIL": "red"}
    for level, name, detail in results:
        typer.secho(f"[{level:4}] ", fg=color[level], nl=False)
        typer.echo(f"{name:14} {detail}")


# ------------------------------------------------------------------ config
@config_app.command("show")
def config_show(ctx: typer.Context):
    """Print the effective configuration with sensitive values hidden."""
    s = _settings(ctx)
    typer.echo(json.dumps(redacted(json.loads(s.model_dump_json(by_alias=True,
               exclude={"root"}))), indent=2))


@app.command("version")
def version():
    """Print the version."""
    typer.echo(f"aspm {__version__}")

from .report_cli import report_app
app.add_typer(report_app, name="report")

from .bootstrap_cli import bootstrap_app
app.add_typer(bootstrap_app, name="bootstrap")

from .assets_admin_cli import register_asset_admin
register_asset_admin(assets_app, _settings, _manifests)
