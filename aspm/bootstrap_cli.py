"""`aspm bootstrap run`: first-run configuration of DefectDojo and Dependency-Track (see bootstrap.py).

Passwords and tokens are read from environment variables so they never appear in `ps` output:
  BOOTSTRAP_DOJO_ADMIN_USER / BOOTSTRAP_DOJO_ADMIN_PASSWORD   (bundled DefectDojo)
  BOOTSTRAP_DT_ADMIN_PASSWORD                                  (bundled Dependency-Track)
  BOOTSTRAP_SMTP_USER / BOOTSTRAP_SMTP_PASSWORD                (the SMTP account; also given to Dependency-Track)
  DOJO_TOKEN / DT_TOKEN                                        (kept when still valid)
"""
from __future__ import annotations

import os

import typer

from .bootstrap import BootstrapError, Options, Smtp, run_bootstrap, write_env_file

bootstrap_app = typer.Typer(help="First-run setup of DefectDojo and Dependency-Track (used by setup.sh)",
                            no_args_is_help=True)


@bootstrap_app.command("run")
def run(
    dojo_url: str = typer.Option("", help="DefectDojo URL as seen from this container"),
    dt_url: str = typer.Option("", help="Dependency-Track API URL as seen from this container"),
    dojo_url_for_dt: str = typer.Option("", help="DefectDojo URL as seen from the Dependency-Track container"),
    env_out: str = typer.Option("", help="write KEY=VALUE lines (tokens) to this file, mode 600"),
    service_account: bool = typer.Option(True, "--service-account/--no-service-account"),
    service_role: str = typer.Option("Writer", help="global role of the service account: Writer (scans) or Maintainer (also creates/edits assets)"),
    insecure: bool = typer.Option(False, help="do not verify TLS certificates of Dojo"),
    timeout_min: int = typer.Option(20, help="how long to wait for each service to come up"),
    smtp_host: str = typer.Option("", help="SMTP server (empty = no e-mail configuration)"),
    smtp_port: int = typer.Option(587),
    smtp_security: str = typer.Option("starttls", help="starttls | ssl | none"),
    smtp_sender: str = typer.Option("", help="From address"),
    admin_emails: str = typer.Option("", help="comma separated administrator addresses (notifications and alerts go there)"),
    osv_all: bool = typer.Option(True, "--osv-all/--no-osv-all", help="enable Google OSV advisories for every ecosystem"),
):
    """Configure the freshly started services and print what was done and what is left to do by hand."""
    env = os.environ.get
    opts = Options(
        dojo_url=dojo_url, dojo_admin_user=env("BOOTSTRAP_DOJO_ADMIN_USER", "admin"),
        dojo_admin_password=env("BOOTSTRAP_DOJO_ADMIN_PASSWORD", ""), dojo_token=env("DOJO_TOKEN", ""),
        service_account=service_account, service_role=service_role, dt_url=dt_url, dt_admin_password=env("BOOTSTRAP_DT_ADMIN_PASSWORD", ""),
        dt_token=env("DT_TOKEN", ""), dojo_url_for_dt=dojo_url_for_dt, dojo_verify_tls=not insecure,
        timeout_s=timeout_min * 60, osv_all=osv_all,
        admin_emails=[x.strip() for x in admin_emails.split(",") if x.strip()],
        smtp=Smtp(host=smtp_host, port=smtp_port, security=smtp_security, user=env("BOOTSTRAP_SMTP_USER", ""),
                  password=env("BOOTSTRAP_SMTP_PASSWORD", ""), sender=smtp_sender) if smtp_host else None)
    try:
        res = run_bootstrap(opts, say=lambda m: typer.echo(m))
    except BootstrapError as e:
        typer.secho(f"bootstrap failed: {e}", fg="red", err=True)
        raise typer.Exit(1)
    for n in res.notes:
        typer.echo(f"  done: {n}")
    for m in res.manual:
        typer.secho(f"  MANUAL: {m}", fg="yellow")
    if env_out:
        write_env_file(env_out, res.env)
        typer.echo(f"  tokens written to {env_out} (mode 600)")
