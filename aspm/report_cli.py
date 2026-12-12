"""`aspm report ...` commands (phase 8). Registered in cli.py with two lines:

    from .report_cli import report_app
    app.add_typer(report_app, name="report")
"""
from __future__ import annotations

from datetime import date, datetime, timezone
from pathlib import Path
from typing import Optional

import typer

from .report_render import ReportError, generate

report_app = typer.Typer(help="Executive report (PDF, English and French)", no_args_is_help=True)


def _fail(msg: str, code: int = 1):
    typer.secho(msg, fg="red", err=True)
    raise typer.Exit(code)


@report_app.command("generate")
def report_generate(
        ctx: typer.Context,
        period: Optional[str] = typer.Option(None, "--period",
                                             help="quarter | month | 90d. Default: report.cadence "
                                                  "(quarterly -> quarter, monthly -> month). "
                                                  "quarter/month = the last COMPLETED one; 90d = last 90 days"),
        lang: str = typer.Option("both", "--lang", help="en, fr or both"),
        out: Optional[Path] = typer.Option(None, "--out", help="Output folder (default data/reports)"),
        as_of: Optional[str] = typer.Option(None, "--as-of", help="Report date YYYY-MM-DD (default today)"),
        sample: bool = typer.Option(False, "--sample",
                                    help="Use built-in sample data to preview layout and palette"),
        html_only: bool = typer.Option(False, "--html-only", help="Write HTML instead of PDF"),
        send: bool = typer.Option(False, "--send",
                                  help="Email the PDFs to report.recipients (or to --to)"),
        to: Optional[list[str]] = typer.Option(None, "--to",
                                               help="With --send: send only to this address "
                                                    "(repeatable). Use it to test before the directors.")):
    """Generate the executive report (one file per language) into data/reports; optionally email it."""
    if to and not send:
        _fail("--to only makes sense together with --send", 2)
    if send and html_only:
        _fail("--send needs PDFs: remove --html-only", 2)
    if send and sample and not to:
        _fail("Refusing to email SAMPLE data to the directors. Add --to you@yourdomain to test.", 2)
    from .config import load_settings
    from .dojo import DojoError
    from .report_job import build, default_period_kind, pick_langs, templates_dir
    from .report_mail import ReportMailError, send_report
    from .report_metrics import make_period
    try:
        s = load_settings(ctx.obj["config"])
    except Exception as e:
        _fail(f"Cannot load config: {e}", 2)
    try:
        day = date.fromisoformat(as_of) if as_of else datetime.now(timezone.utc).date()
    except ValueError:
        _fail(f"--as-of must be YYYY-MM-DD (got {as_of!r})", 2)
    now = datetime.now(timezone.utc) if not as_of else \
        datetime.combine(day, datetime.min.time(), tzinfo=timezone.utc)
    try:
        period = period or default_period_kind(s)
        p = make_period(period, day)
    except (ValueError, ReportError) as e:
        _fail(str(e), 2)
    try:
        langs = pick_langs(lang, s)
        report = build(s, period, day, now, sample=sample)
        tdir = templates_dir(s)
        paths = generate(report, langs, tdir, out or (s.data_dir / "reports"), html_only=html_only)
    except (DojoError, ReportError) as e:
        _fail(str(e))
    h, st = report["headline"], report["status"]["status"]
    typer.echo(f"status {st}; {h['open']} open issue(s), {h['open_p1p2']} P1/P2, {h['kev']} exploited, "
               f"{report['closed']} closed / {report['opened']} opened in {p.start} to {p.end}"
               + (" [SAMPLE DATA]" if sample else ""))
    for path in paths:
        typer.echo(f"written: {path}")
    if send:
        try:
            sent = send_report(s, report, dict(zip(langs, paths)), tdir, to=list(to) if to else None)
        except ReportMailError as e:
            _fail(f"Report generated but NOT emailed: {e}")
        typer.echo(f"emailed to: {', '.join(sent)}")
