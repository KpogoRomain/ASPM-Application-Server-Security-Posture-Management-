"""Email the executive report (PDF, English + French) to the directors.

One message, one PDF attachment per language, bilingual body with the status and the three
headline sentences. Recipients come from `report.recipients` in aspm.yml (or an explicit override);
SMTP settings and the sender are the ones used by the alert emails (`notify:`).
"""
from __future__ import annotations

import re
from email.message import EmailMessage
from pathlib import Path
from typing import Callable, Optional

from .notify import smtp_send
from .report_render import ReportError, load_strings, period_label, sentences

_ADDR = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


class ReportMailError(Exception):
    pass


def recipients(settings, override: Optional[list[str]] = None) -> list[str]:
    raw = override if override else (settings.report or {}).get("recipients") or []
    return [str(a).strip() for a in raw if str(a).strip()]


def check_ready(settings, to: list[str]) -> None:
    smtp = (settings.notify or {}).get("smtp") or {}
    host = str(smtp.get("host", ""))
    if not host or "example" in host:
        raise ReportMailError("email is not configured: set notify.smtp.host in config/aspm.yml "
                              "(and SMTP_USER / SMTP_PASSWORD in the environment)")
    if not to:
        raise ReportMailError("no recipients: set report.recipients in config/aspm.yml or use --to")
    for a in to:
        if not _ADDR.match(a) or "example" in a.lower():
            raise ReportMailError(f"invalid or placeholder recipient address: {a!r}")


def build_message(settings, report: dict, files: dict[str, Path], to: list[str],
                  tdir: Path) -> EmailMessage:
    """files: {lang: pdf path}, in the order the languages should appear."""
    langs = list(files)
    strings = {lang: load_strings(tdir, lang) for lang in langs}
    subjects, blocks = [], []
    for lang in langs:
        S, path = strings[lang], files[lang]
        if path.suffix.lower() != ".pdf":
            raise ReportMailError(f"only PDF reports are emailed, got {path.name}")
        label = period_label(report["period"], S)
        subjects.append(S.t("mail.subject", period=label))
        status = S.t(f"status.{report['status']['status']}")
        blocks.append("\n".join([
            S.t("mail.greeting"), "",
            S.t("mail.intro", period=label), S.t("mail.status_line", status=status), "",
            *[f"- {x}" for x in sentences(report, S)], "",
            S.t("mail.attached", file=path.name), "", S.t("mail.signoff")]))
    msg = EmailMessage()
    msg["Subject"] = " / ".join(subjects)
    msg["From"] = (settings.notify or {}).get("sender", "aspm@localhost")
    msg["To"] = ", ".join(to)
    msg.set_content(("\n\n" + "-" * 40 + "\n\n").join(blocks))
    for lang in langs:
        msg.add_attachment(files[lang].read_bytes(), maintype="application", subtype="pdf",
                           filename=files[lang].name)
    return msg


def send_report(settings, report: dict, files: dict[str, Path], tdir: Path,
                to: Optional[list[str]] = None, smtp_factory: Optional[Callable] = None) -> list[str]:
    """Send the report; returns the recipients. Raises ReportMailError (nothing is retried here)."""
    rcpt = recipients(settings, to)
    check_ready(settings, rcpt)
    try:
        msg = build_message(settings, report, files, rcpt, tdir)
    except ReportError as e:
        raise ReportMailError(str(e)) from e
    try:
        smtp_send(settings.notify, msg, smtp_factory)
    except Exception as e:
        raise ReportMailError(f"email failed: {type(e).__name__}: {e}") from e
    return rcpt
