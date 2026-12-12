"""Orchestrator alert emails (to the support list), de-duplicated, always logged to a file.

Also hosts smtp_send(), the one place that talks SMTP: alert emails (Notifier) and the executive
report email (report_mail) both use it.
"""
from __future__ import annotations

import logging
import os
import smtplib
import socket
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from typing import Callable, Optional

from .models import Settings
from .state import alert_last_sent, connect, now_iso, record_alert

log = logging.getLogger("aspm.notify")


def _connect_ipv4_first(host, port, timeout, source_address):
    """Try IPv4 addresses first and report EVERY failed address (plain smtplib reports only the
    first error, which hid 'connection refused' behind an IPv6 'network unreachable')."""
    infos = socket.getaddrinfo(host, port, 0, socket.SOCK_STREAM)
    infos.sort(key=lambda i: 0 if i[0] == socket.AF_INET else 1)
    errors = []
    for _family, _type, _proto, _canon, addr in infos:
        try:
            return socket.create_connection((addr[0], addr[1]), timeout, source_address)
        except OSError as e:
            errors.append(f"{addr[0]}: {e.strerror or e}")
    raise OSError("; ".join(errors) or f"no address found for {host}")


class _SMTP(smtplib.SMTP):
    """SMTP (port 587, STARTTLS) with the IPv4-first, all-errors connection."""

    def _get_socket(self, host, port, timeout):
        return _connect_ipv4_first(host, port, timeout, self.source_address)


class _SMTPSSL(smtplib.SMTP_SSL):
    """SMTP over implicit TLS (port 465) with the same connection logic."""

    def _get_socket(self, host, port, timeout):
        sock = _connect_ipv4_first(host, port, timeout, self.source_address)
        return self.context.wrap_socket(sock, server_hostname=self._host)


def smtp_send(cfg: dict, msg: EmailMessage, smtp_factory: Optional[Callable] = None) -> None:
    """Deliver one message with the `notify.smtp` settings.
    Port 465 (or smtp.ssl: true) = implicit TLS; 587 = plain connect + STARTTLS (smtp.starttls:
    false turns that off). Login uses the user_env / password_env environment variables when
    both are set. An injected smtp_factory (tests) is used as given."""
    smtp = cfg["smtp"]
    port = int(smtp.get("port", 587))
    use_ssl = bool(smtp.get("ssl", port == 465))
    factory = smtp_factory or (_SMTPSSL if use_ssl else _SMTP)
    with factory(smtp["host"], port, timeout=30) as s:
        if smtp.get("starttls", True) and not use_ssl:
            s.starttls()
        user = os.environ.get(smtp.get("user_env", "SMTP_USER"))
        pwd = os.environ.get(smtp.get("password_env", "SMTP_PASSWORD"))
        if user and pwd:
            s.login(user, pwd)
        s.send_message(msg)


class Notifier:
    def __init__(self, settings: Settings, smtp_factory: Optional[Callable] = None,
                 cooldown_h: int = 24):
        self.settings = settings
        self.smtp_factory = smtp_factory
        self.cooldown = timedelta(hours=cooldown_h)
        self.last_error: Optional[str] = None

    # -- configuration ---------------------------------------------------
    @property
    def cfg(self) -> dict:
        return self.settings.notify or {}

    def configured(self) -> bool:
        smtp = self.cfg.get("smtp") or {}
        to = self.cfg.get("to") or []
        host = str(smtp.get("host", ""))
        return bool(host) and "example" not in host and bool(to) \
            and not any("example" in str(t) for t in to)

    # -- sending ---------------------------------------------------------
    def send(self, key: str, subject: str, body: str, force: bool = False) -> str:
        """Returns 'sent' | 'logged' (no SMTP configured) | 'deduped' | 'failed'."""
        conn = connect(self.settings.state_db)
        try:
            last = alert_last_sent(conn, key)
            if last and not force and datetime.now(timezone.utc) - last < self.cooldown:
                return "deduped"
            self._append_log(key, subject, body)
            if not self.configured():
                record_alert(conn, key, subject)
                log.warning("ALERT (email not configured): %s", subject)
                return "logged"
            try:
                self._smtp_send(subject, body)
            except Exception as e:                       # SMTP down: try again next time
                self.last_error = f"{type(e).__name__}: {e}"
                log.error("alert email failed (%s): %s", subject, e)
                return "failed"
            record_alert(conn, key, subject)
            return "sent"
        finally:
            conn.close()

    def _smtp_send(self, subject: str, body: str) -> None:
        msg = EmailMessage()
        msg["Subject"] = f"[ASPM] {subject}"
        msg["From"] = self.cfg.get("sender", "aspm@localhost")
        msg["To"] = ", ".join(self.cfg["to"])
        msg.set_content(body)
        smtp_send(self.cfg, msg, self.smtp_factory)

    def _append_log(self, key: str, subject: str, body: str) -> None:
        try:
            self.settings.data_dir.mkdir(parents=True, exist_ok=True)
            with open(self.settings.data_dir / "alerts.log", "a") as fh:
                fh.write(f"{now_iso()} [{key}] {subject}\n{body}\n---\n")
        except OSError:
            pass
