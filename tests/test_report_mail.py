"""Phase 8 step 2: the report email (bilingual body, two PDF attachments, safety checks)."""
from datetime import date, datetime, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

from aspm import report_metrics as M
from aspm.report_mail import (ReportMailError, build_message, check_ready, recipients,
                              send_report)
from aspm.report_sample import sample_inputs

TDIR = Path(__file__).resolve().parent.parent / "templates" / "report"
AS_OF = date(2026, 10, 28)
NOW = datetime(2026, 10, 28, 9, 0, tzinfo=timezone.utc)
DIRECTORS = ["exec.director@corp.org", "general.director@corp.org"]


def settings(**over):
    base = dict(notify={"smtp": {"host": "smtp.gmail.com", "port": 587, "user_env": "T_SMTP_USER",
                                 "password_env": "T_SMTP_PASSWORD"}, "sender": "aspm@corp.org",
                        "to": ["support@corp.org"]},
                report={"recipients": DIRECTORS, "languages": ["en", "fr"]})
    base.update(over)
    return SimpleNamespace(**base)


@pytest.fixture(scope="module")
def report():
    return M.build_report(**sample_inputs(AS_OF, NOW), as_of=AS_OF, now=NOW,
                          period=M.make_period("quarter", AS_OF))


@pytest.fixture
def pdfs(tmp_path):
    out = {}
    for lang in ("en", "fr"):
        p = tmp_path / f"aspm-report-2026-Q3-{lang}.pdf"
        p.write_bytes(b"%PDF-1.4 fake " + lang.encode())
        out[lang] = p
    return out


class FakeSMTP:
    instances = []

    def __init__(self, host, port, timeout=0):
        self.host, self.port, self.sent, self.logged_in, self.tls = host, port, [], None, False
        FakeSMTP.instances.append(self)

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def starttls(self):
        self.tls = True

    def login(self, u, p):
        self.logged_in = (u, p)

    def send_message(self, m):
        self.sent.append(m)


@pytest.fixture(autouse=True)
def _reset():
    FakeSMTP.instances.clear()


def test_recipients_override_and_default():
    s = settings()
    assert recipients(s) == DIRECTORS
    assert recipients(s, ["me@corp.org"]) == ["me@corp.org"]
    assert recipients(settings(report={})) == []


def test_check_ready_rules():
    check_ready(settings(), DIRECTORS)
    with pytest.raises(ReportMailError, match="not configured"):
        check_ready(settings(notify={}), DIRECTORS)
    with pytest.raises(ReportMailError, match="not configured"):
        check_ready(settings(notify={"smtp": {"host": "smtp.example.com"}}), DIRECTORS)
    with pytest.raises(ReportMailError, match="no recipients"):
        check_ready(settings(), [])
    with pytest.raises(ReportMailError, match="invalid or placeholder"):
        check_ready(settings(), ["not-an-address"])
    with pytest.raises(ReportMailError, match="invalid or placeholder"):
        check_ready(settings(), ["ceo@example.com"])


def test_message_has_both_languages_and_two_pdfs(report, pdfs):
    m = build_message(settings(), report, pdfs, DIRECTORS, TDIR)
    assert m["To"] == ", ".join(DIRECTORS) and m["From"] == "aspm@corp.org"
    assert m["Subject"] == ("Confidential - Security Posture Report - Q3 2026 / "
                            "Confidentiel - Rapport de posture de sécurité - T3 2026")
    body = m.get_body(preferencelist=("plain",)).get_content()
    assert "Dear Directors," in body and "Madame, Monsieur," in body
    assert "Overall status: Action needed." in body and "État global : Action requise." in body
    assert "Attached: aspm-report-2026-Q3-en.pdf" in body
    assert "Pièce jointe : aspm-report-2026-Q3-fr.pdf" in body
    assert str(report["headline"]["open_p1p2"]) in body
    atts = list(m.iter_attachments())
    assert [a.get_filename() for a in atts] == ["aspm-report-2026-Q3-en.pdf",
                                                "aspm-report-2026-Q3-fr.pdf"]
    assert all(a.get_content_type() == "application/pdf" for a in atts)
    assert atts[0].get_content().startswith(b"%PDF")


def test_single_language_message(report, pdfs):
    m = build_message(settings(), report, {"fr": pdfs["fr"]}, DIRECTORS, TDIR)
    assert m["Subject"] == "Confidentiel - Rapport de posture de sécurité - T3 2026"
    assert "Dear Directors" not in m.get_body(preferencelist=("plain",)).get_content()
    assert len(list(m.iter_attachments())) == 1


def test_only_pdf_attachments(report, tmp_path):
    html = tmp_path / "r.html"
    html.write_text("<html></html>")
    with pytest.raises(ReportMailError, match="only PDF"):
        build_message(settings(), report, {"en": html}, DIRECTORS, TDIR)


def test_send_report_delivers_through_smtp(report, pdfs, monkeypatch):
    monkeypatch.setenv("T_SMTP_USER", "bot@gmail.com")
    monkeypatch.setenv("T_SMTP_PASSWORD", "app-pass")
    got = send_report(settings(), report, pdfs, TDIR, smtp_factory=FakeSMTP)
    assert got == DIRECTORS
    smtp = FakeSMTP.instances[0]
    assert (smtp.host, smtp.port, smtp.tls) == ("smtp.gmail.com", 587, True)
    assert smtp.logged_in == ("bot@gmail.com", "app-pass") and len(smtp.sent) == 1


def test_send_report_to_override_goes_only_there(report, pdfs):
    got = send_report(settings(), report, pdfs, TDIR, to=["me@corp.org"], smtp_factory=FakeSMTP)
    assert got == ["me@corp.org"] and FakeSMTP.instances[0].sent[0]["To"] == "me@corp.org"


def test_smtp_failure_becomes_report_mail_error(report, pdfs):
    class Boom(FakeSMTP):
        def send_message(self, m):
            raise OSError("Network is unreachable")
    with pytest.raises(ReportMailError, match="email failed: OSError: Network is unreachable"):
        send_report(settings(), report, pdfs, TDIR, smtp_factory=Boom)


def test_nothing_is_sent_when_not_ready(report, pdfs):
    with pytest.raises(ReportMailError):
        send_report(settings(report={}), report, pdfs, TDIR, smtp_factory=FakeSMTP)
    assert FakeSMTP.instances == []
