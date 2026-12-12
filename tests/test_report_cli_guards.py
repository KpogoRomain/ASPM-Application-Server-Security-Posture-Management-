"""`aspm report generate` refuses unsafe flag combinations before doing any work."""
import pytest

typer = pytest.importorskip("typer")
from typer.testing import CliRunner  # noqa: E402

from aspm.report_cli import report_app  # noqa: E402

app = typer.Typer()
app.add_typer(report_app, name="report")
run = CliRunner().invoke


def test_sample_data_is_never_emailed_to_the_directors():
    r = run(app, ["report", "generate", "--sample", "--send"])
    assert r.exit_code == 2 and "Refusing to email SAMPLE data" in r.output


def test_to_requires_send():
    r = run(app, ["report", "generate", "--to", "me@corp.org"])
    assert r.exit_code == 2 and "--to only makes sense" in r.output


def test_send_needs_pdf_not_html():
    r = run(app, ["report", "generate", "--send", "--html-only", "--to", "me@corp.org"])
    assert r.exit_code == 2 and "remove --html-only" in r.output
