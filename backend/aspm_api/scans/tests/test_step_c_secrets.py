"""Security ruling on secrets: values are read-only, in memory, never logged or returned; a switch turns the
credentials file off; an unreadable file falls back to the environment plus token patterns."""
import logging
import os
import time
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient
from fastapi import FastAPI

from aspm.state import append_event, now_iso, set_run_stage, update_run

from aspm_api.scans import deps
from aspm_api.scans.redaction import Redactor
from aspm_api.scans.router import router
from aspm_api.scans.runtime import OrchestratorRuntime
from aspm_api.scans.limits import StreamLimiter
from aspm_api.scans.service import ScanService
from aspm_api.scans.stream import StreamSettings
from .conftest import ASSETS, MANIFESTS
from .test_step_a_mapping import new_request, start_run

DOJO = "dojo-token-value-111111"
GVM = "gvm-password-222222"
SMTP = "smtp-pass-333333"
ENV_TOKEN = "env-token-value-444444"
CREDS = f"""secrets:
  DOJO_TOKEN: {DOJO}
credentials:
  gvm:
    username: admin
    password: {GVM}
  smtp:
    pass: {SMTP}
"""


@pytest.fixture(autouse=True)
def clean_env(monkeypatch):
    monkeypatch.delenv("ASPM_API_REDACT_FROM_SECRETS_FILE", raising=False)
    monkeypatch.setenv("ASPM_TEST_API_TOKEN", ENV_TOKEN)


@pytest.fixture
def creds_file(tmp_path):
    f = tmp_path / "credentials.yml"
    f.write_text(CREDS)
    return f


def runtime(tmp_path, creds_file):
    return OrchestratorRuntime(settings=SimpleNamespace(secrets_file=creds_file, data_dir=tmp_path / "data",
                                                        retention={}))


def test_reads_every_value_of_the_credentials_file_and_the_environment(tmp_path, creds_file):
    vals = runtime(tmp_path, creds_file).secret_values()
    for v in (DOJO, GVM, SMTP, ENV_TOKEN):
        assert v in vals


def test_the_switch_turns_the_file_off_but_keeps_the_environment(tmp_path, creds_file, monkeypatch):
    monkeypatch.setenv("ASPM_API_REDACT_FROM_SECRETS_FILE", "false")
    vals = runtime(tmp_path, creds_file).secret_values()
    assert DOJO not in vals and GVM not in vals and ENV_TOKEN in vals
    monkeypatch.setenv("ASPM_API_REDACT_FROM_SECRETS_FILE", "true")
    assert DOJO in runtime(tmp_path, creds_file).secret_values()


@pytest.mark.parametrize("content", ["::: not yaml :::\n\t- [", None])
def test_an_unreadable_file_falls_back_and_never_fails(tmp_path, content, caplog):
    f = tmp_path / "credentials.yml"
    if content is None:
        f.mkdir()                                               # a directory: unreadable as a file
    else:
        f.write_text(content + f"\nsecret: {DOJO}")
    with caplog.at_level(logging.DEBUG):
        vals = runtime(tmp_path, f).secret_values()
    assert ENV_TOKEN in vals and DOJO not in vals
    assert DOJO not in caplog.text and GVM not in caplog.text       # the log carries the error class only


def test_a_missing_file_is_fine(tmp_path):
    assert ENV_TOKEN in runtime(tmp_path, tmp_path / "nope.yml").secret_values()


def test_rotated_secrets_are_picked_up(tmp_path, creds_file):
    rt = runtime(tmp_path, creds_file)
    assert DOJO in rt.secret_values()
    creds_file.write_text(CREDS.replace(DOJO, "rotated-dojo-token-99999999"))
    os.utime(creds_file, ns=(time.time_ns(), time.time_ns() + 10**9))
    vals = rt.secret_values()
    assert "rotated-dojo-token-99999999" in vals and DOJO not in vals


def test_no_value_is_logged_in_any_scenario(tmp_path, creds_file, caplog):
    with caplog.at_level(logging.DEBUG):
        rt = runtime(tmp_path, creds_file)
        rt.secret_values()
        creds_file.write_text("broken: [")
        rt.secret_values()
    for v in (DOJO, GVM, SMTP, ENV_TOKEN):
        assert v not in caplog.text


# ---- a secret placed in a log line, an event or an error never leaves the API ---------------------------------

@pytest.fixture
def secured(tmp_path, creds_file, db_path, audit, links, runs_dir):
    import sqlite3
    rt = runtime(tmp_path, creds_file)

    def connect():
        c = sqlite3.connect(str(db_path), timeout=10)
        c.row_factory = sqlite3.Row
        return c
    service = ScanService(connect=connect, assets=lambda: ASSETS, manifests=lambda: MANIFESTS, audit=audit,
                          links=links, redact=Redactor(rt.secret_values), runs_dir=lambda: runs_dir,
                          raw_retention_days=lambda: 14)
    app = FastAPI()
    app.include_router(router, prefix="/api/v1")
    app.dependency_overrides[deps.get_scan_service] = lambda: service
    app.dependency_overrides[deps.scans_read] = lambda: None
    app.dependency_overrides[deps.get_current_user] = lambda: {"id": "user-uuid-1"}
    app.dependency_overrides[deps.get_stream_limiter] = lambda: StreamLimiter(5)
    app.dependency_overrides[deps.get_stream_settings] = lambda: StreamSettings(0.05, 0.1, 5.0, 10)
    return TestClient(app), rt


def test_secrets_never_leave_through_logs_events_or_errors(secured, conn, runs_dir):
    client, _ = secured
    d = runs_dir / "20261206" / "billing-portal" / "n"
    d.mkdir(parents=True)
    d.joinpath("run.log").write_text(
        f"dojo {DOJO}\ngvm {GVM}\nsmtp {SMTP}\nenv {ENV_TOKEN}\nplain line\n")
    req = new_request(conn)
    rid = start_run(conn, req, raw_path=str(d))
    msg = f"failed using {GVM} and {ENV_TOKEN}"
    set_run_stage(conn, rid, req["id"], "running", f"stage with {SMTP}")
    update_run(conn, rid, status="failed", finished=now_iso(), error=msg)
    append_event(conn, "req-1", "scan.failed", {"status": "failed", "stage": "running", "error_code": "UPSTREAM",
                                                "error": msg, "reason": DOJO})
    bodies = [client.get("/api/v1/scans/req-1/logs").text, client.get("/api/v1/scans/req-1").text,
              client.get("/api/v1/scans").text, client.get("/api/v1/jobs/req-1/events").text]
    assert "plain line" in bodies[0]
    assert "scan.failed" in bodies[3] and "scan.stage_changed" in bodies[3]       # the stream really carried the events
    assert "***" in bodies[0] and "***" in bodies[3]
    for body in bodies:
        for v in (DOJO, GVM, SMTP, ENV_TOKEN):
            assert v not in body


def test_with_the_file_switched_off_patterns_and_environment_still_apply(secured, conn, runs_dir, monkeypatch):
    client, _ = secured
    monkeypatch.setenv("ASPM_API_REDACT_FROM_SECRETS_FILE", "false")
    d = runs_dir / "20261206" / "billing-portal" / "n"
    d.mkdir(parents=True)
    d.joinpath("run.log").write_text(f"token={DOJO}\nenv {ENV_TOKEN}\nAuthorization: Bearer abcdefghijklmnop99\n")
    start_run(conn, new_request(conn), raw_path=str(d))
    text = client.get("/api/v1/scans/req-1/logs").json()["data"]["text"]
    assert DOJO not in text and ENV_TOKEN not in text and "abcdefghijklmnop99" not in text


# ---- Compose mode: the API container does NOT mount secrets/ (coordinator note, WP6) ----------------------------

@pytest.fixture
def compose(tmp_path, db_path, audit, links, runs_dir, monkeypatch):
    """No credentials file at all (not mounted); the API process knows only its own environment."""
    import sqlite3
    monkeypatch.setenv("DOJO_TOKEN", "api-own-dojo-token-5555")           # a variable the API container really has
    rt = OrchestratorRuntime(settings=SimpleNamespace(secrets_file=tmp_path / "not-mounted" / "credentials.yml",
                                                      data_dir=tmp_path / "data", retention={}))

    def connect():
        c = sqlite3.connect(str(db_path), timeout=10)
        c.row_factory = sqlite3.Row
        return c
    service = ScanService(connect=connect, assets=lambda: ASSETS, manifests=lambda: MANIFESTS, audit=audit,
                          links=links, redact=Redactor(rt.secret_values), runs_dir=lambda: runs_dir,
                          raw_retention_days=lambda: 14)
    return service, rt


def test_compose_mode_masks_environment_secrets_and_secret_shaped_text(compose, conn, runs_dir):
    service, rt = compose
    assert "api-own-dojo-token-5555" in rt.secret_values() and DOJO not in rt.secret_values()
    d = runs_dir / "20261206" / "billing-portal" / "n"
    d.mkdir(parents=True)
    d.joinpath("run.log").write_text(
        "using api-own-dojo-token-5555 for upload\n"                       # a value the API knows (environment)
        "password=hunter2hunter2\n"                                        # secret-shaped: caught by a pattern
        "Authorization: Bearer abcdefghijklmnop777\n"
        "https://scanner:s3cretPass@internal.local/x\n"
        "ordinary line\n")
    start_run(conn, new_request(conn), raw_path=str(d))
    text = service.read_log("req-1")["text"]
    for leaked in ("api-own-dojo-token-5555", "hunter2hunter2", "abcdefghijklmnop777", "s3cretPass"):
        assert leaked not in text
    assert "ordinary line" in text


def test_compose_mode_known_limit_a_bare_secret_the_api_does_not_know_cannot_be_matched(compose, conn, runs_dir):
    """DOCUMENTED LIMIT, not a goal: a secret that appears in a scanner log line WITHOUT a recognisable shape and
    that is NOT in the API's own environment cannot be matched by value. The orchestrator already masks the
    secrets it injects into commands; this test pins the API-side behaviour so nobody assumes more than it does."""
    service, _ = compose
    d = runs_dir / "20261206" / "billing-portal" / "n"
    d.mkdir(parents=True)
    d.joinpath("run.log").write_text(f"scanner printed {GVM} with no label\n")
    start_run(conn, new_request(conn), raw_path=str(d))
    assert GVM in service.read_log("req-1")["text"]                        # not masked: the API cannot know it
