"""Step C routes over HTTP: reports and the command registry. Every 2xx body is validated against openapi.yaml.
Needs fastapi + httpx."""
import json
import threading
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from aspm_api.app import create_app
from aspm_api.commands.service import CommandService
from aspm_api.services.registry import Services
from aspm_api.settings import ApiSettings
from aspm_api.tests.factories import FakeReader, FakeRunner, InMemoryCommandStore
from aspm_api.tests.openapi_check import assert_conforms
from aspm_api.tests.stubs import stub_interfaces

P = "/api/v1"
PDF = b"%PDF-1.4 fake report bytes"
ALL = ("reports.read", "reports.download", "reports.generate", "commands.read", "commands.execute", "settings.read",
       "integrations.read", "assets.read", "assets.manage", "schedules.read")


def perms(*p, user=None):
    h = {"X-Test-Permissions": ",".join(p)}
    if user:
        h["X-Test-User"] = user
    return h


FULL = perms(*ALL)


@pytest.fixture
def reports_dir(tmp_path):
    d = tmp_path / "reports"
    d.mkdir()
    (d / "aspm-report-2026-Q3-en.pdf").write_bytes(PDF)
    (d / "aspm-report-2026-11-fr.html").write_bytes(b"<html><body>rapport</body></html>")
    return d


@pytest.fixture
def settings(tmp_path, contracts_dir):
    return ApiSettings(orchestrator_config=tmp_path / "aspm.yml", contracts_dir=contracts_dir)


def build(settings, reports_dir, runner=None, with_commands=True, env=None):
    store, runner = InMemoryCommandStore(), runner or FakeRunner()
    service = CommandService(store, config_path=Path("/cfg/aspm.yml"), runner=runner,
                             env={} if env is None else env, docker_check=lambda: True) if with_commands else None
    app = create_app(settings, interfaces=stub_interfaces(), reader=FakeReader(reports_dir=reports_dir),
                     services=Services(), commands=service)
    c = TestClient(app, raise_server_exceptions=False)
    c.store, c.runner, c.audit = store, runner, app.state.interfaces.audit_record.calls
    return c


@pytest.fixture
def client(settings, reports_dir):
    return build(settings, reports_dir)


def wait_done(c, run_id):
    for _ in range(200):
        if c.store.rows[run_id]["status"] in ("succeeded", "failed", "timed_out"):
            return c.store.rows[run_id]
        time.sleep(0.02)
    raise AssertionError("run did not finish")


# ------------------------------------------------------------------ authorization
GUARDED = [("get", "/reports", "reports.read"), ("get", "/reports/aspm-report-2026-Q3-en", "reports.read"),
           ("get", "/reports/aspm-report-2026-Q3-en/download", "reports.download"), ("post", "/reports", "reports.generate"),
           ("get", "/commands", "commands.read"), ("get", "/commands/doctor.run", "commands.read"),
           ("get", "/commands/runs/cmd-x", "commands.read"), ("post", "/commands/doctor.run/execute", "commands.read")]


@pytest.mark.parametrize("method,path,perm", GUARDED)
def test_routes_need_authentication_and_their_permission(client, method, path, perm):
    call = getattr(client, method)
    assert call(P + path).status_code == 401
    r = call(P + path, headers=perms("users.read"))
    assert r.status_code == 403 and r.json()["error"]["code"] == "FORBIDDEN"
    assert call(P + path, headers=perms(perm)).status_code != 403 or perm == "commands.read"


# ------------------------------------------------------------------ list, detail, download
def test_report_list_and_detail(client):
    r = client.get(P + "/reports?page_size=1", headers=FULL)
    assert r.status_code == 200
    assert_conforms(r.json(), "ReportFileListResponse")
    assert r.json()["meta"]["total"] == 2 and len(r.json()["data"]) == 1
    d = client.get(P + "/reports/aspm-report-2026-Q3-en", headers=FULL)
    assert_conforms(d.json(), "ReportFileResponse")
    assert d.json()["data"]["period_start"] == "2026-07-01" and d.json()["data"]["sample"] is False
    assert client.get(P + "/reports/aspm-report-2026-Q2-en", headers=FULL).status_code == 404


def test_download_pdf_by_id_with_audit_and_safe_headers(client):
    r = client.get(P + "/reports/aspm-report-2026-Q3-en/download", headers=FULL)
    assert r.status_code == 200 and r.content == PDF
    assert r.headers["content-type"] == "application/pdf"
    assert r.headers["content-disposition"].startswith("attachment") and "aspm-report-2026-Q3-en.pdf" in r.headers["content-disposition"]
    assert r.headers["x-content-type-options"] == "nosniff" and r.headers["cache-control"] == "no-store"
    assert client.audit[-1] == ("report.download", "report", "aspm-report-2026-Q3-en", "success", {"format": "pdf"})


def test_download_html_cannot_run_scripts_or_load_anything(client):
    r = client.get(P + "/reports/aspm-report-2026-11-fr/download", headers=FULL)
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/html")
    assert "default-src 'none'" in r.headers["content-security-policy"] and r.headers["content-disposition"].startswith("attachment")


@pytest.mark.parametrize("bad", ["..%2f..%2fetc%2fpasswd", "..", "aspm-report-2026-Q3-en.pdf", "aspm-report-2026-Q3-en%00",
                                 "%2e%2e%2faspm-report-2026-Q3-en", ".sample-index", "aspm-report-2026-Q9-en"])
def test_download_takes_ids_never_paths(client, bad):
    n = len(client.audit)
    r = client.get(P + f"/reports/{bad}/download", headers=FULL)
    assert r.status_code == 404 and r.json()["error"]["code"] == "NOT_FOUND"
    assert len(client.audit) == n                      # nothing was served, nothing is claimed as downloaded


def test_a_symlink_in_the_folder_is_not_served(client, reports_dir, tmp_path):
    secret = tmp_path / "secret.pdf"
    secret.write_bytes(b"top secret")
    (reports_dir / "aspm-report-2026-Q1-en.pdf").symlink_to(secret)
    r = client.get(P + "/reports/aspm-report-2026-Q1-en/download", headers=FULL)
    assert r.status_code == 404 and b"top secret" not in r.content


# ------------------------------------------------------------------ generate
def test_generate_with_defaults_runs_report_generate_and_nothing_else(client):
    r = client.post(P + "/reports", headers=FULL)
    assert r.status_code == 202
    assert_conforms(r.json(), "CommandRunResponse")
    run = r.json()["data"]
    assert run["command_id"] == "report.generate" and run["status"] == "queued" and run["requested_by"] == "test-user"
    wait_done(client, run["id"])
    assert client.runner.calls[0]["argv"][-2:] == ["report", "generate"]
    assert client.audit[-1][:4] == ("report.generate", "command", "report.generate", "success")
    done = client.get(P + f"/commands/runs/{run['id']}", headers=FULL)
    assert_conforms(done.json(), "CommandRunResponse") and done.json()["data"]["status"] == "succeeded"


def test_generate_with_every_option(client):
    body = {"period": "90d", "lang": "en", "as_of": "2026-12-01", "sample": False, "html_only": True}
    run = client.post(P + "/reports", headers=FULL, json=body).json()["data"]
    wait_done(client, run["id"])
    argv = client.runner.calls[0]["argv"]
    assert argv[argv.index("report"):] == ["report", "generate", "--period", "90d", "--lang", "en", "--as-of", "2026-12-01",
                                           "--html-only"]
    assert "--send" not in argv and "--out" not in argv


@pytest.mark.parametrize("body", [{"send": True}, {"out": "/tmp/x.pdf"}, {"to": "boss@example.com"}, {"period": "year"},
                                  {"lang": "de"}, {"as_of": "not-a-date"}, {"as_of": "2999-01-01"}, {"as_of": 20261201},
                                  {"as_of": "2026-02-30"}, {"period": 1},
                                  # strict types (contract 1.2.5): nothing is coerced
                                  {"sample": "yes"}, {"sample": 1}, {"sample": 0}, {"sample": "true"}, {"sample": None, "html_only": "true"},
                                  {"html_only": "true"}, {"html_only": 1}, {"html_only": "no"}])
def test_generate_rejects_unknown_fields_bad_values_and_future_dates(client, body):
    r = client.post(P + "/reports", headers=FULL, json=body)
    assert r.status_code == 422 and r.json()["error"]["code"] == "VALIDATION_ERROR"
    assert not client.store.rows and not client.runner.calls


def test_a_sample_never_replaces_an_existing_report(client, reports_dir):
    # last completed quarter before the fake clock's day (2026-12-02) is 2026-Q3: aspm-report-2026-Q3-en.pdf exists
    r = client.post(P + "/reports", headers=FULL, json={"sample": True, "lang": "en"})
    assert r.status_code == 409 and r.json()["error"]["code"] == "CONFLICT"
    assert not client.store.rows and (reports_dir / "aspm-report-2026-Q3-en.pdf").read_bytes() == PDF


def test_a_sample_run_is_flagged_in_the_listing_afterwards(settings, reports_dir):
    class Writer(FakeRunner):
        def __call__(self, argv, **kw):
            (reports_dir / "aspm-report-2026-Q2-fr.pdf").write_bytes(b"%PDF sample")
            return super().__call__(argv, **kw)
    c = build(settings, reports_dir, runner=Writer())
    run = c.post(P + "/reports", headers=FULL, json={"sample": True, "lang": "fr", "as_of": "2026-08-01"}).json()["data"]
    wait_done(c, run["id"])
    time.sleep(0.2)                                      # the post-run step runs just after the row is closed
    flags = {i["id"]: i["sample"] for i in c.get(P + "/reports", headers=FULL).json()["data"]}
    assert flags["aspm-report-2026-Q2-fr"] is True and flags["aspm-report-2026-Q3-en"] is False


def test_only_one_report_generation_at_a_time(settings, reports_dir):
    gate = threading.Event()
    c = build(settings, reports_dir, runner=FakeRunner(gate=gate))
    first = c.post(P + "/reports", headers=FULL)
    assert first.status_code == 202
    second = c.post(P + "/reports", headers=FULL)
    assert second.status_code == 409 and second.json()["error"]["details"][0]["run_id"] == first.json()["data"]["id"]
    gate.set()
    wait_done(c, first.json()["data"]["id"])


# ------------------------------------------------------------------ command registry
def test_command_list_and_detail_match_the_contract(client):
    r = client.get(P + "/commands", headers=FULL)
    assert r.status_code == 200
    assert_conforms(r.json(), "CommandDefinitionArrayResponse")
    ids = [c["id"] for c in r.json()["data"]]
    assert ids == ["doctor.run", "assets.validate", "assets.sync", "tools.validate", "schedule.due", "enrich.status", "enrich.explain",
                   "enrich.refresh", "enrich.run", "notify.test", "config.show", "report.generate", "cleanup.dry_run"]
    explain = next(c for c in r.json()["data"] if c["id"] == "enrich.explain")
    sev, weight = explain["parameters"][0], explain["parameters"][1]
    assert sev["values"] == ["critical", "high", "medium", "low", "info"] and "values" not in weight    # never null
    one = client.get(P + "/commands/enrich.run", headers=FULL)
    assert_conforms(one.json(), "CommandDefinitionResponse") and one.json()["data"]["single_flight"] is True
    assert client.get(P + "/commands/rm.everything", headers=FULL).status_code == 404


def test_execute_runs_exactly_the_allowlisted_arguments(client):
    r = client.post(P + "/commands/enrich.explain/execute", headers=FULL,
                    json={"parameters": {"severity": "high", "weight": 4, "cve": "cve-2026-0001"}})
    assert r.status_code == 202
    assert_conforms(r.json(), "CommandRunResponse")
    wait_done(client, r.json()["data"]["id"])
    assert client.runner.calls[0]["argv"][-8:] == ["enrich", "explain", "--severity", "high", "--weight", "4", "--cve", "CVE-2026-0001"]
    assert client.audit[-1][0] == "command.execute"


def test_execute_needs_the_entrys_permission_as_well_as_commands_read(client):
    only_read = perms("commands.read")
    r = client.post(P + "/commands/enrich.refresh/execute", headers=only_read)
    assert r.status_code == 403 and r.json()["error"]["code"] == "FORBIDDEN"
    assert not client.store.rows and ("command.execute", "command", "enrich.refresh", "denied") == client.audit[-1][:4]
    ok = client.post(P + "/commands/enrich.refresh/execute", headers=perms("commands.read", "commands.execute"))
    assert ok.status_code == 202
    cfg = client.post(P + "/commands/config.show/execute", headers=perms("commands.read", "commands.execute"))
    assert cfg.status_code == 403                          # config.show needs settings.read


@pytest.mark.parametrize("path,body", [("/commands/enrich.explain/execute", {"parameters": {"severity": "bogus"}}),
                                       ("/commands/doctor.run/execute", {"parameters": {"shell": "rm -rf /"}}),
                                       ("/commands/doctor.run/execute", {"command": "rm -rf /"}),
                                       ("/commands/enrich.explain/execute", {}),
                                       ("/commands/schedule.due/execute", {"parameters": {"only_due": "true"}})])
def test_execute_rejects_untyped_unknown_or_missing_parameters(client, path, body):
    r = client.post(P + path, headers=FULL, json=body)
    assert r.status_code == 422 and r.json()["error"]["code"] == "VALIDATION_ERROR"
    assert not client.runner.calls


def test_execute_unknown_command_is_404_and_cleanup_without_docker_is_501(settings, reports_dir):
    c = build(settings, reports_dir)
    assert c.post(P + "/commands/rm.everything/execute", headers=FULL, json={}).status_code == 404
    service = CommandService(InMemoryCommandStore(), config_path=Path("/c"), runner=FakeRunner(), env={},
                             docker_check=lambda: False)
    app = create_app(settings, interfaces=stub_interfaces(), reader=FakeReader(reports_dir=reports_dir),
                     services=Services(), commands=service)
    r = TestClient(app).post(P + "/commands/cleanup.dry_run/execute", headers=FULL, json={})
    assert r.status_code == 501 and r.json()["error"]["code"] == "FEATURE_DISABLED"


def test_a_run_is_visible_to_its_owner_and_to_holders_of_the_entrys_permission(client):
    run = client.post(P + "/commands/config.show/execute", headers=perms(*ALL, user="alice")).json()["data"]
    wait_done(client, run["id"])
    url = P + f"/commands/runs/{run['id']}"
    assert client.get(url, headers=perms("commands.read", user="alice")).status_code == 200              # her own run
    assert client.get(url, headers=perms("commands.read", "settings.read", user="bob")).status_code == 200  # same permission
    r = client.get(url, headers=perms("commands.read", user="bob"))                                       # output of config.show
    assert r.status_code == 403 and r.json()["error"]["code"] == "FORBIDDEN"
    assert client.audit[-1][:4] == ("authz.check", "permission", "settings.read", "denied")
    assert client.get(P + "/commands/runs/cmd-unknown", headers=FULL).status_code == 404


# ------------------------------------------------------------------ without a command layer
def test_without_a_command_layer_reports_can_be_read_but_not_generated(settings, reports_dir):
    c = build(settings, reports_dir, with_commands=False)
    assert c.get(P + "/reports", headers=FULL).status_code == 200
    assert c.get(P + "/reports/aspm-report-2026-Q3-en/download", headers=FULL).status_code == 200
    assert c.post(P + "/reports", headers=FULL).status_code == 404
    assert c.get(P + "/commands", headers=FULL).status_code == 404


# ------------------------------------------------------------------ strict request bodies (contract 1.2.5)
@pytest.mark.parametrize("body", [{"parameters": {"only_due": None}}, {"parameters": {"only_due": "true"}}, {"parameters": {"only_due": 1}},
                                  {"parameters": {"only_due": "yes"}}, {"parameters": "only_due=true"},
                                  {"parameters": ["only_due"]}, {"parameters": 1}])
def test_command_parameters_are_not_coerced(client, body):
    r = client.post(P + "/commands/schedule.due/execute", headers=FULL, json=body)
    assert r.status_code == 422 and r.json()["error"]["code"] == "VALIDATION_ERROR" and not client.runner.calls


def test_integer_and_enum_command_parameters_are_not_coerced(client):
    for params in ({"severity": "high", "weight": None}, {"severity": "high", "cve": None}, {"severity": None},
                   {"severity": "high", "weight": "3"}, {"severity": "high", "weight": True}, {"severity": "high", "weight": 3.0},
                   {"severity": 1}, {"severity": ["high"]}, {"severity": "high", "cve": 20260001}):
        r = client.post(P + "/commands/enrich.explain/execute", headers=FULL, json={"parameters": params})
        assert r.status_code == 422, params
    assert not client.runner.calls


def test_real_booleans_are_accepted(client):
    for body in ({"sample": False}, {"html_only": True, "sample": False}):
        client.store.rows.clear()
        assert client.post(P + "/reports", headers=FULL, json=body).status_code == 202, body
        time.sleep(0.1)


# ------------------------------------------------------------------ credential rule (contracts 1.2.5 and 1.2.6)
WRITE_ENV = {"PATH": "/usr/bin", "DOJO_TOKEN": "read-token-0123456789", "ASPM_DOJO_WRITE_TOKEN": "write-token-9876543210"}


def test_enrich_run_is_listed_available_and_a_dry_run_needs_no_write_token(client):
    listed = next(c for c in client.get(P + "/commands", headers=FULL).json()["data"] if c["id"] == "enrich.run")
    assert listed["available"] is True and listed["unavailable_reason"] is None
    one = client.get(P + "/commands/enrich.run", headers=FULL)
    assert_conforms(one.json(), "CommandDefinitionResponse")
    r = client.post(P + "/commands/enrich.run/execute", headers=FULL, json={"parameters": {"dry_run": True}})
    assert r.status_code == 202
    wait_done(client, r.json()["data"]["id"])
    assert "ASPM_DOJO_WRITE_TOKEN" not in client.runner.calls[0]["env"]


def test_a_real_enrich_run_without_the_write_token_answers_501(client):
    for body in ({}, {"parameters": {}}, {"parameters": {"dry_run": False}}):
        r = client.post(P + "/commands/enrich.run/execute", headers=FULL, json=body)
        assert r.status_code == 501 and r.json()["error"]["code"] == "FEATURE_DISABLED", body
    assert not client.store.rows and not client.runner.calls


def test_the_write_token_goes_to_a_real_enrich_run_only(settings, reports_dir):
    c = build(settings, reports_dir, env=WRITE_ENV)
    real = c.post(P + "/commands/enrich.run/execute", headers=FULL, json={"parameters": {"dry_run": False}})
    assert real.status_code == 202
    wait_done(c, real.json()["data"]["id"])
    dry = c.post(P + "/commands/enrich.run/execute", headers=FULL, json={"parameters": {"dry_run": True}})
    wait_done(c, dry.json()["data"]["id"])
    rep = c.post(P + "/reports", headers=FULL)
    wait_done(c, rep.json()["data"]["id"])
    writing, dry_env, reporting = (c.runner.calls[i]["env"] for i in range(3))
    assert writing["DOJO_TOKEN"] == "write-token-9876543210" and "ASPM_DOJO_WRITE_TOKEN" not in writing
    for env in (dry_env, reporting):                                         # dry run and report: the read token only
        assert env["DOJO_TOKEN"] == "read-token-0123456789"
        assert "write-token-9876543210" not in env.values() and "ASPM_DOJO_WRITE_TOKEN" not in env
