"""CommandService with an in-memory store, a fake runner and a recording audit (no web framework, no database)."""
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

import pytest

from aspm_api import errors
from aspm_api.commands.registry import REGISTRY
from aspm_api.commands.runner import TRUNCATED_MARK, RunResult
from aspm_api.commands.service import STALE_MESSAGE, CommandService, to_api_run
from aspm_api.contracts import load_error_registry
from aspm_api.errors import ApiError
from aspm_api.tests.factories import InMemoryCommandStore
from aspm_api.tests.openapi_check import assert_conforms

NOW = datetime(2026, 12, 7, 12, 0, tzinfo=timezone.utc)
ALL = frozenset({"commands.read", "commands.execute", "reports.generate", "settings.read", "assets.read",
                 "assets.manage", "integrations.read", "schedules.read"})
CFG = Path("/cfg/aspm.yml")


@pytest.fixture(autouse=True)
def _registry(contracts_dir):
    errors.set_registry(load_error_registry(contracts_dir))


class Harness:
    def __init__(self, result=None, block=None, env=None, docker=True):
        self.calls, self.audit_calls = [], []
        self.result = result or RunResult("succeeded", 0, "done\n", False, None)
        self.block = block
        self.store = InMemoryCommandStore()
        self.service = CommandService(self.store, config_path=CFG, cwd=Path("/root"), runner=self.runner, env=env or {},
                                      docker_check=lambda: docker, clock=lambda: NOW, max_workers=4)

    def runner(self, argv, *, env, cwd, timeout_s, secrets, on_start=None):
        self.calls.append({"argv": argv, "env": env, "cwd": cwd, "timeout_s": timeout_s, "secrets": secrets})
        if self.block is not None:
            self.block.wait(10)
        if isinstance(self.result, Exception):
            raise self.result
        return self.result

    def audit(self, action, resource_type, resource_id, outcome, metadata=None):
        self.audit_calls.append((action, resource_type, resource_id, outcome, metadata))

    def run(self, command_id, params=None, perms=ALL, user="u-1", action="command.execute"):
        return self.service.execute(command_id, params, user_id=user, user_permissions=perms, request_id="rid-1",
                                    audit=self.audit, audit_action=action)

    def wait(self, run_id, status=("succeeded", "failed", "timed_out")):
        for _ in range(200):
            if self.store.rows[run_id]["status"] in status:
                return self.store.rows[run_id]
            time.sleep(0.02)
        raise AssertionError(f"run did not finish: {self.store.rows[run_id]}")


def test_accepted_run_is_queued_conforms_and_completes():
    h = Harness()
    run = h.run("enrich.explain", {"severity": "high", "weight": 4})
    assert run["status"] == "queued" and run["id"].startswith("cmd-") and run["requested_by"] == "u-1"
    assert_conforms(run, "CommandRun")
    row = h.wait(run["id"])
    assert row["status"] == "succeeded" and row["exit_code"] == 0 and row["output"] == "done\n"
    final = h.service.get_run(run["id"])
    assert_conforms(final, "CommandRun")
    assert final["started_at"] == final["finished_at"] == "2026-12-07T12:00:00Z" and final["error"] is None


def test_the_child_gets_the_fixed_command_line_timeout_and_filtered_environment():
    env = {"PATH": "/usr/bin", "DOJO_TOKEN": "t" * 12, "ASPM_SECRET_KEY": "k" * 40, "ASPM_IDENTITY_DB_URL": "pg://x"}
    h = Harness(env=env)
    h.wait(h.run("enrich.explain", {"severity": "high", "weight": 4, "cve": "cve-2026-0001"})["id"])
    call = h.calls[0]
    assert call["argv"] == [sys.executable, "-m", "aspm", "--config", str(CFG), "enrich", "explain", "--severity", "high",
                            "--weight", "4", "--cve", "CVE-2026-0001"]
    assert call["timeout_s"] == REGISTRY["enrich.explain"].timeout_seconds == 30 and call["cwd"] == Path("/root")
    assert call["env"]["DOJO_TOKEN"] == "t" * 12 and "ASPM_SECRET_KEY" not in call["env"]
    assert "ASPM_IDENTITY_DB_URL" not in call["env"] and call["env"]["ASPM_CONFIG"] == str(CFG)
    assert "k" * 40 in call["secrets"]                      # still masked in the output even though never passed


def test_success_is_audited_with_the_run_id_and_the_validated_parameters():
    h = Harness()
    run = h.run("schedule.due", {"only_due": True})
    (a,) = h.audit_calls
    assert a[:4] == ("command.execute", "command", "schedule.due", "success")
    assert a[4] == {"run_id": run["id"], "command": "schedule.due", "parameters": {"only_due": True}}


def test_report_generate_uses_its_own_audit_action():
    h = Harness()
    h.run("report.generate", {"period": "month"}, action="report.generate")
    assert h.audit_calls[0][0] == "report.generate"


def test_unknown_command_is_not_found_and_leaves_no_trace():
    h = Harness()
    with pytest.raises(ApiError) as e:
        h.run("rm.everything")
    assert e.value.code == "NOT_FOUND" and not h.store.rows and not h.audit_calls


def test_the_entrys_own_permission_is_required_and_a_denial_is_audited():
    h = Harness()
    with pytest.raises(ApiError) as e:
        h.run("config.show", perms=frozenset({"commands.read", "commands.execute"}))       # lacks settings.read
    assert e.value.code == "FORBIDDEN" and e.value.status == 403
    assert not h.store.rows and not h.calls
    assert h.audit_calls == [("command.execute", "command", "config.show", "denied",
                              {"reason": "missing_permission", "command": "config.show"})]


def test_invalid_parameters_create_no_run_and_are_audited_without_the_values():
    h = Harness()
    with pytest.raises(ApiError) as e:
        h.run("enrich.explain", {"severity": "not-a-severity-xyz"})
    assert e.value.code == "VALIDATION_ERROR" and not h.store.rows
    assert h.audit_calls[0][3] == "failure" and "not-a-severity-xyz" not in repr(h.audit_calls)


def test_a_future_report_date_is_refused():
    h = Harness()
    with pytest.raises(ApiError):
        h.run("report.generate", {"as_of": "2026-12-08"})


def test_single_flight_per_group_and_it_reports_the_blocking_run():
    gate = threading.Event()
    h = Harness(block=gate)
    first = h.run("enrich.refresh")
    with pytest.raises(ApiError) as e:
        h.run("enrich.refresh")
    assert e.value.code == "CONFLICT" and e.value.details == [{"command": "enrich.refresh", "run_id": first["id"]}]
    with pytest.raises(ApiError):
        h.run("enrich.run", {"dry_run": True})                  # same group: refresh and run exclude each other
    other = h.run("report.generate")                            # a different group is not blocked
    assert other["id"] != first["id"]
    h.run("doctor.run")                                         # commands without single-flight run alongside
    gate.set()
    h.wait(first["id"]); h.wait(other["id"])
    again = h.run("enrich.refresh")                             # the lock is released when the run ends
    h.wait(again["id"])
    assert [a[3] for a in h.audit_calls].count("failure") == 2


def test_cleanup_needs_docker_and_says_so():
    h = Harness(docker=False)
    with pytest.raises(ApiError) as e:
        h.run("cleanup.dry_run")
    assert e.value.code == "FEATURE_DISABLED" and e.value.status == 501 and not h.store.rows
    ok = Harness(docker=True)
    ok.wait(ok.run("cleanup.dry_run")["id"])


def test_failed_timed_out_and_crashed_runs():
    for result, status in ((RunResult("failed", 2, "oops", False, "The command exited with code 2"), "failed"),
                           (RunResult("timed_out", None, "", False, "The command did not finish within 30 seconds"), "timed_out")):
        h = Harness(result=result)
        row = h.wait(h.run("doctor.run")["id"])
        assert row["status"] == status and row["error"] == result.error
        assert_conforms(h.service.get_run(row["id"]), "CommandRun")
    h = Harness(result=RuntimeError("secret internals /etc/passwd"))
    row = h.wait(h.run("doctor.run")["id"])
    assert row["status"] == "failed" and row["error"] == "An internal error stopped the command"
    assert "passwd" not in repr(row)


def test_an_audit_failure_stops_the_command_and_closes_the_run():
    h = Harness()

    def broken(*a, **k):
        raise RuntimeError("audit database down")
    with pytest.raises(RuntimeError):
        h.service.execute("doctor.run", None, user_id="u", user_permissions=ALL, request_id=None, audit=broken)
    (row,) = h.store.rows.values()
    assert row["status"] == "failed" and row["error"] == "Audit is unavailable" and not h.calls


def test_a_hook_can_refuse_and_runs_after_a_successful_run_only():
    h = Harness()
    done = []
    h.service.register_hook("report.generate", lambda p: (lambda result: done.append(result.status)))
    h.wait(h.run("report.generate")["id"])
    assert done == ["succeeded"]
    bad = Harness(result=RunResult("failed", 1, "", False, "x"))
    bad.service.register_hook("report.generate", lambda p: (lambda result: done.append("WRONG")))
    bad.wait(bad.run("report.generate")["id"])
    assert done == ["succeeded"]

    def refuse(p):
        raise ApiError("CONFLICT", "would replace a report")
    r = Harness()
    r.service.register_hook("report.generate", refuse)
    with pytest.raises(ApiError) as e:
        r.run("report.generate", {"sample": True})
    assert e.value.code == "CONFLICT" and not r.store.rows and r.audit_calls[0][3] == "failure"
    with pytest.raises(KeyError):
        r.service.register_hook("not.a.command", refuse)


def test_a_failing_hook_does_not_change_the_run():
    h = Harness()

    def after(_):
        raise OSError("disk full")
    h.service.register_hook("report.generate", lambda p: after)
    row = h.wait(h.run("report.generate")["id"])
    assert row["status"] == "succeeded"


def test_runs_left_active_by_a_previous_process_are_failed_at_start_up():
    h = Harness()
    h.store.create("cmd-a", "doctor.run", "u", {}, None, NOW)
    h.store.create("cmd-b", "doctor.run", "u", {}, None, NOW); h.store.mark_running("cmd-b", NOW)
    h.store.create("cmd-c", "doctor.run", "u", {}, None, NOW); h.store.finish("cmd-c", status="succeeded", exit_code=0, output="", error=None, now=NOW)
    assert h.service.recover_stale() == 2
    assert [h.store.rows[i]["status"] for i in ("cmd-a", "cmd-b", "cmd-c")] == ["failed", "failed", "succeeded"]
    assert h.store.rows["cmd-a"]["error"] == STALE_MESSAGE
    assert h.service.recover_stale() == 0


def test_api_shape_of_stored_rows():
    row = {"id": "cmd-1", "command_id": "doctor.run", "status": "failed", "user_id": "u-1", "started_at": NOW,
           "finished_at": NOW, "output": "partial" + TRUNCATED_MARK, "error": "The command exited with code 1"}
    api = to_api_run(row)
    assert api["output_truncated"] is True and api["requested_by"] == "u-1"
    assert_conforms(api, "CommandRun")
    queued = to_api_run({"id": "cmd-2", "command_id": "doctor.run", "status": "queued", "user_id": "u-1"})
    assert queued["output"] is None and queued["output_truncated"] is False and queued["started_at"] is None
    assert_conforms(queued, "CommandRun")


def test_definitions_and_spec_lookup():
    h = Harness(env={"ASPM_DOJO_WRITE_TOKEN": "w" * 20})
    defs = h.service.definitions()
    assert len(defs) == 13 and CommandService.spec("doctor.run").permission == "integrations.read"
    assert CommandService.spec("nope") is None and h.service.definition("nope") is None
    assert all(d["available"] and d["unavailable_reason"] is None for d in defs)
    for d in defs:
        assert_conforms(d, "CommandDefinition")


# ------------------------------------------------------------------ credentials (contract 1.2.5 and 1.2.6)
WRITE_ENV = {"PATH": "/usr/bin", "DOJO_TOKEN": "read-token-0123456789", "ASPM_DOJO_WRITE_TOKEN": "write-token-9876543210"}
READ_ENV = {"PATH": "/usr/bin", "DOJO_TOKEN": "read-token-0123456789"}


def test_only_a_real_enrich_run_gets_the_write_token():
    h = Harness(env=WRITE_ENV)
    for cid, params in (("enrich.run", {}), ("enrich.run", {"dry_run": True}), ("report.generate", None),
                        ("enrich.refresh", None), ("doctor.run", None), ("assets.sync", None), ("notify.test", None)):
        h.wait(h.run(cid, params)["id"])
    assert len(h.calls) == 7
    real = h.calls[0]
    assert real["argv"][5:7] == ["enrich", "run"] and real["env"]["DOJO_TOKEN"] == "write-token-9876543210"
    assert "read-token-0123456789" not in real["env"].values()
    for call in h.calls:
        assert "ASPM_DOJO_WRITE_TOKEN" not in call["env"]                    # the variable itself never reaches a child
    for call in h.calls[1:]:                                                  # dry run, report, refresh, doctor, sync, notify
        assert call["env"]["DOJO_TOKEN"] == "read-token-0123456789", call["argv"]
        assert "write-token-9876543210" not in call["env"].values(), call["argv"]


def test_the_child_of_report_generate_never_sees_the_write_token():
    h = Harness(env=WRITE_ENV)
    h.wait(h.run("report.generate", {"period": "month"}, action="report.generate")["id"])
    env = h.calls[0]["env"]
    assert env["DOJO_TOKEN"] == "read-token-0123456789" and "write-token-9876543210" not in env.values()


def test_a_dry_run_works_without_the_write_token_and_is_listed_as_available():
    h = Harness(env=READ_ENV)
    d = h.service.definition("enrich.run")
    assert d["available"] is True and d["unavailable_reason"] is None
    assert_conforms(d, "CommandDefinition")
    h.wait(h.run("enrich.run", {"dry_run": True})["id"])
    assert h.calls[0]["env"]["DOJO_TOKEN"] == "read-token-0123456789"


def test_a_real_enrich_run_without_the_write_token_is_refused_with_501_and_audited():
    h = Harness(env=READ_ENV)
    for params in (None, {}, {"dry_run": False}, {"refresh": False}):
        with pytest.raises(ApiError) as e:
            h.run("enrich.run", params)
        assert e.value.code == "FEATURE_DISABLED" and e.value.status == 501
        assert "write credential" in e.value.message
    assert not h.store.rows and not h.calls
    assert h.audit_calls[-1][3] == "failure" and h.audit_calls[-1][4]["reason"] == "unavailable"
    h.wait(h.run("enrich.refresh")["id"])                                     # everything else still runs


def test_an_empty_write_token_counts_as_not_configured():
    h = Harness(env={"DOJO_TOKEN": "x" * 12, "ASPM_DOJO_WRITE_TOKEN": ""})
    with pytest.raises(ApiError) as e:
        h.run("enrich.run")
    assert e.value.status == 501
    h.wait(h.run("enrich.run", {"dry_run": True})["id"])


def test_docker_unavailability_is_listed_with_a_reason_and_refused_on_execute():
    h = Harness(docker=False)
    d = h.service.definition("cleanup.dry_run")
    assert d["available"] is False and d["unavailable_reason"] == "Docker is not reachable from this process"
    assert_conforms(d, "CommandDefinition")
    assert h.service.definition("doctor.run")["available"] is True
    with pytest.raises(ApiError) as e:
        h.run("cleanup.dry_run")
    assert e.value.status == 501


def test_every_entry_is_available_with_the_write_token_and_docker():
    h = Harness(env=WRITE_ENV, docker=True)
    assert all(d["available"] and d["unavailable_reason"] is None for d in h.service.definitions())


# ------------------------------------------------------------------ assets.sync (POST /assets/sync)
def test_assets_sync_needs_assets_manage_runs_with_the_read_token_and_is_single_flight():
    gate = threading.Event()
    h = Harness(env=WRITE_ENV, block=gate)
    with pytest.raises(ApiError) as e:
        h.run("assets.sync", perms=frozenset({"commands.read", "commands.execute"}))
    assert e.value.code == "FORBIDDEN"
    first = h.run("assets.sync", perms=frozenset({"assets.manage"}))
    assert first["command_id"] == "assets.sync" and first["status"] == "queued"
    with pytest.raises(ApiError) as e:
        h.run("assets.sync", perms=frozenset({"assets.manage"}))
    assert e.value.code == "CONFLICT" and e.value.details[0]["run_id"] == first["id"]
    gate.set()
    h.wait(first["id"])
    call = h.calls[0]
    assert call["argv"][5:] == ["assets", "sync"] and call["env"]["DOJO_TOKEN"] == "read-token-0123456789"
    assert "write-token-9876543210" not in call["env"].values()
