"""CommandService: validate, authorize, single-flight, record, audit, run in the background.

One service object for both entry points: POST /commands/{id}/execute and POST /reports (the `report.generate`
entry). Storage is a small store interface (the SQL implementation lives in store.py and uses WP3's `command_runs`
table). Runs are executed by a thread pool inside the API process; each run is a child process (runner.py).
"""
from __future__ import annotations

import logging
import os
import shutil
import threading
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import date, datetime
from pathlib import Path
from typing import Any, Callable, Mapping, Optional, Protocol

from ..errors import ApiError
from ..timeutil import to_z_lenient, utc_now
from .registry import (REGISTRY, REGISTRY_LIST, CommandSpec, group_members, runs_without_write_token,
                       uses_write_token, validate_params)
from .runner import (TRUNCATED_MARK, WRITE_TOKEN_VAR, RunResult, child_environment, command_argv, run_process,
                     secret_values)

log = logging.getLogger("aspm_api.commands")
STALE_MESSAGE = "The API restarted while this command was running"

Audit = Callable[[str, str, Optional[str], str, Optional[dict]], None]      # WP3 audit_record signature
AfterRun = Callable[[RunResult], None]
HookFactory = Callable[[dict[str, Any]], Optional[AfterRun]]


class CommandStore(Protocol):
    def create(self, run_id: str, command_id: str, user_id: str, params: dict, request_id: Optional[str],
               now: datetime) -> None: ...

    def active_run(self, command_ids: list[str]) -> Optional[str]: ...

    def mark_running(self, run_id: str, now: datetime) -> None: ...

    def finish(self, run_id: str, *, status: str, exit_code: Optional[int], output: str, error: Optional[str],
               now: datetime) -> None: ...

    def get(self, run_id: str) -> Optional[dict[str, Any]]: ...

    def recover_stale(self, now: datetime, message: str) -> int: ...


def docker_available(env: Mapping[str, str] = os.environ) -> bool:
    """[PROPOSED] The Docker CLI exists and there is a daemon to talk to (DOCKER_HOST or the default socket)."""
    return shutil.which("docker") is not None and bool(env.get("DOCKER_HOST") or Path("/var/run/docker.sock").exists())


def to_api_run(row: dict[str, Any]) -> dict[str, Any]:
    """openapi CommandRun from a stored row."""
    output = row.get("output")
    return {"id": row["id"], "command_id": row["command_id"], "status": row["status"],
            "requested_by": row["user_id"], "started_at": to_z_lenient(row.get("started_at")),
            "finished_at": to_z_lenient(row.get("finished_at")), "output": output,
            "output_truncated": bool(output) and output.endswith(TRUNCATED_MARK), "error": row.get("error")}


class CommandService:
    def __init__(self, store: CommandStore, *, config_path: Path, cwd: Optional[Path] = None,
                 env: Optional[Mapping[str, str]] = None, runner: Callable[..., RunResult] = run_process,
                 docker_check: Callable[[], bool] = docker_available, clock: Callable[[], datetime] = utc_now,
                 max_workers: int = 4):
        self.store, self.config_path, self.cwd = store, Path(config_path), cwd
        self._env_source = env if env is not None else os.environ
        self._runner, self._docker_check, self._clock = runner, docker_check, clock
        self._pool = ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix="aspm-cmd")
        self._lock = threading.Lock()
        self._hooks: dict[str, HookFactory] = {}
        self._children: set = set()

    # ---------------------------------------------------------------- definitions and availability
    def unavailable_reason(self, spec: CommandSpec) -> Optional[str]:
        """Listing: why this entry cannot run at all in this process, or None. An entry that can at least run read-only
        (enrich.run as a dry run) is available without the write token."""
        if spec.needs_dojo_write and not runs_without_write_token(spec) and not self._env_source.get(WRITE_TOKEN_VAR):
            return "the DefectDojo write credential is not configured"
        if spec.needs_docker and not self._docker_check():
            return "Docker is not reachable from this process"
        return None

    def execution_blocker(self, spec: CommandSpec, params: dict[str, Any]) -> Optional[str]:
        """Execution: why THIS run cannot start. The write token is needed only if this execution writes."""
        if uses_write_token(spec, params) and not self._env_source.get(WRITE_TOKEN_VAR):
            return "this run writes to DefectDojo and needs the write credential, which is not configured (a dry run does not)"
        return self.unavailable_reason(spec)

    def definition(self, command_id: str) -> Optional[dict[str, Any]]:
        spec = REGISTRY.get(command_id)
        return None if spec is None else spec.to_definition(self.unavailable_reason(spec))

    def definitions(self) -> list[dict[str, Any]]:
        return [c.to_definition(self.unavailable_reason(c)) for c in REGISTRY_LIST]

    @staticmethod
    def spec(command_id: str) -> Optional[CommandSpec]:
        return REGISTRY.get(command_id)

    def register_hook(self, command_id: str, factory: HookFactory) -> None:
        """`factory(validated params)` runs at request time (it may refuse with ApiError) and returns a callback
        that is called after a SUCCESSFUL run. Used by report.generate to protect and flag sample reports."""
        if command_id not in REGISTRY:
            raise KeyError(command_id)
        self._hooks[command_id] = factory

    # ---------------------------------------------------------------- execute
    def execute(self, command_id: str, raw_params: Optional[dict], *, user_id: str, user_permissions,
                request_id: Optional[str], audit: Audit, audit_action: str = "command.execute") -> dict[str, Any]:
        spec = REGISTRY.get(command_id)
        if spec is None:
            raise ApiError("NOT_FOUND", "Command not found")
        resource, rid = "command", command_id            # the audit ACTION says which door was used (command.execute / report.generate)

        def refuse(outcome: str, reason: str, error: ApiError):
            audit(audit_action, resource, rid, outcome, {"reason": reason, "command": command_id})
            raise error

        if spec.permission not in user_permissions:               # the stricter of route and entry decides
            refuse("denied", "missing_permission",
                   ApiError("FORBIDDEN", "You do not have permission to do this.", details=[{"reason": "missing_permission"}]))
        try:
            params = validate_params(spec, raw_params, today=self._clock().date())
        except ApiError as e:
            refuse("failure", "validation", e)
        missing = self.execution_blocker(spec, params)
        if missing:
            refuse("failure", "unavailable", ApiError("FEATURE_DISABLED", f"This command is not available: {missing}"))
        after: Optional[AfterRun] = None
        factory = self._hooks.get(command_id)
        if factory is not None:
            try:
                after = factory(params)
            except ApiError as e:
                refuse("failure", "refused", e)

        run_id = "cmd-" + uuid.uuid4().hex
        with self._lock:                                          # single-flight check and insert are one step
            if spec.single_flight:
                busy = self.store.active_run(group_members(spec))
                if busy:
                    refuse("failure", "single_flight",
                           ApiError("CONFLICT", "A command of this kind is already running",
                                    details=[{"command": command_id, "run_id": busy}]))
            self.store.create(run_id, command_id, user_id, params, request_id, self._clock())
        try:
            audit(audit_action, resource, rid, "success", {"run_id": run_id, "command": command_id, "parameters": params})
        except Exception:
            self.store.finish(run_id, status="failed", exit_code=None, output="", error="Audit is unavailable",
                              now=self._clock())
            raise
        row = self.store.get(run_id)                              # read before the worker can change it: status "queued"
        self._pool.submit(self._run, run_id, spec, params, after)
        return to_api_run(row)

    # ---------------------------------------------------------------- run (worker thread)
    def _run(self, run_id: str, spec: CommandSpec, params: dict[str, Any], after: Optional[AfterRun]) -> None:
        try:
            self.store.mark_running(run_id, self._clock())
            argv = command_argv(spec.argv(params), self.config_path)
            result = self._runner(argv, env=child_environment(self._env_source, self.config_path, dojo_write=uses_write_token(spec, params)), cwd=self.cwd,
                                  timeout_s=spec.timeout_seconds, secrets=secret_values(self._env_source),
                                  on_start=self._children.add)
        except Exception:                                         # a bug here must not leave the run 'running'
            log.exception("command %s (%s) crashed in the runner", run_id, spec.id)
            result = RunResult("failed", None, "", False, "An internal error stopped the command")
        try:
            self.store.finish(run_id, status=result.status, exit_code=result.exit_code, output=result.output,
                              error=result.error, now=self._clock())
        except Exception:
            log.exception("could not record the result of %s", run_id)
        if after is not None and result.status == "succeeded":
            try:
                after(result)
            except Exception:
                log.exception("post-run step of %s failed", spec.id)

    # ---------------------------------------------------------------- reads and lifecycle
    def get_run(self, run_id: str) -> Optional[dict[str, Any]]:
        row = self.store.get(run_id)
        return None if row is None else to_api_run(row)

    def run_row(self, run_id: str) -> Optional[dict[str, Any]]:
        return self.store.get(run_id)

    def recover_stale(self) -> int:
        """At start-up: queued or running rows belong to a process that no longer exists (one API worker assumed)."""
        n = self.store.recover_stale(self._clock(), STALE_MESSAGE)
        if n:
            log.warning("marked %d interrupted command run(s) as failed", n)
        return n

    def shutdown(self) -> None:
        self._pool.shutdown(wait=False, cancel_futures=True)
        for proc in list(self._children):
            try:
                if proc.poll() is None:
                    proc.terminate()
            except Exception:                                     # noqa: BLE001
                pass
