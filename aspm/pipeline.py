"""Job pipeline: claim -> prepare -> run -> collect -> import -> record."""
from __future__ import annotations

import json
import logging
import os
import time
from dataclasses import dataclass
from datetime import datetime
from typing import Callable, Optional

from .config import Secrets
from .dojo import DojoClient, DojoError
from .dtlink import link_enabled, link_engagement_name, link_project
from .dtrack import DTrackError, split_project
from .gate import GateError, claim_run
from .importers import import_scan
from .models import Asset, Manifest, Settings
from .gvm_client import GvmError
from .pull import PullError, run_pull
from .runner_gmp import run_gmp_scan
from .render import build_plan, slug
from .runner_docker import RunnerError, StepTimeout
from .state import append_event, now_iso, scan_key, set_run_stage, update_run

log = logging.getLogger(__name__)

RETRY_BACKOFF_S = (600, 1800)       # decision: 2 retries, 10 min then 30 min


class PipelineError(Exception):
    pass


@dataclass
class JobResult:
    run_id: int
    status: str                      # success | failed | timeout
    error: Optional[str] = None
    dojo_test_id: Optional[int] = None
    findings_total: Optional[int] = None
    out_dir: Optional[str] = None
    attempt: int = 1
    notes: Optional[list] = None
    error_code: Optional[str] = None    # TIMEOUT | STEP_FAILED | IMPORT_FAILED | UPSTREAM | UNEXPECTED | INTERRUPTED


class _Stages:
    """OC-1: record which stage a run is in (runs.stage + a run_events row).

    A failing hook must never fail or slow a scan, so every error is swallowed."""

    def __init__(self, conn, run_id: int, request_id: Optional[int]):
        self.conn, self.run_id, self.request_id = conn, run_id, request_id
        self.current: Optional[str] = None

    @property
    def key(self) -> str:
        return scan_key(self.run_id, self.request_id)

    def set(self, stage: str, message: Optional[str] = None) -> None:
        if stage == self.current:
            return
        self.current = stage
        try:
            set_run_stage(self.conn, self.run_id, self.request_id, stage, message)
        except Exception as e:
            log.debug("stage hook %s skipped: %s", stage, e)

    def finish(self, result: "JobResult") -> None:
        try:
            if result.status == "success":
                data = {"status": "completed", "findings_total": result.findings_total,
                        "dojo_test_id": result.dojo_test_id}
                kind = "scan.completed"
            else:
                data = {"status": "failed", "stage": self.current, "error_code": result.error_code,
                        "error": (result.error or "")[:500]}
                kind = "scan.failed"
            append_event(self.conn, self.key, kind, data)
        except Exception as e:
            log.debug("terminal event skipped: %s", e)


def _run_docker_steps(plan, runner, secrets, run_id: int, log_fh) -> None:
    env = {n: secrets.get(n) or "" for n in plan.env_names}
    if plan.src_volume:
        runner.remove_volume(plan.src_volume)       # clone must start from an empty volume
    deadline = time.monotonic() + plan.timeout_s
    for label, argv in plan.commands:
        remaining = deadline - time.monotonic()
        if plan.timeout_s and remaining <= 0:
            raise StepTimeout("time limit reached before step " + label)
        log_fh.write(f"\n# ---- step: {label} ----\n".encode())
        log_fh.flush()
        out_file = str(plan.out_dir / plan.stdout_to[label]) if label in plan.stdout_to else None
        code = runner.run_step(argv, f"aspm-{run_id}-{slug(label)}", log_fh,
                               remaining if plan.timeout_s else 3600 * 6, env,
                               **({"stdout_to": out_file} if out_file else {}))
        log_fh.write(f"# exit code {code}\n".encode())
        log_fh.flush()
        if code not in plan.ok_exit_codes:
            raise PipelineError(f"step {label!r} exited with code {code} "
                                f"(allowed {plan.ok_exit_codes}); see run.log")


def execute_job(*, settings: Settings, conn, secrets: Secrets, asset: Asset, manifest: Manifest,
                profile_name: str, target: str, runner, dojo: Optional[DojoClient] = None,
                do_import: bool = True, attempt: int = 1, force: bool = False,
                now: Optional[datetime] = None, enricher=None, dtrack=None,
                trigger: Optional[str] = None, request_id: Optional[int] = None,
                on_claim: Optional[Callable[[int], None]] = None) -> JobResult:
    """Run one job. Raises GateError (not started) or RenderError (bad config)."""
    plan = build_plan(asset, manifest, profile_name, target, secrets, settings.data_dir, now, mask=False)
    shown = build_plan(asset, manifest, profile_name, target, secrets, settings.data_dir, now, mask=True)
    origin = {}                          # OC-1: who started this run (left NULL when unknown)
    if trigger is not None:
        origin["trigger_kind"] = trigger
    if request_id is not None:
        origin["request_id"] = request_id
    run_id = claim_run(conn, settings, manifest.name, force=force, asset=asset.name,
                       profile=profile_name, env=plan.env, target=target,
                       attempt=attempt, raw_path=str(plan.out_dir), **origin)
    result = JobResult(run_id, "failed", "interrupted", out_dir=str(plan.out_dir),
                       attempt=attempt, notes=[], error_code="INTERRUPTED")
    if on_claim is not None:             # lets a caller learn the run id as soon as the run exists
        try:
            on_claim(run_id)
        except Exception as e:
            log.debug("on_claim hook failed: %s", e)
    stages = _Stages(conn, run_id, request_id)
    stages.set("initializing", "Preparing the scan")
    log_fh = None
    try:
        plan.out_dir.mkdir(parents=True, exist_ok=True)
        plan.out_dir.chmod(0o777)               # containers may run as another uid
        log_fh = open(plan.out_dir / "run.log", "ab")
        log_fh.write(f"# run {run_id} attempt {attempt} {now_iso()}\n".encode())
        for label, argv in shown.commands:
            redirect = f" > {shown.stdout_to[label]}" if label in shown.stdout_to else ""
            log_fh.write(f"# [{label}] {' '.join(argv)}{redirect}\n".encode())
        log_fh.flush()

        stages.set("running", "Running the scanner")
        if plan.runner == "docker":
            _run_docker_steps(plan, runner, secrets, run_id, log_fh)
        elif plan.runner == "http_pull":
            log_fh.write(b"\n# ---- step: pull ----\n")
            log_fh.flush()
            result.notes.extend(run_pull(manifest, asset, secrets, settings, plan.out_dir, log_fh))
        elif plan.runner == "gmp":
            log_fh.write(b"\n# ---- step: gvm scan ----\n")
            log_fh.flush()
            result.notes.extend(run_gmp_scan(manifest=manifest, profile_name=profile_name, asset=asset,
                                             settings=settings, secrets=secrets, runner=runner,
                                             out_dir=plan.out_dir, log=log_fh, timeout_s=plan.timeout_s))
        else:
            raise PipelineError(f"runner {plan.runner!r} is not implemented yet")
        stages.set("processing", "Checking the scanner output")
        _collect(plan)

        image = manifest.image
        digest = runner.image_digest(image) if image and hasattr(runner, "image_digest") else None

        test_id = findings = None
        for spec in plan.output_specs:
            path = plan.out_dir / spec["file"]
            if spec["sink"] == "dependency_track":
                if not do_import:
                    result.notes.append(f"{spec['file']}: upload skipped (--no-import)")
                elif dtrack is None:
                    result.notes.append(f"{spec['file']}: Dependency-Track not configured "
                                        f"(DT_TOKEN unset): SBOM kept, upload skipped")
                else:
                    stages.set("uploading_sbom", "Uploading the SBOM to Dependency-Track")
                    is_repo = manifest.profiles[profile_name].applies_to == "repo"
                    name, version = split_project(
                        spec["project"], asset.targets.get("repo_ref") or "main" if is_repo else "latest")
                    dtrack.upload_bom(name, version, path)
                    result.notes.append(f"{spec['file']}: uploaded to Dependency-Track as "
                                        f"{name} (version {version})")
                    if link_enabled(settings) and dojo is not None:
                        try:        # a failed link must never fail the scan run
                            result.notes.append(link_project(
                                dtrack, dojo, asset.name, name, version,
                                engagement=link_engagement_name(settings)))
                        except Exception as e:
                            result.notes.append(f"DefectDojo link skipped: {e}")
                continue
            if not do_import:
                result.notes.append(f"{spec['file']}: import skipped (--no-import)")
                continue
            if dojo is None:
                raise PipelineError("Dojo client missing (set DOJO_TOKEN or use --no-import)")
            stages.set("importing", "Importing findings into DefectDojo")
            res = import_scan(dojo, product=asset.name, engagement=spec["engagement"],
                              scan_type=spec["scan_type"], test_title=spec["test_title"],
                              file_path=path)
            test_id, findings = res.test_id, res.active_findings
            result.notes.append(f"{spec['file']}: {res.mode} into test {test_id}, "
                                f"{findings} active finding(s)")
            if enricher is not None:
                stages.set("enriching", "Enriching findings (EPSS, KEV)")
                try:        # a failed enrichment must never fail the scan run
                    st = enricher.run_for_test(test_id, asset.criticality_weight)
                    result.notes.append("enrichment: " + st.summary())
                except Exception as e:
                    result.notes.append(f"enrichment skipped: {e}")
        update_run(conn, run_id, image_digest=digest, tool_version=image)
        result.status, result.error, result.error_code = "success", None, None
        result.dojo_test_id, result.findings_total = test_id, findings
    except StepTimeout as e:
        result.status, result.error, result.error_code = "timeout", str(e), "TIMEOUT"
    except (PipelineError, DojoError, DTrackError, RunnerError, PullError, GvmError, OSError) as e:
        result.status, result.error = "failed", str(e)
        if isinstance(e, DojoError):
            result.error_code = "IMPORT_FAILED" if stages.current in ("importing", "enriching") else "UPSTREAM"
        elif isinstance(e, DTrackError):
            result.error_code = "IMPORT_FAILED" if stages.current == "uploading_sbom" else "UPSTREAM"
        else:
            result.error_code = "STEP_FAILED"
    except Exception as e:                       # never leave a row stuck in 'running'
        result.status, result.error = "failed", f"unexpected {type(e).__name__}: {e}"
        result.error_code = "UNEXPECTED"
    finally:
        if plan.src_volume:
            try:
                runner.remove_volume(plan.src_volume)
            except Exception:
                pass
        if log_fh:
            log_fh.write(f"# result: {result.status} {result.error or ''}\n".encode())
            log_fh.close()
        update_run(conn, run_id, status=result.status, finished=now_iso(), error=result.error,
                   dojo_test_id=result.dojo_test_id, findings_total=result.findings_total)
        stages.finish(result)           # after the row is final, so a reader never sees a stale row
    return result


def _json_value(data, dotted: str):
    node = data
    for part in dotted.split("."):
        if not isinstance(node, dict) or part not in node:
            return None
        node = node[part]
    return node


def _check_content(plan, spec, path) -> None:
    """A tool can exit 'successfully' yet say in its output that it did not really scan
    (e.g. WPScan: scan_aborted, vuln_api.error). Such a run must fail, not look clean."""
    keys = spec.get("fail_if_json_keys") or []
    if not keys:
        return
    try:
        data = json.loads(path.read_text())
    except ValueError as e:
        raise PipelineError(f"{spec['file']} is not valid JSON: {e}")
    for k in keys:
        v = _json_value(data, k)
        if v not in (None, False, "", [], {}):
            raise PipelineError(f"{plan.tool} reported a problem in {spec['file']} ({k}): {str(v)[:300]}")


def _collect(plan) -> None:
    """Every declared output must exist and be non-empty, unless a clean-scan
    placeholder (empty_content) is declared for it."""
    for spec in plan.output_specs:
        path = plan.out_dir / spec["file"]
        if not path.exists() or path.stat().st_size == 0:
            if spec.get("empty_content") is not None:
                # The tool may have left an empty file owned by root (container user):
                # replace it (needs write access to the folder only), never overwrite it.
                tmp = path.with_name(path.name + ".aspm-tmp")
                tmp.write_text(spec["empty_content"])
                os.replace(tmp, path)
            else:
                raise PipelineError(f"expected output {spec['file']} is missing or empty")
        _check_content(plan, spec, path)


def execute_with_retries(*, retries: int = 0, sleep: Callable[[float], None] = time.sleep,
                         backoff=RETRY_BACKOFF_S, **kw) -> JobResult:
    """Retry failed/timed-out runs. GateError and config errors are never retried."""
    attempt, result = 1, None
    while True:
        result = execute_job(attempt=attempt, **kw)
        if result.status == "success" or attempt > retries:
            return result
        sleep(backoff[min(attempt - 1, len(backoff) - 1)])
        attempt += 1
