"""Step option `stdout_to`: save a tool's STDOUT as a file in the run folder (tools that only print their report)."""
import stat
import sys
from datetime import datetime
from pathlib import Path

import pytest

from aspm.render import RenderError, build_plan, format_plan
from aspm.models import Manifest
from aspm.runner_docker import DockerRunner


def test_runner_sends_stdout_to_file_and_stderr_to_log(tmp_path):
    fake = tmp_path / "fakedocker"
    fake.write_text("#!/bin/sh\necho REPORT-JSON\necho some-warning >&2\nexit 0\n")
    fake.chmod(fake.stat().st_mode | stat.S_IEXEC)
    out, log = tmp_path / "report.json", tmp_path / "run.log"
    with open(log, "wb") as fh:
        code = DockerRunner(str(fake)).run_step(["docker", "run", "--rm", "img"], "n", fh, 30, stdout_to=str(out))
    assert code == 0
    assert out.read_text() == "REPORT-JSON\n"                      # only the report, no warnings mixed in
    assert b"some-warning" in log.read_bytes() and b"REPORT-JSON" not in log.read_bytes()


def test_runner_without_stdout_to_keeps_everything_in_the_log(tmp_path):
    fake = tmp_path / "fakedocker"
    fake.write_text("#!/bin/sh\necho A\necho B >&2\n")
    fake.chmod(fake.stat().st_mode | stat.S_IEXEC)
    with open(tmp_path / "run.log", "wb") as fh:
        DockerRunner(str(fake)).run_step(["docker", "run", "--rm", "img"], "n", fh, 30)
    text = (tmp_path / "run.log").read_bytes()
    assert b"A" in text and b"B" in text


def _manifest(stdout_to):
    return Manifest(name="hadolint", image="hadolint/hadolint:2.12.0", cadence="7d",
                    profiles={"repo": dict(applies_to="repo", env="prod",
                                           steps=[dict(name="scan", args=["-f", "json", "/src/Dockerfile"],
                                                       stdout_to=stdout_to)],
                                           outputs=[dict(file="hadolint.json", sink="defectdojo",
                                                         dojo_scan_type="Hadolint Dockerfile check")])})


def test_plan_records_stdout_target_and_dry_run_shows_it(manifests, settings, tmp_path):
    from aspm.assets import build_assets
    from aspm.config import Secrets
    from conftest import PTYPES, product
    d = "---aspm---\nrepo: https://github.com/acme/app\n---end---"
    a = build_assets([product(1, "web", ["kind:app"], d)], PTYPES, {}, settings)[0]
    plan = build_plan(a, _manifest("hadolint.json"), "repo", "https://github.com/acme/app", Secrets(None),
                      tmp_path, datetime(2026, 11, 1, 10, 0))
    assert plan.stdout_to == {"scan": "hadolint.json"}
    assert "> " in format_plan(plan) and "hadolint.json" in format_plan(plan)


@pytest.mark.parametrize("bad", ["../x.json", "a/b.json", ".hidden", "x y.json"])
def test_stdout_to_must_be_a_plain_file_name(bad, manifests, settings, tmp_path):
    from aspm.assets import build_assets
    from aspm.config import Secrets
    from conftest import PTYPES, product
    d = "---aspm---\nrepo: https://github.com/acme/app\n---end---"
    a = build_assets([product(1, "web", ["kind:app"], d)], PTYPES, {}, settings)[0]
    with pytest.raises(RenderError):
        build_plan(a, _manifest(bad), "repo", "https://github.com/acme/app", Secrets(None), tmp_path)
