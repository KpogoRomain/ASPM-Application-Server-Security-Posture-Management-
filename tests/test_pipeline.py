import json
from datetime import datetime, timezone

import pytest
from typer.testing import CliRunner

import aspm.cli as cli
from aspm.assets import build_assets, write_assets_json
from aspm.config import Secrets, load_settings
from aspm.gate import GateError
from aspm.pipeline import execute_job, execute_with_retries
from aspm.state import connect, get_run
from conftest import TEST_CONFIG, PTYPES, ROOT, product
from fakes import FakeDojo, FakeRunner

NOW = datetime(2026, 10, 25, 10, 0)


@pytest.fixture
def env(settings, manifests, tmp_path):
    s = settings.model_copy(update={"root": tmp_path})
    a = build_assets([product(1, "app", ["kind:app", "scan:trivy", "scan:nuclei"],
        "---aspm---\nimages: [nginx:1.25-alpine]\nprod_url: https://a.example.com\n---end---")],
        PTYPES, manifests, s)[0]
    return dict(settings=s, conn=connect(s.state_db), secrets=Secrets(None), asset=a)


def job(env, manifests, tool, profile, target, **kw):
    return dict(manifest=manifests[tool], profile_name=profile, target=target, now=NOW,
                **env, **kw)


def test_success_imports_and_records(env, manifests):
    runner, dojo = FakeRunner(), FakeDojo()
    res = execute_job(**job(env, manifests, "trivy", "image", "nginx:1.25-alpine",
                            runner=runner, dojo=dojo))
    assert res.status == "success", res.error
    row = get_run(env["conn"], res.run_id)
    assert row["status"] == "success" and row["dojo_test_id"] == 42 and row["findings_total"] == 3
    assert row["image_digest"] == "sha256:fake" and row["finished"]
    assert len(runner.calls) == 2                                   # vuln scan + sbom
    assert len(dojo.posts) == 1                                     # only the Dojo output imported
    assert any("Dependency-Track not configured" in n for n in res.notes)
    assert (res.out_dir and (__import__("pathlib").Path(res.out_dir) / "run.log").exists())


def test_nonzero_exit_fails_without_import(env, manifests):
    dojo = FakeDojo()
    res = execute_job(**job(env, manifests, "trivy", "image", "nginx:1.25-alpine",
                            runner=FakeRunner(exit_code=1), dojo=dojo))
    assert res.status == "failed" and "exited with code 1" in res.error and not dojo.posts


def test_timeout_status(env, manifests):
    res = execute_job(**job(env, manifests, "trivy", "image", "nginx:1.25-alpine",
                            runner=FakeRunner(timeout=True), dojo=FakeDojo()))
    assert res.status == "timeout"
    assert get_run(env["conn"], res.run_id)["status"] == "timeout"


def test_missing_output_fails(env, manifests):
    res = execute_job(**job(env, manifests, "trivy", "image", "nginx:1.25-alpine",
                            runner=FakeRunner(skip_outputs={"trivy-image.json"}), dojo=FakeDojo()))
    assert res.status == "failed" and "trivy-image.json" in res.error


def test_clean_nuclei_scan_still_imports_placeholder(env, manifests):
    """No findings => nuclei writes no file; we import '[]' so old findings get closed."""
    runner, dojo = FakeRunner(skip_outputs={"nuclei.jsonl"}), FakeDojo()
    res = execute_job(**job(env, manifests, "nuclei", "passive", "https://a.example.com",
                            runner=runner, dojo=dojo))
    assert res.status == "success", res.error
    assert dojo.posts[0][2] == "[]" and dojo.posts[0][1]["engagement_name"] == "nuclei-prod"


def test_import_failure_marks_failed_but_keeps_files(env, manifests):
    res = execute_job(**job(env, manifests, "trivy", "image", "nginx:1.25-alpine",
                            runner=FakeRunner(), dojo=FakeDojo(reimport_status=500)))
    assert res.status == "failed" and "import failed" in res.error
    assert (__import__("pathlib").Path(res.out_dir) / "trivy-image.json").exists()


def test_no_import_flag(env, manifests):
    dojo = FakeDojo()
    res = execute_job(**job(env, manifests, "trivy", "image", "nginx:1.25-alpine",
                            runner=FakeRunner(), dojo=dojo, do_import=False))
    assert res.status == "success" and not dojo.posts


def test_gate_blocks_and_run_not_recorded(env, manifests):
    for _ in range(2):
        env["conn"].execute("INSERT INTO runs(asset,tool,profile,status,started) VALUES('x','zap','p','running',?)",
                            (datetime.now(timezone.utc).isoformat(timespec="seconds"),))
    env["conn"].commit()
    with pytest.raises(GateError):
        execute_job(**job(env, manifests, "trivy", "image", "nginx:1.25-alpine",
                          runner=FakeRunner(), dojo=FakeDojo()))


def test_retries_then_success(env, manifests):
    sleeps = []
    res = execute_with_retries(retries=2, sleep=sleeps.append,
                               **job(env, manifests, "trivy", "image", "nginx:1.25-alpine",
                                     runner=FakeRunner(fail_times=1), dojo=FakeDojo()))
    assert res.status == "success" and res.attempt == 2 and sleeps == [600]
    rows = env["conn"].execute("SELECT status,attempt FROM runs ORDER BY id").fetchall()
    assert [(r[0], r[1]) for r in rows] == [("failed", 1), ("success", 2)]


def test_retries_exhausted(env, manifests):
    sleeps = []
    res = execute_with_retries(retries=2, sleep=sleeps.append,
                               **job(env, manifests, "trivy", "image", "nginx:1.25-alpine",
                                     runner=FakeRunner(exit_code=3), dojo=FakeDojo()))
    assert res.status == "failed" and res.attempt == 3 and sleeps == [600, 1800]


def test_secrets_go_via_env_not_argv_and_not_in_log(env, manifests, monkeypatch):
    monkeypatch.setenv("TRIVY_PASSWORD", "hunter2")
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_secret")
    a = build_assets([product(1, "app", ["kind:app", "scan:trivy"],
        "---aspm---\nrepo: https://github.com/acme/app\n---end---")], PTYPES, manifests, env["settings"])[0]
    env["asset"] = a
    runner = FakeRunner()
    res = execute_job(**job(env, manifests, "trivy", "repo", "https://github.com/acme/app",
                            runner=runner, dojo=FakeDojo()))
    assert res.status == "success", res.error
    assert runner.envs[0].get("TRIVY_PASSWORD") == "hunter2"          # passed via process env
    assert not any("hunter2" in x for argv in runner.calls for x in argv)
    clone = " ".join(runner.calls[0])
    assert "x-access-token:ghp_secret@github.com" in clone              # real run uses real token
    log = (__import__("pathlib").Path(res.out_dir) / "run.log").read_text()
    assert "ghp_secret" not in log and "hunter2" not in log and "***" in log
    assert runner.removed == ["aspm-src-app", "aspm-src-app"]          # volume purged before + after


def test_cli_run_and_runs_commands(manifests, tmp_path, monkeypatch):
    cfg = tmp_path / "config"; cfg.mkdir()
    (cfg / "aspm.yml").write_text((TEST_CONFIG).read_text())
    (tmp_path / "tools").symlink_to(ROOT / "tools-available")
    s = load_settings(cfg / "aspm.yml")
    write_assets_json(s.assets_file, build_assets([product(1, "demo-webapp", ["kind:app", "scan:trivy"],
        "---aspm---\nimages: [nginx:1.25-alpine]\n---end---")], PTYPES, manifests, s))
    monkeypatch.setattr(cli, "make_runner", lambda: FakeRunner())
    r, base = CliRunner(), ["--config", str(cfg / "aspm.yml")]
    out = r.invoke(cli.app, base + ["run", "demo-webapp", "--tool", "trivy", "--no-import"])
    assert out.exit_code == 0, out.output
    assert "[success]" in out.output
    out = r.invoke(cli.app, base + ["runs", "list"])
    assert "demo-webapp" in out.output and "success" in out.output
    out = r.invoke(cli.app, base + ["runs", "show", "1"])
    assert "status" in out.output and "success" in out.output
    out = r.invoke(cli.app, base + ["runs", "logs", "1"])
    assert "fake tool output" in out.output
    monkeypatch.setattr(cli, "make_runner", lambda: FakeRunner(exit_code=1))
    out = r.invoke(cli.app, base + ["run", "demo-webapp", "--tool", "trivy", "--no-import"])
    assert out.exit_code == 1 and "[failed]" in out.output
    out = r.invoke(cli.app, base + ["run", "demo-webapp", "--tool", "trivy"])   # needs DOJO_TOKEN
    monkeypatch.delenv("DOJO_TOKEN", raising=False)
    out = r.invoke(cli.app, base + ["run", "demo-webapp", "--tool", "trivy"])
    assert out.exit_code == 1 and "DOJO_TOKEN" in out.output


def test_enrichment_runs_after_import_and_never_fails_the_run(env, manifests):
    class OkEnricher:
        def run_for_test(self, test_id, weight):
            self.called = (test_id, weight)
            from aspm.enrich import EnrichStats
            return EnrichStats(examined=3, changed=3)

    class BrokenEnricher:
        def run_for_test(self, *a):
            raise RuntimeError("dojo hiccup")

    ok = OkEnricher()
    res = execute_job(**job(env, manifests, "trivy", "image", "nginx:1.25-alpine",
                            runner=FakeRunner(), dojo=FakeDojo(), enricher=ok))
    assert res.status == "success" and ok.called == (42, 4)         # asset weight passed through
    assert any(n.startswith("enrichment: 3 finding(s)") for n in res.notes)
    res = execute_job(**job(env, manifests, "trivy", "image", "nginx:1.25-alpine",
                            runner=FakeRunner(), dojo=FakeDojo(), enricher=BrokenEnricher()))
    assert res.status == "success" and any("enrichment skipped" in n for n in res.notes)


def test_clean_scan_with_empty_unwritable_output_file(env, manifests, monkeypatch):
    """Real-world case: nuclei leaves an EMPTY file owned by root, which our user may not
    overwrite. We must REPLACE it. (Simulated by refusing writes to that exact file name,
    because permission bits are not enforced for root, e.g. in CI containers.)"""
    import pathlib
    real_write = pathlib.Path.write_text

    def guarded(self, *a, **k):
        if self.name == "nuclei.jsonl":
            raise PermissionError(13, "Permission denied", str(self))
        return real_write(self, *a, **k)

    monkeypatch.setattr(pathlib.Path, "write_text", guarded)
    runner, dojo = FakeRunner(empty_readonly={"nuclei.jsonl"}), FakeDojo()
    res = execute_job(**job(env, manifests, "nuclei", "passive", "https://a.example.com",
                            runner=runner, dojo=dojo))
    assert res.status == "success", res.error
    assert dojo.posts[0][2] == "[]"


# ------------------------------------------------------------ WPScan hardening
def wp_env(env, manifests):
    env["asset"] = build_assets([product(1, "blog", ["kind:app", "type:wordpress", "scan:wpscan"],
        "---aspm---\npreprod_url: https://blog-preprod.example.com\n---end---")],
        PTYPES, manifests, env["settings"])[0]
    return env


def wp_run(env, manifests, json_text, exit_code=0):
    dojo = FakeDojo()
    res = execute_job(**job(wp_env(env, manifests), manifests, "wpscan", "standard",
                            "https://blog-preprod.example.com",
                            runner=FakeRunner(exit_code=exit_code, contents={"wpscan.json": json_text}),
                            dojo=dojo))
    return res, dojo


CLEAN = '{"banner": {}, "vuln_api": {"plan": "free", "requests_remaining": 20}, "version": {"number": "6.5"}}'


def test_wpscan_clean_scan_imports(env, manifests):
    res, dojo = wp_run(env, manifests, CLEAN, 0)
    assert res.status == "success", res.error and len(dojo.posts) == 1


def test_wpscan_exit_code_5_means_vulnerabilities_found_and_is_success(env, manifests):
    res, dojo = wp_run(env, manifests, CLEAN, 5)
    assert res.status == "success" and len(dojo.posts) == 1


@pytest.mark.parametrize("code", [1, 2, 3, 4])
def test_wpscan_other_exit_codes_fail(env, manifests, code):
    res, dojo = wp_run(env, manifests, CLEAN, code)
    assert res.status == "failed" and "exited with code" in res.error and not dojo.posts


def test_wpscan_aborted_scan_fails_instead_of_looking_clean(env, manifests):
    res, dojo = wp_run(env, manifests,
        '{"scan_aborted": "The remote website is up, but does not seem to be running WordPress."}', 0)
    assert res.status == "failed" and "scan_aborted" in res.error and "WordPress" in res.error
    assert not dojo.posts


def test_wpscan_missing_api_token_fails_loudly(env, manifests):
    res, dojo = wp_run(env, manifests,
        '{"vuln_api": {"error": "No WPScan API Token given, as a result vulnerability data has not been output."}}', 0)
    assert res.status == "failed" and "vuln_api.error" in res.error and not dojo.posts


def test_wpscan_invalid_json_fails(env, manifests):
    res, _ = wp_run(env, manifests, "<html>not json</html>", 0)
    assert res.status == "failed" and "not valid JSON" in res.error


def test_exit_codes_are_written_to_the_run_log(env, manifests):
    res, _ = wp_run(env, manifests, CLEAN, 5)
    log = (__import__("pathlib").Path(res.out_dir) / "run.log").read_text()
    assert "# exit code 5" in log
