"""The subprocess runner, against REAL child processes (python -c ...)."""
import os
import sys
import time
from pathlib import Path

import pytest

from aspm_api.commands.registry import OUTPUT_LIMIT_BYTES
from aspm_api.commands.runner import (API_ONLY_PREFIXES, TRUNCATED_MARK, child_environment, command_argv, run_process,
                                      scrub, secret_values)


def py(code):
    return [sys.executable, "-c", code]


def run(code, timeout=20, env=None, **kw):
    return run_process(py(code), env=env if env is not None else os.environ, cwd=None, timeout_s=timeout, **kw)


def test_success_failure_and_exit_code():
    ok = run("print('hello')")
    assert (ok.status, ok.exit_code, ok.output.strip(), ok.error, ok.truncated) == ("succeeded", 0, "hello", None, False)
    bad = run("import sys; print('boom'); sys.exit(3)")
    assert (bad.status, bad.exit_code) == ("failed", 3) and "boom" in bad.output
    assert bad.error == "The command exited with code 3"


def test_stderr_is_captured_with_stdout():
    r = run("import sys; print('out'); print('err', file=sys.stderr)")
    assert "out" in r.output and "err" in r.output


def test_a_command_that_cannot_start_is_a_failed_run_not_an_exception():
    r = run_process(["/nonexistent/binary"], env={}, cwd=None, timeout_s=5)
    assert r.status == "failed" and r.exit_code is None and r.error == "The command could not be started"


def test_stdin_is_closed():
    r = run("import sys; print(repr(sys.stdin.read()))", timeout=10)
    assert r.status == "succeeded" and "''" in r.output


def test_timeout_kills_the_command_and_is_reported():
    t = time.monotonic()
    r = run("import time; print('start', flush=True); time.sleep(60)", timeout=1)
    assert r.status == "timed_out" and "start" in r.output and "1 seconds" in r.error
    assert time.monotonic() - t < 15


def test_timeout_kills_children_of_the_command_too():
    code = ("import subprocess, sys, time\n"
            "p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])\n"
            "print(p.pid, flush=True)\n"
            "time.sleep(60)\n")
    r = run(code, timeout=1)
    pid = int(r.output.split()[0])
    for _ in range(50):
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            break
        time.sleep(0.1)
    else:
        os.kill(pid, 9)
        pytest.fail("the grandchild survived the timeout")


def test_output_is_capped_and_the_child_is_not_blocked():
    r = run(f"import sys; sys.stdout.write('x' * {OUTPUT_LIMIT_BYTES * 4})")
    assert r.status == "succeeded" and r.truncated is True            # a full pipe did not hang the child
    assert r.output.endswith(TRUNCATED_MARK)
    assert len(r.output) <= OUTPUT_LIMIT_BYTES + len(TRUNCATED_MARK)


def test_small_output_is_not_marked_truncated():
    r = run("print('x' * 100)")
    assert r.truncated is False and TRUNCATED_MARK not in r.output


def test_secret_values_and_token_patterns_are_masked():
    env = {**os.environ, "DOJO_TOKEN": "abcd1234efgh5678ijkl", "ASPM_SECRET_KEY": "super-secret-value-xyz"}
    r = run("import os; print(os.environ.get('DOJO_TOKEN')); print('key', 'super-secret-value-xyz');"
            "print('password=hunter22 Authorization: Bearer abc.def.ghi123456')",
            env=env, secrets=secret_values(env))
    for leaked in ("abcd1234efgh5678ijkl", "super-secret-value-xyz", "hunter22", "abc.def.ghi123456"):
        assert leaked not in r.output, leaked


def test_terminal_escapes_are_removed():
    r = run(r"print('\x1b[31mred\x1b[0m text')")
    assert "\x1b" not in r.output and "red text" in r.output


def test_child_environment_drops_api_only_secrets_and_sets_the_config():
    src = {"PATH": "/usr/bin", "HOME": "/h", "DOJO_TOKEN": "t" * 12, "ASPM_SECRET_KEY": "k" * 40,
           "ASPM_IDENTITY_DB_URL": "postgresql://u:p@h/db", "ASPM_TOTP_ENCRYPTION_KEYS": "x", "ASPM_DOJO_WRITE_TOKEN": "w",
           "ASPM_API_LOG_LEVEL": "DEBUG", "WAZUH_API_PASS": "p" * 10}
    env = child_environment(src, Path("/cfg/aspm.yml"))
    assert env["PATH"] == "/usr/bin" and env["DOJO_TOKEN"] == "t" * 12            # what the CLI needs stays
    for dropped in ("ASPM_SECRET_KEY", "ASPM_IDENTITY_DB_URL", "ASPM_TOTP_ENCRYPTION_KEYS", "ASPM_DOJO_WRITE_TOKEN",
                    "ASPM_API_LOG_LEVEL"):
        assert dropped not in env, dropped
    assert env["ASPM_CONFIG"] == "/cfg/aspm.yml" and env["NO_COLOR"] == "1" and env["TERM"] == "dumb"
    assert all(not k.startswith(API_ONLY_PREFIXES) for k in env)


def test_secret_values_include_the_ones_the_child_never_gets():
    src = {"ASPM_SECRET_KEY": "k" * 40, "DOJO_TOKEN": "t" * 12, "SMTP_PASSWORD": "pw-123456", "DOJO_URL": "http://dojo:8080",
           "SHORT_TOKEN": "abc", "HOME": "/home/x"}
    vals = secret_values(src)
    assert "k" * 40 in vals and "t" * 12 in vals and "pw-123456" in vals
    assert "http://dojo:8080" not in vals and "abc" not in vals and "/home/x" not in vals     # URLs and short values are not secrets


def test_the_command_line_is_fixed_and_has_no_shell():
    argv = command_argv(["enrich", "explain", "--severity", "high"], Path("/cfg/aspm.yml"))
    assert argv == [sys.executable, "-m", "aspm", "--config", "/cfg/aspm.yml", "enrich", "explain", "--severity", "high"]


def test_scrub_keeps_ordinary_text():
    assert scrub("PASS  doctor: 12 checks, 0 failed") == "PASS  doctor: 12 checks, 0 failed"


SRC = {"PATH": "/usr/bin", "DOJO_TOKEN": "read-token-0123456789", "ASPM_DOJO_WRITE_TOKEN": "write-token-9876543210"}


def test_a_normal_child_gets_the_read_token_and_never_the_write_token():
    env = child_environment(SRC, Path("/cfg/aspm.yml"))
    assert env["DOJO_TOKEN"] == "read-token-0123456789" and "ASPM_DOJO_WRITE_TOKEN" not in env
    assert "write-token-9876543210" not in env.values()


def test_a_writing_child_gets_the_write_token_as_dojo_token_and_nothing_else_of_it():
    env = child_environment(SRC, Path("/cfg/aspm.yml"), dojo_write=True)
    assert env["DOJO_TOKEN"] == "write-token-9876543210"
    assert "ASPM_DOJO_WRITE_TOKEN" not in env and "read-token-0123456789" not in env.values()


def test_a_writing_child_without_a_write_token_is_refused_not_silently_downgraded():
    for src in ({"DOJO_TOKEN": "read-token-0123456789"}, {"DOJO_TOKEN": "x" * 12, "ASPM_DOJO_WRITE_TOKEN": ""}):
        with pytest.raises(ValueError):
            child_environment(src, Path("/cfg/aspm.yml"), dojo_write=True)


def test_real_children_see_exactly_what_the_environment_says_and_the_output_masks_both_tokens():
    code = "import os; print('T=' + str(os.environ.get('DOJO_TOKEN'))); print('W=' + str(os.environ.get('ASPM_DOJO_WRITE_TOKEN')))"
    secrets = secret_values(SRC)
    reading = run_process(py(code), env=child_environment({**os.environ, **SRC}, Path("/c")), cwd=None, timeout_s=20,
                          secrets=secrets)
    writing = run_process(py(code), env=child_environment({**os.environ, **SRC}, Path("/c"), dojo_write=True), cwd=None,
                          timeout_s=20, secrets=secrets)
    for r in (reading, writing):                                  # neither token ever appears in captured output
        assert "read-token-0123456789" not in r.output and "write-token-9876543210" not in r.output
    assert "W=None" in reading.output and "W=None" in writing.output          # the variable itself never reaches a child
    assert reading.output.count("***") == 1 and writing.output.count("***") == 1   # each child had a token, masked
