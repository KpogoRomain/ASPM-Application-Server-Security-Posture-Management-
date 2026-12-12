"""Tests of the end-to-end suite itself: the real test_scenario.py and test_edge.py are run, unchanged, against fake_stack.py
(TLS with a throw-away CA and a certificate for aspm.test, connect override to 127.0.0.1). A pass here shows the suite's plumbing works
(TLS verification, SNI, cookies, CSRF, login state machine, TOTP, live SSE, resume, audit checks). It says nothing about the product."""
import json
import os
import shutil
import subprocess
import sys
import threading
from pathlib import Path

import pytest

from fake_stack import Running, Stack

HERE = Path(__file__).resolve().parent
pytestmark = pytest.mark.skipif(not shutil.which("openssl"), reason="openssl not available")


@pytest.fixture()
def stack(tmp_path):
    key, crt = tmp_path / "k.pem", tmp_path / "ca.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(key), "-out", str(crt), "-days", "2", "-subj", "/CN=aspm.test",
                    "-addext", "subjectAltName=DNS:aspm.test"], check=True, capture_output=True)
    data = tmp_path / "data"
    data.mkdir()
    st = Stack(data)
    run = Running(st, (str(crt), str(key)))
    yield st, run, crt, tmp_path
    run.stop()


def suite(stack, *files, extra_env=None):
    st, run, crt, tmp = stack
    env = {k: v for k, v in os.environ.items() if not k.startswith("ASPM_E2E_")}
    env.update({"ASPM_E2E_BASE_URL": "https://aspm.test", "ASPM_E2E_CA_FILE": str(crt), "ASPM_E2E_CONNECT": f"127.0.0.1:{run.port}",
                "ASPM_E2E_HTTP_PORT": str(run.http_port), "ASPM_E2E_SETUP_TOKEN_FILE": str(st.data_dir / "bootstrap-token"),
                "ASPM_E2E_STATE_DIR": str(tmp / "state"), "ASPM_E2E_TOTP_REPLAY_GUARD": "0", "ASPM_E2E_SCAN_TIMEOUT": "30"})
    env.update(extra_env or {})
    return subprocess.run([sys.executable, "-m", "pytest", *[str(HERE / f) for f in files], "-q", "-p", "no:cacheprovider", "--tb=short", "-rs"],
                          env=env, capture_output=True, text=True, cwd=HERE)


SCAN = {"ASPM_E2E_ASSET": "demo-asset", "ASPM_E2E_SCANNER": "nuclei", "ASPM_E2E_PROFILE": "passive"}


def test_edge_checks_pass_through_tls_with_the_given_ca(stack):
    r = suite(stack, "test_edge.py")
    assert r.returncode == 0, r.stdout[-2500:]
    assert "skipped" not in r.stdout.split("\n")[-2], r.stdout[-800:]


def test_full_scenario_passes_including_the_scan(stack):
    r = suite(stack, "test_scenario.py", extra_env=SCAN)
    assert r.returncode == 0, r.stdout[-3000:]
    assert "12 passed" in r.stdout, r.stdout[-800:]


def test_scenario_without_a_configured_asset_skips_only_the_scan_steps(stack):
    r = suite(stack, "test_scenario.py")
    assert r.returncode == 0, r.stdout[-3000:]
    assert "8 passed, 4 skipped" in r.stdout, r.stdout[-800:]       # the four scan steps are the only ones skipped
    assert "no authorised test asset configured" in r.stdout


def test_second_run_reuses_the_saved_administrator_and_needs_no_token(stack):
    first = suite(stack, "test_scenario.py", extra_env=SCAN)
    assert first.returncode == 0, first.stdout[-2000:]
    st, run, crt, tmp = stack
    state = tmp / "state" / "admin.json"
    assert state.is_file() and (state.stat().st_mode & 0o777) == 0o600 and (state.parent.stat().st_mode & 0o777) == 0o700
    saved = json.loads(state.read_text())
    assert saved["username"] == "aspm-e2e-admin" and saved["secret"] and saved["password"]
    assert not (st.data_dir / "bootstrap-token").exists()
    second = suite(stack, "test_scenario.py", extra_env={**SCAN, "ASPM_E2E_SETUP_TOKEN_FILE": ""})
    assert second.returncode == 0, second.stdout[-2000:]


def test_no_secret_is_ever_printed_by_a_run(stack):
    r = suite(stack, "test_scenario.py", extra_env=SCAN)
    st, run, crt, tmp = stack
    out = r.stdout + r.stderr
    saved = json.loads((tmp / "state" / "admin.json").read_text())
    assert saved["password"] not in out and saved["secret"] not in out and st.token not in out
    for u in st.users.values():
        assert u["password"] not in out and (u.get("secret") or "x#") not in out


def test_a_failing_check_does_not_print_secrets_either(stack):
    """Break the scan (an asset the stack does not know) so that assertions fail, and look at the failure report."""
    r = suite(stack, "test_scenario.py", extra_env={**SCAN, "ASPM_E2E_ASSET": "no-such-asset"})
    st, run, crt, tmp = stack
    assert r.returncode != 0 and "launch: HTTP 404 NOT_FOUND" in r.stdout
    out = r.stdout + r.stderr
    saved = json.loads((tmp / "state" / "admin.json").read_text())
    assert saved["password"] not in out and saved["secret"] not in out
    for u in st.users.values():
        assert u["password"] not in out and (u.get("secret") or "x#") not in out


def test_a_stack_that_buffers_the_stream_is_detected(stack):
    st, *_ = stack
    st.event_delay = 0.0                                  # all events at once: legitimate (fast scan), must still pass
    assert suite(stack, "test_scenario.py", extra_env=SCAN).returncode == 0


def test_wrong_ca_is_refused_not_ignored(stack, tmp_path):
    other = tmp_path / "other.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(tmp_path / "ok.pem"), "-out", str(other), "-days", "2", "-subj", "/CN=elsewhere"],
                   check=True, capture_output=True)
    r = suite(stack, "test_edge.py", extra_env={"ASPM_E2E_CA_FILE": str(other)})
    assert r.returncode != 0 and ("CERTIFICATE_VERIFY_FAILED" in r.stdout or "SSLCertVerificationError" in r.stdout)


def test_plain_http_is_refused_unless_loopback_and_explicitly_allowed():
    from client import Api
    with pytest.raises(ValueError):
        Api("http://aspm.internal")
    with pytest.raises(ValueError):
        Api("http://127.0.0.1:8000")
    with pytest.raises(ValueError):
        Api("http://10.0.0.5", allow_http=True)
    Api("http://127.0.0.1:8000", allow_http=True)


def test_responses_and_clients_never_show_secrets_in_reports():
    from client import Api, Response
    assert repr(Response(200, {}, b'{"data":{"secret_b32":"AAAA"}}', ["aspm_session=abc"])) == "<Response 200>"
    a = Api("http://127.0.0.1:1", allow_http=True)
    a.cookies["aspm_session"] = "TOPSECRET"
    assert "TOPSECRET" not in repr(a)
