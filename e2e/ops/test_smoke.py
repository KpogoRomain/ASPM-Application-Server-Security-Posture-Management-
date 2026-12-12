"""The smoke script (deploy/bin/aspm_smoke.py) and its aspm-web wiring. Everything runs against throw-away local servers and stub commands."""
import http.server, os, shutil, sqlite3, ssl, subprocess, sys, threading
from pathlib import Path

import pytest
from conftest import ROOT, run_web

SMOKE = ROOT / "deploy" / "bin" / "aspm_smoke.py"
pytestmark = pytest.mark.skipif(not shutil.which("openssl"), reason="openssl not available")


def smoke(*args, env=None):
    e = {k: v for k, v in os.environ.items() if k not in ("SSL_CERT_FILE",)}
    e.update(env or {})
    return subprocess.run([sys.executable, "-I", str(SMOKE), *args], capture_output=True, text=True, env=e, timeout=120)


def make_cert(tmp, days, cn="aspm.test"):
    key, crt = tmp / f"k{days}.pem", tmp / f"c{days}.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(key), "-out", str(crt), "-days", str(days),
                    "-subj", f"/CN={cn}", "-addext", f"subjectAltName=DNS:{cn}", "-addext", "basicConstraints=critical,CA:TRUE",
                    "-addext", "keyUsage=critical,keyCertSign,digitalSignature"], check=True, capture_output=True)
    return key, crt


class H(http.server.BaseHTTPRequestHandler):
    code = 200

    def do_GET(self):
        code, ctype, body = self.server.code, "text/html", b"<html>app</html>"
        if self.path.startswith("/static/"):
            code, ctype, body = (200, "text/html", body) if getattr(self.server, "static_html", False) else (404, "text/plain", b"")
        elif self.path.startswith("/assets") and getattr(self.server, "assets_as_files", False):
            code, ctype, body = 404, "text/plain", b""
        self.send_response(code); self.send_header("Content-Type", ctype); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)

    def log_message(self, *a):
        pass


@pytest.fixture()
def servers(tmp_path):
    out = {}
    def start(tls=None, code=200, assets_as_files=False, static_html=False):
        s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        s.code, s.assets_as_files, s.static_html = code, assets_as_files, static_html
        if tls:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(str(tls[1]), str(tls[0])); s.socket = ctx.wrap_socket(s.socket, server_side=True)
        threading.Thread(target=s.serve_forever, daemon=True).start()
        out.setdefault("all", []).append(s)
        return s
    yield start
    for s in out.get("all", []):
        s.shutdown(); s.server_close()


def lines(r):
    return [l for l in r.stdout.splitlines() if l[:4] in ("OK  ", "FAIL", "SKIP")]


def test_nothing_configured_skips_everything_and_passes():
    r = smoke()
    assert r.returncode == 0 and all(l.startswith("SKIP") for l in lines(r)) and len(lines(r)) == 6


def test_state_db_ok_corrupt_and_missing(tmp_path):
    good = tmp_path / "state.db"
    c = sqlite3.connect(good); c.execute("create table t(a)"); c.execute("insert into t values ('SECRET-ROW')"); c.commit(); c.close()
    r = smoke("--state-db", str(good))
    assert r.returncode == 0 and "OK   orchestrator state.db" in r.stdout and "SECRET-ROW" not in r.stdout + r.stderr
    bad = tmp_path / "bad.db"; bad.write_bytes(b"this is not a database" * 100)
    assert smoke("--state-db", str(bad)).returncode == 1
    r = smoke("--state-db", str(tmp_path / "none.db"))
    assert r.returncode == 1 and "FAIL orchestrator state.db" in r.stdout


def test_state_db_is_opened_read_only(tmp_path):
    p = tmp_path / "state.db"
    c = sqlite3.connect(p); c.execute("create table t(a)"); c.commit(); c.close()
    before = p.stat().st_mtime_ns
    smoke("--state-db", str(p))
    assert p.stat().st_mtime_ns == before and not list(tmp_path.glob("state.db-*"))


def test_api_health_up_and_down(servers):
    ok = servers()
    assert "OK   API health" in smoke("--api-url", f"http://127.0.0.1:{ok.server_port}/h").stdout
    bad = servers(code=503)
    r = smoke("--api-url", f"http://127.0.0.1:{bad.server_port}/h")
    assert r.returncode == 1 and "FAIL API health - HTTP 503" in r.stdout
    assert smoke("--api-url", "http://127.0.0.1:1/h").returncode == 1


def test_certificate_days_left_untrusted_and_expiring(servers, tmp_path):
    key, crt = make_cert(tmp_path, 60)
    s = servers(tls=(key, crt))
    args = ["--tls", "aspm.test", "--connect", f"127.0.0.1:{s.server_port}"]
    r = smoke(*args, "--ca-file", str(crt))
    assert r.returncode == 0 and "OK   proxy certificate - trusted, 5" in r.stdout          # 59 or 60 days
    r = smoke(*args)                                                                        # CA not trusted
    assert r.returncode == 1 and "not trusted" in r.stdout
    r = smoke(*args, "--ca-file", str(crt), "--min-cert-days", "90")
    assert r.returncode == 1 and "expires in" in r.stdout and "RUNBOOK" in r.stdout
    key2, crt2 = make_cert(tmp_path, 30, cn="other.test")
    assert smoke("--tls", "aspm.test", "--connect", f"127.0.0.1:{servers(tls=(key2, crt2)).server_port}", "--ca-file", str(crt2)).returncode == 1   # name mismatch


def test_assets_pages_must_serve_the_app(servers, tmp_path):
    key, crt = make_cert(tmp_path, 60)
    args = lambda s: ["--tls", "aspm.test", "--connect", f"127.0.0.1:{s.server_port}", "--ca-file", str(crt)]
    r = smoke(*args(servers(tls=(key, crt))))
    assert r.returncode == 0 and "OK   app pages" in r.stdout
    r = smoke(*args(servers(tls=(key, crt), assets_as_files=True)))                      # the bug found on the real stack
    assert r.returncode == 1 and "FAIL app pages" in r.stdout and "/assets/<name> answered HTTP 404" in r.stdout
    r = smoke(*args(servers(tls=(key, crt), static_html=True)))
    assert r.returncode == 1 and "missing /static/ file" in r.stdout


def stub(tmp, name, body):
    p = tmp / name
    p.write_text("#!/bin/sh\n" + body); p.chmod(0o755)
    return str(p)


def test_db_check_maps_exit_code_and_hides_output(tmp_path):
    ok = stub(tmp_path, "ok.sh", "echo 'LEAKY-DETAIL password=hunter2'; exit 0\n")
    bad = stub(tmp_path, "bad.sh", "echo 'LEAKY-DETAIL password=hunter2' >&2; exit 3\n")
    r = smoke("--db-check", ok)
    assert r.returncode == 0 and "OK   identity database" in r.stdout and "hunter2" not in r.stdout + r.stderr
    r = smoke("--db-check", bad)
    assert r.returncode == 1 and "FAIL identity database" in r.stdout and "hunter2" not in r.stdout + r.stderr


SELF_OK = """echo 'ASPM adapter self-check (read-only requests; no data and no secrets are printed)'
echo '[OK      ] DefectDojo token - 200'
echo '[SKIPPED ] Wazuh checks - Wazuh is not configured'
exit 0
"""
SELF_BAD = """echo '[OK      ] DefectDojo token'
echo '[MISMATCH] DT permissions - field PROJECT_CREATION missing token=abc123'
echo '[ERROR   ] Wazuh indexer - timeout'
exit 1
"""


def test_selfcheck_is_mapped_item_by_item_without_its_notes(tmp_path):
    r = smoke("--selfcheck", stub(tmp_path, "s.sh", SELF_OK))
    assert r.returncode == 0
    assert "OK   selfcheck: DefectDojo token" in r.stdout and "SKIP selfcheck: Wazuh checks" in r.stdout
    r = smoke("--selfcheck", stub(tmp_path, "b.sh", SELF_BAD))
    assert r.returncode == 1
    assert "OK   selfcheck: DefectDojo token" in r.stdout
    assert "FAIL selfcheck: DT permissions" in r.stdout and "FAIL selfcheck: Wazuh indexer" in r.stdout
    assert "abc123" not in r.stdout + r.stderr and "PROJECT_CREATION" not in r.stdout


def test_selfcheck_that_prints_nothing_usable_fails(tmp_path):
    r = smoke("--selfcheck", stub(tmp_path, "n.sh", "echo 'ERROR: config/aspm.yml was not found'; exit 2\n"))
    assert r.returncode == 1 and "FAIL integrations" in r.stdout
    assert smoke("--selfcheck", str(tmp_path / "missing")).returncode == 1


def test_selfcheck_exit_code_without_a_failing_line_still_fails(tmp_path):
    assert smoke("--selfcheck", stub(tmp_path, "x.sh", "echo '[OK      ] a'; exit 2\n")).returncode == 1


# ---- the wrapper ---------------------------------------------------------------------------------------------------------

@pytest.fixture()
def wired(project, servers, tmp_path):
    run_web(project, "init", "--mode", "systemd")
    key, crt = make_cert(tmp_path, 60)
    api, tls = servers(), servers(tls=(key, crt))
    data = Path(next(l.split("=", 1)[1].strip("'") for l in (project / ".env").read_text().splitlines() if l.startswith("ASPM_DATA_DIR")))
    c = sqlite3.connect(data / "state.db"); c.execute("create table t(a)"); c.commit(); c.close()
    venv = project / ".venv" / "bin"; venv.mkdir(parents=True)
    (venv / "python").write_text("#!/bin/sh\n" + SELF_OK); (venv / "python").chmod(0o755)
    dbstub = tmp_path / "db.sh"; dbstub.write_text("#!/bin/sh\nexit ${STUB_DB_EXIT:-0}\n")
    web = project / "deploy" / "web-secrets" / "web.env"          # web.env wins over the environment, as in a real installation
    web.write_text("\n".join(l for l in web.read_text().splitlines() if not l.startswith(("ASPM_WEB_HOSTNAME=", "ASPM_TLS_MODE="))) + "\nASPM_WEB_HOSTNAME=aspm.test\nASPM_TLS_MODE=custom\n")
    env = {"ASPM_API_PORT": str(api.server_port), "ASPM_HTTPS_PORT": str(tls.server_port),
           "ASPM_DB_EXEC": "env", "ASPM_DB_SCRIPT": str(dbstub), "SSL_CERT_FILE": str(crt)}
    return project, env


def test_aspm_web_smoke_in_systemd_mode_passes(wired):
    project, env = wired
    r = run_web(project, "smoke", env=env, check=False)
    assert r.returncode == 0, r.stdout + r.stderr
    for item in ("OK   orchestrator state.db", "OK   identity database", "OK   API health", "OK   proxy certificate", "OK   app pages", "OK   selfcheck: DefectDojo token", "ALL CHECKS PASSED"):
        assert item in r.stdout, r.stdout
    assert "hunter2" not in r.stdout + r.stderr


def test_aspm_web_smoke_reports_a_failing_database_check_and_can_skip_selfcheck(wired):
    project, env = wired
    r = run_web(project, "smoke", env={**env, "STUB_DB_EXIT": "4", "ASPM_SMOKE_SELFCHECK": "0"}, check=False)
    assert r.returncode == 1 and "FAIL identity database" in r.stdout and "SKIP integrations" in r.stdout


def test_aspm_web_db_check_runs_the_check_command(wired):
    project, env = wired
    assert run_web(project, "db-check", env=env, check=False).returncode == 0
    assert run_web(project, "db-check", env={**env, "STUB_DB_EXIT": "4"}, check=False).returncode != 0


def test_help_lists_the_new_commands(project):
    h = run_web(project, "help").stdout
    for c in ("db-check", "smoke", "e2e"):
        assert f"aspm-web {c}" in h


def test_aspm_web_e2e_wires_the_suite_to_this_installation(wired, tmp_path):
    """`aspm-web e2e` derives URL, connect address, token file from the installation's own settings and runs the real suite."""
    project, env = wired
    sys.path.insert(0, str(ROOT / "e2e" / "flow"))
    try:
        from fake_stack import Running, Stack
    finally:
        sys.path.pop(0)
    shutil.copytree(ROOT / "e2e" / "flow", project / "e2e" / "flow", ignore=shutil.ignore_patterns("__pycache__", ".state", "test_selftest*", "fake_stack.py"))
    data = Path(next(l.split("=", 1)[1].strip("'") for l in (project / ".env").read_text().splitlines() if l.startswith("ASPM_DATA_DIR")))
    key, crt = make_cert(tmp_path, 5)
    st = Stack(data)
    run = Running(st, (str(crt), str(key)))
    try:
        e = {**env, "ASPM_HTTPS_PORT": str(run.port), "ASPM_E2E_HTTP_PORT": str(run.http_port), "SSL_CERT_FILE": str(crt),
             "ASPM_E2E_TOTP_REPLAY_GUARD": "0"}
        r = run_web(project, "e2e", "-q", "-p", "no:cacheprovider", env=e, check=False)
    finally:
        run.stop()
    assert r.returncode == 0, r.stdout[-2500:] + r.stderr[-800:]
    assert "passed" in r.stdout and "failed" not in r.stdout
    assert (project / "e2e" / "flow" / ".state" / "admin.json").stat().st_mode & 0o777 == 0o600


def test_aspm_web_e2e_explains_a_missing_pytest(project, tmp_path):
    run_web(project, "init", "--mode", "systemd")
    fake = tmp_path / "bin"; fake.mkdir()
    (fake / "python3").write_text("#!/bin/sh\n[ \"$1\" = -c ] && exit 1\nexit 0\n"); (fake / "python3").chmod(0o755)
    r = run_web(project, "e2e", env={"PATH": f"{fake}:{os.environ['PATH']}"}, check=False)
    assert r.returncode != 0 and "pytest" in r.stderr
