"""Step B: `aspm-web health` against stand-in servers (no Docker needed in systemd mode)."""
import socket
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from conftest import run_web


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class H(BaseHTTPRequestHandler):
    def do_GET(self):
        ok = self.path in ("/api/v1/system/health", "/healthz")
        self.send_response(200 if ok else 404)
        self.end_headers()
        self.wfile.write(b"{}")

    def log_message(self, *a):
        pass


@pytest.fixture()
def servers():
    made = []

    def start(port):
        srv = HTTPServer(("127.0.0.1", port), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        made.append(srv)

    yield start
    for s in made:
        s.shutdown()


def test_health_reports_each_component(project, servers):
    run_web(project, "init", "--mode", "systemd")
    api, proxy, db = free_port(), free_port(), free_port()
    servers(api)
    servers(proxy)
    dbsock = socket.socket()
    dbsock.bind(("127.0.0.1", db))
    dbsock.listen(1)
    env = {"ASPM_API_PORT": str(api), "ASPM_PROXY_HEALTH_PORT": str(proxy), "ASPM_IDENTITY_DB_PORT": str(db), "ASPM_HTTPS_PORT": str(free_port())}
    try:
        r = run_web(project, "health", env=env, check=False)
    finally:
        dbsock.close()
    lines = {l.split()[0]: l.split()[1] for l in r.stdout.splitlines()}
    assert lines == {"identity-db": "UP", "api": "UP", "proxy": "UP", "via-proxy": "DOWN"}     # no TLS server in this test
    assert r.returncode != 0


def test_health_marks_a_stopped_api_down(project, servers):
    run_web(project, "init", "--mode", "systemd")
    env = {"ASPM_API_PORT": str(free_port()), "ASPM_PROXY_HEALTH_PORT": str(free_port()), "ASPM_IDENTITY_DB_PORT": str(free_port()), "ASPM_HTTPS_PORT": str(free_port())}
    r = run_web(project, "health", env=env, check=False)
    assert "api" in r.stdout and "DOWN" in r.stdout and r.returncode != 0


def test_health_output_contains_no_secrets(project, servers):
    run_web(project, "init", "--mode", "systemd")
    r = run_web(project, "health", env={"ASPM_API_PORT": str(free_port())}, check=False)
    text = (project / "deploy/web-secrets/api.env").read_text()
    for line in text.splitlines():
        if line.startswith(("ASPM_SECRET_KEY=", "ASPM_TOTP_ENCRYPTION_KEYS=")):
            assert line.split("=", 1)[1] not in r.stdout + r.stderr
