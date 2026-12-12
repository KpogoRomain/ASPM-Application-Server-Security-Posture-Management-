"""Configuration, fixtures and helpers of the end-to-end suite (real stack, through the proxy). Everything comes from environment variables;
no secret is ever read from a command line or printed. Nothing runs unless ASPM_E2E_BASE_URL is set.
There is deliberately no conftest.py in this folder (it would clash with e2e/ops/conftest.py): the test files import the fixtures from here.

  ASPM_E2E_BASE_URL            https://aspm.internal            (required)
  ASPM_E2E_CA_FILE             path of the proxy's CA certificate (`aspm-web proxy-ca FILE`); omit for a publicly trusted certificate
  ASPM_E2E_CONNECT             127.0.0.1:443                    connect here, keep the URL's name for TLS and Host
  ASPM_E2E_HTTP_PORT           80                               the cleartext port, to check the redirect
  ASPM_E2E_ALLOW_HTTP          1                                only for a loopback http URL (never for the real stack)
  ASPM_E2E_SETUP_TOKEN_FILE    <data folder>/bootstrap-token    needed only while no administrator exists
  ASPM_E2E_STATE_DIR           e2e/flow/.state                  holds the dedicated test administrator (mode 600); not in git
  ASPM_E2E_ASSET / _SCANNER / _PROFILE / _TARGET               the AUTHORISED test asset to scan (all three first ones required, else the scan steps are skipped)
  ASPM_E2E_SCAN_TIMEOUT        1800                             seconds to wait for the scan
  ASPM_E2E_EXPECT_FINDINGS     1                                0 if the test target legitimately has no findings
  ASPM_E2E_TOTP_REPLAY_GUARD   1                                wait for a new 30 s window before reusing a TOTP code (0 only against the stand-in)
"""
from __future__ import annotations

import json
import os
import secrets
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

import pytest

from client import Api
from totp import next_window_wait, totp

HERE = Path(__file__).resolve().parent
ADMIN_USERNAME = "aspm-e2e-admin"
TERMINAL = ("scan.completed", "scan.failed")
EVENT_TYPES = {"scan.requested", "scan.queued", "scan.stage_changed", "scan.log_appended", "scan.completed", "scan.failed"}


@dataclass
class Cfg:
    base_url: str
    ca_file: Optional[str]
    connect: Optional[str]
    http_port: int
    allow_http: bool
    token_file: Optional[str]
    state_dir: Path
    asset: Optional[str]
    scanner: Optional[str]
    profile: Optional[str]
    target: Optional[str]
    scan_timeout: float
    expect_findings: bool
    replay_guard: bool

    @property
    def can_scan(self) -> bool:
        return bool(self.asset and self.scanner and self.profile)


def _env(name, default=None):
    v = os.environ.get(name, "").strip()
    return v or default


@pytest.fixture(scope="session")
def cfg() -> Cfg:
    base = _env("ASPM_E2E_BASE_URL")
    if not base:
        pytest.skip("ASPM_E2E_BASE_URL is not set: the end-to-end suite runs only against a stack you name (see e2e/flow/conftest.py)")
    state = Path(_env("ASPM_E2E_STATE_DIR", str(HERE / ".state")))
    return Cfg(base, _env("ASPM_E2E_CA_FILE"), _env("ASPM_E2E_CONNECT"), int(_env("ASPM_E2E_HTTP_PORT", "80")), _env("ASPM_E2E_ALLOW_HTTP") == "1",
               _env("ASPM_E2E_SETUP_TOKEN_FILE"), state, _env("ASPM_E2E_ASSET"), _env("ASPM_E2E_SCANNER"), _env("ASPM_E2E_PROFILE"), _env("ASPM_E2E_TARGET"),
               float(_env("ASPM_E2E_SCAN_TIMEOUT", "1800")), _env("ASPM_E2E_EXPECT_FINDINGS", "1") != "0", _env("ASPM_E2E_TOTP_REPLAY_GUARD", "1") != "0")


def new_client(cfg: Cfg) -> Api:
    api = Api(cfg.base_url, ca_file=cfg.ca_file, connect=cfg.connect, allow_http=cfg.allow_http)
    api.get("/api/v1/auth/me")                           # the first response hands out the CSRF cookie
    return api


def brief(r) -> str:
    """What may be shown about a response when a check fails: status and error code only, never a body."""
    try:
        return f"HTTP {r.status} {r.json()['error']['code']}"
    except Exception:
        return f"HTTP {r.status}"


class Totp:
    """Hands out TOTP codes and never reuses one inside the same 30 s window (servers refuse a replayed code)."""
    def __init__(self, guard: bool):
        self.guard, self.last = guard, {}

    def code(self, secret: str) -> str:
        if self.guard and self.last.get(secret) == int(time.time() // 30):
            time.sleep(next_window_wait())
        self.last[secret] = int(time.time() // 30)
        return totp(secret)


@pytest.fixture(scope="session")
def codes(cfg) -> Totp:
    return Totp(cfg.replay_guard)


def finish_login(api: Api, codes: Totp, username: str, password: str, *, new_password: Optional[str] = None, secret: Optional[str] = None, on_secret=None):
    """Drive the login state machine to 'authenticated' using the server's own state. Returns (secret, password)."""
    r = api.post("/api/v1/auth/login", {"username": username, "password": password})
    assert r.status == 200, "login step 1: " + brief(r)
    for _ in range(8):
        state = api.get("/api/v1/auth/me").data["state"]
        if state == "authenticated":
            return secret, password
        if state == "password_change_required":
            assert new_password, "the account must change its password but no new one was given"
            r = api.post("/api/v1/auth/password/change", {"current_password": password, "new_password": new_password})
            password = new_password
        elif state == "mfa_enrollment_required":
            started = api.post("/api/v1/auth/mfa/enroll/start")
            assert started.status == 200, "enroll start: " + brief(started)
            assert "no-store" in started.headers.get("cache-control", "").lower(), "the secret must not be cacheable"
            secret = started.data["secret_b32"]
            if on_secret:
                on_secret(secret)                       # persisted BEFORE it is confirmed, so a crash cannot lose it
            r = api.post("/api/v1/auth/mfa/enroll/confirm", {"code": codes.code(secret)})
            if r.status == 200:
                assert len(r.data["recovery_codes"]) == 10 and "no-store" in r.headers.get("cache-control", "").lower()
        elif state == "mfa_required":
            assert secret, "the account has MFA but the suite holds no secret for it"
            r = api.post("/api/v1/auth/mfa/verify", {"code": codes.code(secret)})
        else:
            raise AssertionError(f"unexpected login state {state!r}")
        assert r.status == 200, f"state {state}: " + brief(r)
    raise AssertionError("login did not finish in 8 steps")


# ---- the dedicated test administrator -----------------------------------------------------------------------------------------------------------------

def _state_file(cfg) -> Path:
    return cfg.state_dir / "admin.json"


def _save(cfg, data: dict):
    cfg.state_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(cfg.state_dir, 0o700)
    f = _state_file(cfg)
    fd = os.open(f, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        json.dump(data, fh)
    os.chmod(f, 0o600)


@pytest.fixture(scope="module")
def admin(cfg, codes):
    """A logged-in administrator. First run on a fresh install: creates the dedicated administrator `aspm-e2e-admin` with the one-time
    setup token and keeps its password and TOTP secret in the state folder (mode 600). Later runs sign in with them."""
    api = new_client(cfg)
    f = _state_file(cfg)
    if f.exists():
        st = json.loads(f.read_text())
        assert st.get("secret"), f"{f} has no TOTP secret: the first run did not finish. Remove it and (on a fresh install) run again"
    else:
        if not cfg.token_file or not Path(cfg.token_file).is_file():
            pytest.skip("no test administrator yet and no setup token file: set ASPM_E2E_SETUP_TOKEN_FILE (a fresh install) or create "
                        f"{f} by running the suite on a fresh install; see docs/ops/RUNBOOK.md")
        token = Path(cfg.token_file).read_text().strip()
        password = secrets.token_urlsafe(24)
        r = api.post("/api/v1/setup/bootstrap", {"username": ADMIN_USERNAME, "password": password, "display_name": "ASPM e2e (disable after acceptance)", "setup_token": token})
        assert r.status == 200, "bootstrap: " + brief(r)
        st = {"username": ADMIN_USERNAME, "password": password, "secret": None}
        _save(cfg, st)

        def keep(secret):
            st["secret"] = secret
            _save(cfg, st)
        finish_login(api, codes, ADMIN_USERNAME, password, on_secret=keep)
        return api
    finish_login(api, codes, st["username"], st["password"], secret=st["secret"])
    return api
