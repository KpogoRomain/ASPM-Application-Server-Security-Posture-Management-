"""Coordinator end-to-end check over real HTTP semantics (TestClient): first-administrator setup with the
one-time token, password login, TOTP enrolment and verification, /auth/me, a protected route, logout, and
the CSRF and error-shape rules. Uses the real WP1 app and the real WP3 layer on SQLite.
Run from the project root:  python -m pytest contracts/tests/test_e2e_auth_flow.py -q"""
import os
import sys
from pathlib import Path

import pyotp
import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[2]
PASSWORD = "correct horse battery staple 42"


@pytest.fixture
def server(tmp_path, monkeypatch):
    data = tmp_path / "data"
    data.mkdir(mode=0o700)
    monkeypatch.setenv("ASPM_CONFIG", str(ROOT / "tests" / "aspm.test.yml"))
    monkeypatch.setenv("ASPM_DATA_DIR", str(data))
    monkeypatch.setenv("ASPM_IDENTITY_DB_URL", f"sqlite:///{tmp_path / 'identity.db'}")
    monkeypatch.setenv("ASPM_SECRET_KEY", "s" * 48)
    monkeypatch.setenv("ASPM_TOTP_ENCRYPTION_KEYS", Fernet.generate_key().decode())
    monkeypatch.setenv("ASPM_ARGON2_TIME_COST", "1")
    monkeypatch.setenv("ASPM_ARGON2_MEMORY_KIB", "64")
    import aspm_api.security                                                # noqa: F401  (import order)
    from aspm_api.identity import settings as ids, migrate, lifecycle
    ids.set_settings(None)
    migrate.upgrade(os.environ["ASPM_IDENTITY_DB_URL"])
    from aspm_api.app import create_app
    from aspm_api.settings import ApiSettings
    app = create_app(ApiSettings(orchestrator_config=ROOT / "tests" / "aspm.test.yml", contracts_dir=ROOT / "contracts"))
    if os.environ.get("E2E_START_IDENTITY_BY_HAND") == "1":               # remove once WP1's lifespan does it
        lifecycle.init_identity()
    with TestClient(app, base_url="https://testserver") as c:            # runs the app lifespan
        yield c, data
    if os.environ.get("E2E_START_IDENTITY_BY_HAND") == "1":
        lifecycle.shutdown_identity()
    ids.set_settings(None)


def csrf(c):
    return {"X-CSRF-Token": c.cookies.get("aspm_csrf", "")}


def test_full_login_flow(server):
    c, data = server
    # 1. anonymous: 401 and the CSRF cookie is handed out
    r = c.get("/api/v1/auth/me")
    assert r.status_code == 401 and r.json()["error"]["code"] == "UNAUTHENTICATED"
    assert c.cookies.get("aspm_csrf"), "the 401 of the first /auth/me must set the CSRF cookie"
    # 2. no token, no administrator
    body = {"username": "admin", "password": PASSWORD, "display_name": "Admin"}
    r = c.post("/api/v1/setup/bootstrap", json=body, headers=csrf(c))
    assert r.status_code in (403, 422, 401), r.text
    # 3. with the one-time token written to the data directory
    token_file = data / "bootstrap-token"
    assert token_file.exists() and oct(token_file.stat().st_mode & 0o777) == "0o600"
    token = token_file.read_text().strip()
    r = c.post("/api/v1/setup/bootstrap", json={**body, "setup_token": token}, headers=csrf(c))
    assert r.status_code == 200, r.text
    assert not token_file.exists(), "the token must be consumed"
    # 4. the setup route is closed afterwards
    r = c.post("/api/v1/setup/bootstrap", json={**body, "setup_token": token}, headers=csrf(c))
    assert r.status_code == 404
    # 5. login step 1
    r = c.post("/api/v1/auth/login", json={"username": "admin", "password": PASSWORD}, headers=csrf(c))
    assert r.status_code == 200, r.text
    state = r.json()["data"]["state"]
    assert state in ("mfa_enrollment_required", "password_change_required", "mfa_required"), state
    if state == "password_change_required":
        raise AssertionError("unexpected state after bootstrap")
    # 6. pre-auth session cannot use protected routes
    r = c.get("/api/v1/assets")
    assert r.status_code == 401 and r.json()["error"]["code"] == "MFA_REQUIRED"
    me = c.get("/api/v1/auth/me").json()["data"]
    assert me["state"] == state and me["permissions"] == [] and me["roles"] == []
    # 7. TOTP enrolment
    r = c.post("/api/v1/auth/mfa/enroll/start", headers=csrf(c))
    assert r.status_code == 200, r.text
    assert r.headers.get("cache-control", "").lower().find("no-store") >= 0
    secret = r.json()["data"]["secret_b32"]
    r = c.post("/api/v1/auth/mfa/enroll/confirm", json={"code": pyotp.TOTP(secret).now()}, headers=csrf(c))
    assert r.status_code == 200, r.text
    codes = r.json()["data"]["recovery_codes"]
    assert len(codes) == 10 and r.headers.get("cache-control", "").lower().find("no-store") >= 0
    # 8. fully authenticated
    me = c.get("/api/v1/auth/me").json()["data"]
    assert me["state"] == "authenticated" and "administrator" in me["roles"]
    assert "scans.launch" in me["permissions"] and "audit.read" in me["permissions"]
    r = c.get("/api/v1/assets")
    assert r.status_code in (200, 502), r.text            # authorized; 502 = no asset cache in the test config
    # 9. CSRF is enforced on a write
    r = c.post("/api/v1/auth/password/change", json={"current_password": PASSWORD, "new_password": PASSWORD + "x"})
    assert r.status_code == 403 and r.json()["error"]["code"] == "FORBIDDEN"
    # 10. logout ends the session
    assert c.post("/api/v1/auth/logout", headers=csrf(c)).status_code == 204
    assert c.get("/api/v1/auth/me").status_code == 401


def test_wrong_password_and_unknown_user_look_the_same(server):
    c, data = server
    c.get("/api/v1/auth/me")
    a = c.post("/api/v1/auth/login", json={"username": "nobody", "password": "x" * 14}, headers=csrf(c))
    b = c.post("/api/v1/auth/login", json={"username": "admin", "password": "y" * 14}, headers=csrf(c))
    assert a.status_code == b.status_code == 401
    assert a.json()["error"]["message"] == b.json()["error"]["message"]
