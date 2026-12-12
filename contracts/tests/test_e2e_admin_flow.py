"""Coordinator end-to-end check of administration over HTTP: the administrator creates an operator and a viewer
(forced password change, MFA enrolment), and the permission boundaries hold for real users on the real app.
Run from the project root:  python -m pytest contracts/tests/test_e2e_admin_flow.py -q"""
import os
from pathlib import Path

import pyotp
import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[2]
ADMIN_PW = "correct horse battery staple 42"
TEMP_PW = "initial password for new user 7"
NEW_PW = "a fresh password nobody guessed 9"


@pytest.fixture
def app_env(tmp_path, monkeypatch):
    data = tmp_path / "data"
    data.mkdir(mode=0o700)
    monkeypatch.setenv("ASPM_CONFIG", str(ROOT / "tests" / "aspm.test.yml"))
    monkeypatch.setenv("ASPM_DATA_DIR", str(data))
    monkeypatch.setenv("ASPM_IDENTITY_DB_URL", f"sqlite:///{tmp_path / 'identity.db'}")
    monkeypatch.setenv("ASPM_SECRET_KEY", "s" * 48)
    monkeypatch.setenv("ASPM_TOTP_ENCRYPTION_KEYS", Fernet.generate_key().decode())
    monkeypatch.setenv("ASPM_ARGON2_TIME_COST", "1")
    monkeypatch.setenv("ASPM_ARGON2_MEMORY_KIB", "64")
    import aspm_api.security                                                # noqa: F401
    from aspm_api.identity import settings as ids, migrate
    ids.set_settings(None)
    migrate.upgrade(os.environ["ASPM_IDENTITY_DB_URL"])
    from aspm_api.app import create_app
    from aspm_api.settings import ApiSettings
    app = create_app(ApiSettings(orchestrator_config=ROOT / "tests" / "aspm.test.yml", contracts_dir=ROOT / "contracts"))
    with TestClient(app, base_url="https://testserver"):          # keeps the app lifespan (identity start-up) running
        yield app, data
    ids.set_settings(None)


def new_client(app):
    c = TestClient(app, base_url="https://testserver")
    c.get("/api/v1/auth/me")                                  # hands out the CSRF cookie
    return c


def h(c):
    return {"X-CSRF-Token": c.cookies.get("aspm_csrf", "")}


def finish_login(c, username, password, new_password=None, secret=None):
    """Drive the login state machine to 'authenticated' using the server's own state. Returns the TOTP secret."""
    r = c.post("/api/v1/auth/login", json={"username": username, "password": password}, headers=h(c))
    assert r.status_code == 200, r.text
    for _ in range(8):
        state = c.get("/api/v1/auth/me").json()["data"]["state"]
        if state == "authenticated":
            return secret
        if state == "password_change_required":
            r = c.post("/api/v1/auth/password/change", json={"current_password": password,
                                                              "new_password": new_password}, headers=h(c))
            password = new_password
        elif state == "mfa_enrollment_required":
            started = c.post("/api/v1/auth/mfa/enroll/start", headers=h(c))
            assert started.status_code == 200, started.text
            secret = started.json()["data"]["secret_b32"]
            r = c.post("/api/v1/auth/mfa/enroll/confirm", json={"code": pyotp.TOTP(secret).now()}, headers=h(c))
        elif state == "mfa_required":
            r = c.post("/api/v1/auth/mfa/verify", json={"code": pyotp.TOTP(secret).now()}, headers=h(c))
        else:
            raise AssertionError(state)
        assert r.status_code == 200, r.text
    raise AssertionError("login did not finish")


@pytest.fixture
def world(app_env):
    app, data = app_env
    admin = new_client(app)
    admin.post("/api/v1/setup/bootstrap", json={"username": "admin", "password": ADMIN_PW}, headers=h(admin))
    # ^ today the token file only appears after a first (refused) request: WP3 is asked to create it at start-up
    token = (data / "bootstrap-token").read_text().strip()
    r = admin.post("/api/v1/setup/bootstrap", json={"username": "admin", "password": ADMIN_PW, "display_name": "Admin",
                                                   "setup_token": token}, headers=h(admin))
    assert r.status_code == 200, r.text
    finish_login(admin, "admin", ADMIN_PW)
    return app, admin


def make_user(admin, name, role):
    r = admin.post("/api/v1/users", json={"username": name, "display_name": name.title(),
                                          "initial_password": TEMP_PW, "roles": [role]}, headers=h(admin))
    assert r.status_code == 201, r.text
    return r.json()["data"]


def test_admin_creates_users_who_must_change_password_and_enrol(world):
    app, admin = world
    u = make_user(admin, "olivia", "operator")
    assert u["roles"] == ["operator"] and u["mfa_enabled"] is False
    c = new_client(app)
    finish_login(c, "olivia", TEMP_PW, new_password=NEW_PW)           # forced change, then MFA enrolment
    me = c.get("/api/v1/auth/me").json()["data"]
    assert me["state"] == "authenticated" and me["roles"] == ["operator"]
    assert "scans.launch" in me["permissions"] and "users.manage" not in me["permissions"]


def test_permission_boundaries_for_real_users(world):
    app, admin = world
    make_user(admin, "olivia", "operator")
    make_user(admin, "victor", "viewer")
    op, vw = new_client(app), new_client(app)
    finish_login(op, "olivia", TEMP_PW, new_password=NEW_PW)
    finish_login(vw, "victor", TEMP_PW, new_password=NEW_PW)
    # operator cannot manage users, read audit, or change settings
    assert op.post("/api/v1/users", json={"username": "x" * 5, "display_name": "x", "initial_password": TEMP_PW,
                                          "roles": ["viewer"]}, headers=h(op)).status_code == 403
    assert op.get("/api/v1/audit").status_code == 403
    assert op.patch("/api/v1/settings", json={"mfa_required": False}, headers=h(op)).status_code == 403
    # viewer cannot launch a scan; operator passes authorization (the request itself may be refused by the asset rules)
    body = {"asset_id": "nope", "scanner": "nuclei", "profile": "passive"}
    assert vw.post("/api/v1/scans", json=body, headers=h(vw)).status_code == 403
    assert op.post("/api/v1/scans", json=body, headers=h(op)).status_code in (404, 409, 422, 502)
    # no privilege escalation: an operator cannot grant themselves the administrator role
    me = op.get("/api/v1/auth/me").json()["data"]
    assert op.patch(f"/api/v1/users/{me['id']}", json={"roles": ["administrator"]}, headers=h(op)).status_code == 403
    # the administrator can read the audit trail, which holds the denials and the creations
    audit = admin.get("/api/v1/audit?page_size=200").json()["data"]
    actions = {(e["action"], e["outcome"]) for e in audit}
    assert ("user.create", "success") in actions and ("authz.check", "denied") in actions
    blob = str(audit)
    assert not any(pw in blob for pw in (ADMIN_PW, TEMP_PW, NEW_PW)), "a real password value reached the audit log"


def test_audit_api_has_no_write_route(world):
    app, admin = world
    for method in ("post", "put", "patch", "delete"):
        r = getattr(admin, method)("/api/v1/audit", headers=h(admin))
        assert r.status_code in (404, 405), (method, r.status_code)


def test_last_administrator_and_self_disable_are_protected(world):
    app, admin = world
    me = admin.get("/api/v1/auth/me").json()["data"]
    assert admin.post(f"/api/v1/users/{me['id']}/disable", headers=h(admin)).status_code in (403, 409, 422)
    assert admin.get(f"/api/v1/users/{me['id']}").json()["data"]["active"] is True


def test_disabling_a_user_revokes_their_session(world):
    app, admin = world
    u = make_user(admin, "olivia", "operator")
    op = new_client(app)
    finish_login(op, "olivia", TEMP_PW, new_password=NEW_PW)
    assert op.get("/api/v1/assets").status_code in (200, 502)
    assert admin.post(f"/api/v1/users/{u['id']}/disable", headers=h(admin)).status_code == 200
    assert op.get("/api/v1/auth/me").status_code == 401


def test_settings_roundtrip_and_validation(world):
    app, admin = world
    s = admin.get("/api/v1/settings").json()["data"]
    assert set(s) >= {"session_idle_minutes", "session_absolute_hours", "mfa_required", "password_min_length",
                      "lockout_threshold", "lockout_minutes"}
    assert admin.patch("/api/v1/settings", json={"password_min_length": 3}, headers=h(admin)).status_code == 422
    r = admin.patch("/api/v1/settings", json={"session_idle_minutes": 20}, headers=h(admin))
    assert r.status_code == 200 and r.json()["data"]["session_idle_minutes"] == 20
