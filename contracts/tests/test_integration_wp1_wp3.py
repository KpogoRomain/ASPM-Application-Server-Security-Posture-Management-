"""Coordinator integration check: WP1's real routes behind WP3's real sessions (no stubs).
Run from the project root:  python -m pytest contracts/tests/test_integration_wp1_wp3.py -q"""
import os
import sys
from pathlib import Path

import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests"))

import aspm_api.security                                                    # noqa: E402,F401  (import order: see WP3 note)
from aspm_api.identity import db as dbmod, migrate                          # noqa: E402
from aspm_api.identity.constants import SessionState                        # noqa: E402
from aspm_api.identity.settings import IdentitySettings, set_settings       # noqa: E402
from aspm_api.identity.sessions import create_session                       # noqa: E402
from aspm_api.identity.users import create_role, create_user                # noqa: E402
from aspm_api.security.permissions import REGISTRY                          # noqa: E402
from aspm_api.app import create_app                                         # noqa: E402
from aspm_api.settings import ApiSettings                                   # noqa: E402


@pytest.fixture
def world(tmp_path, monkeypatch):
    monkeypatch.setenv("ASPM_CONFIG", str(ROOT / "tests" / "aspm.test.yml"))
    url = f"sqlite:///{tmp_path / 'identity.db'}"
    set_settings(IdentitySettings(database_url=url, secret_key="k" * 40, totp_keys=(Fernet.generate_key().decode(),),
                                  argon2_time_cost=1, argon2_memory_kib=64, argon2_parallelism=1))
    migrate.upgrade(url)
    dbmod.init_db(url)
    with dbmod.get_sessionmaker()() as db:
        for name in ("viewer", "operator", "administrator"):
            create_role(db, name=name, permissions=REGISTRY.default_roles[name])
        sess = {}
        for name in ("viewer", "operator"):
            u = create_user(db, username=name, display_name=name, password="correct horse battery staple",
                            role_names=[name])
            sess[name] = create_session(db, u, SessionState.AUTHENTICATED)
        u = create_user(db, username="pre", display_name="pre", password="correct horse battery staple",
                        role_names=["viewer"])
        sess["pre"] = create_session(db, u, SessionState.MFA_REQUIRED)
    app = create_app(ApiSettings(orchestrator_config=ROOT / "tests" / "aspm.test.yml", contracts_dir=ROOT / "contracts"))
    yield app, sess
    set_settings(None)
    dbmod.dispose_db()


def client(app, issued=None):
    c = TestClient(app, base_url="https://testserver")
    if issued:
        c.cookies.set("aspm_session", issued.token)
        c.cookies.set("aspm_csrf", issued.csrf)
    return c


def test_anonymous_gets_401(world):
    app, _ = world
    r = client(app).get("/api/v1/assets")
    assert r.status_code == 401 and r.json()["error"]["code"] == "UNAUTHENTICATED"


def test_pre_auth_session_gets_mfa_required(world):
    app, s = world
    r = client(app, s["pre"]).get("/api/v1/assets")
    assert r.status_code == 401 and r.json()["error"]["code"] == "MFA_REQUIRED"


def test_viewer_reads_assets_with_a_real_session(world):
    app, s = world
    r = client(app, s["viewer"]).get("/api/v1/assets")
    assert r.status_code in (200, 502), r.text          # 502 = no asset cache in the test config: still authorized
    assert r.json().get("error", {}).get("code") != "FORBIDDEN"


def test_viewer_cannot_use_a_route_needing_another_permission(world):
    app, s = world
    c = client(app, s["viewer"])
    r = c.post("/api/v1/findings/dojo-1/triage", headers={"X-CSRF-Token": s["viewer"].csrf})
    assert r.status_code == 403 and r.json()["error"]["code"] == "FORBIDDEN"


def test_post_without_csrf_header_is_refused(world):
    app, s = world
    r = client(app, s["operator"]).post("/api/v1/findings/dojo-1/triage")
    assert r.status_code == 403 and r.json()["error"]["code"] == "FORBIDDEN"


def test_denied_check_is_audited(world):
    app, s = world
    client(app, s["viewer"]).post("/api/v1/findings/dojo-1/triage", headers={"X-CSRF-Token": s["viewer"].csrf})
    from aspm_api.identity.models import AuditEvent
    with dbmod.get_sessionmaker()() as db:
        rows = db.query(AuditEvent).filter(AuditEvent.outcome == "denied").all()
    assert rows and rows[-1].action == "authz.check"


def test_system_info_matches_the_contract(world):
    app, s = world
    r = client(app, s["viewer"]).get("/api/v1/system/info")
    assert r.status_code == 200, r.text
    d = r.json()["data"]
    assert set(d) == {"api_version", "contract_version", "orchestrator_schema_version", "timezone", "features"}
