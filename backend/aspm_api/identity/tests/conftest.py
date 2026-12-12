"""Shared fixtures. Every DB test runs on SQLite and, when ASPM_TEST_POSTGRES_URL is set, on PostgreSQL.

    ASPM_TEST_POSTGRES_URL=postgresql+psycopg://user:pass@host/dbname   (a throwaway database;
    each test works in its own schema, dropped afterwards)
"""
from __future__ import annotations

import os
import uuid
from pathlib import Path
from datetime import datetime, timedelta, timezone

import pyotp
import pytest
from cryptography.fernet import Fernet
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url

from aspm_api.identity import auth_service, clock, migrate, totp
from aspm_api.identity import db as dbmod
from aspm_api.identity.constants import SessionState
from aspm_api.identity.models import AuthSession
from aspm_api.identity.settings import IdentitySettings, set_settings
from aspm_api.identity.users import create_role, create_user
from aspm_api.security import audit
from aspm_api.security.permissions import REGISTRY

PG_URL = os.environ.get("ASPM_TEST_POSTGRES_URL")
PASSWORD = "correct horse battery staple"


class FakeClock:
    def __init__(self):
        self.t = datetime(2026, 12, 5, 12, 0, 0, tzinfo=timezone.utc)

    def now(self):
        return self.t

    def advance(self, seconds: float):
        self.t += timedelta(seconds=seconds)


@pytest.fixture
def fake_clock(monkeypatch):
    fc = FakeClock()
    monkeypatch.setattr(clock, "now", fc.now)
    return fc


def _make_settings(url: str, **overrides) -> IdentitySettings:
    base = dict(database_url=url, secret_key="k" * 40, totp_keys=(Fernet.generate_key().decode(),),
                argon2_time_cost=1, argon2_memory_kib=64, argon2_parallelism=1)
    base.update(overrides)
    return IdentitySettings(**base)


@pytest.fixture
def make_settings():
    return _make_settings


@pytest.fixture
def settings_overrides():
    """Tests can change this dict (via the fixture) before `settings` is built."""
    return {}


@pytest.fixture(params=["sqlite", pytest.param("postgres", marks=pytest.mark.skipif(not PG_URL, reason="ASPM_TEST_POSTGRES_URL not set"))])
def db_url(request, tmp_path):
    if request.param == "sqlite":
        yield f"sqlite:///{tmp_path / 'identity.db'}"
        return
    schema = "t_" + uuid.uuid4().hex[:12]
    admin = create_engine(PG_URL, isolation_level="AUTOCOMMIT")
    with admin.connect() as c:
        c.execute(text(f'CREATE SCHEMA "{schema}"'))
    url = make_url(PG_URL).update_query_pairs([("options", f"-csearch_path={schema}")]).render_as_string(hide_password=False)
    try:
        yield url
    finally:
        dbmod.dispose_db()
        with admin.connect() as c:
            c.execute(text(f'DROP SCHEMA "{schema}" CASCADE'))
        admin.dispose()


@pytest.fixture
def settings(db_url, settings_overrides, tmp_path):
    overrides = {"data_dir": str(tmp_path / "data"), **settings_overrides}
    s = _make_settings(db_url, **overrides)
    set_settings(s)
    yield s
    set_settings(None)


@pytest.fixture
def db(db_url, settings):
    migrate.upgrade(db_url)                       # the real migration, not create_all
    dbmod.init_db(db_url)
    audit.set_context(None)
    with dbmod.get_sessionmaker()() as session:
        yield session
    dbmod.dispose_db()
    audit.set_context(None)


class Kit:
    """Small helpers so tests read like scenarios."""

    def __init__(self, db, fc):
        self.db, self.fc = db, fc
        self._roles = {}

    def role(self, name="viewer", permissions=None):
        if name not in self._roles:
            perms = REGISTRY.default_roles[name] if permissions is None else permissions
            self._roles[name] = create_role(self.db, name=name, permissions=perms)
        return self._roles[name]

    def user(self, username="alice", role="viewer", password=PASSWORD, **kw):
        self.role(role)
        return create_user(self.db, username=username, display_name=username.title(), password=password,
                           role_names=[role], **kw)

    def code(self, secret_b32: str) -> str:
        return pyotp.TOTP(secret_b32).at(clock.now())

    def secret_of(self, user) -> str:
        from aspm_api.identity.models import MfaSecret
        return totp.decrypt_secret(self.db.get(MfaSecret, user.id).secret_enc)

    def session_row(self, outcome) -> AuthSession:
        return self.db.get(AuthSession, outcome.session_id)

    def enroll(self, user, password=PASSWORD):
        """login -> enrol -> authenticated. Returns (outcome, secret_b32, recovery_codes)."""
        out = auth_service.login(self.db, username=user.username, password=password, source_ip="203.0.113.5")
        assert out.state == "mfa_enrollment_required", out.state
        row = self.session_row(out)
        start = auth_service.enroll_start(self.db, row)
        done = auth_service.enroll_confirm(self.db, row, code=self.code(start.secret_b32), source_ip="203.0.113.5")
        return done, start.secret_b32, done.recovery_codes

    def full_login(self, user, password=PASSWORD):
        """A fully authenticated session for a user, whatever their MFA state. Returns IssuedSession."""
        self.fc.advance(31)                       # never reuse a TOTP step across helper calls
        from aspm_api.identity.models import MfaSecret
        mfa = self.db.get(MfaSecret, user.id)
        if mfa is None or mfa.confirmed_at is None:
            done, _, _ = self.enroll(user, password)
            return done.issued
        out = auth_service.login(self.db, username=user.username, password=password, source_ip="203.0.113.5")
        assert out.state == "mfa_required"
        res = auth_service.verify_mfa(self.db, self.session_row(out), code=self.code(self.secret_of(user)))
        return res.issued


@pytest.fixture
def kit(db, fake_clock):
    return Kit(db, fake_clock)


# ----------------------------------------------------------------------------- HTTP helpers

ROOT = Path(__file__).resolve().parents[4]


def _to_json_schema(x):
    """OpenAPI 3.0 -> JSON Schema (nullable), same conversion the coordinator's checker uses."""
    if isinstance(x, dict):
        x = {k: _to_json_schema(v) for k, v in x.items()}
        if x.pop("nullable", False):
            if "enum" in x:
                x["enum"] = list(x["enum"]) + [None]
            t = x.get("type")
            x["type"] = [t, "null"] if isinstance(t, str) else t
        return x
    if isinstance(x, list):
        return [_to_json_schema(v) for v in x]
    return x


@pytest.fixture(scope="session")
def contract():
    import yaml
    from jsonschema import Draft202012Validator
    spec = yaml.safe_load((ROOT / "contracts" / "openapi.yaml").read_text())
    comps = _to_json_schema(spec["components"])

    def check(name: str, instance):
        schema = {"$ref": f"#/components/schemas/{name}", "components": comps}
        errors = sorted(Draft202012Validator(schema).iter_errors(instance), key=lambda e: list(e.path))
        assert not errors, f"{name}: " + "; ".join(f"{list(e.path)}: {e.message}" for e in errors[:3])
    return check


@pytest.fixture
def app(db):
    from fastapi import FastAPI
    import aspm_api.identity as identity
    from aspm_api.handlers import install_handlers
    from aspm_api.middleware import RequestContextMiddleware
    a = FastAPI()
    a.add_middleware(RequestContextMiddleware)
    install_handlers(a)
    a.include_router(identity.router, prefix="/api/v1")

    @a.get("/api/v1/protected")
    def protected(user=__import__("fastapi").Depends(__import__("aspm_api.security", fromlist=["x"]).current_user)):
        return {"user": user.username}

    return a


class Browser:
    """A tiny stand-in for the web console: keeps cookies, echoes the CSRF cookie in X-CSRF-Token."""

    def __init__(self, app, ip="203.0.113.50"):
        from fastapi.testclient import TestClient
        self.c = TestClient(app, base_url="https://testserver", raise_server_exceptions=False,
                            headers={"User-Agent": "pytest-browser"})
        self.ip = ip

    @property
    def csrf(self):
        return self.c.cookies.get("aspm_csrf")

    @property
    def session_cookie(self):
        return self.c.cookies.get("aspm_session")

    def req(self, method, path, json=None, csrf=True, headers=None):
        h = dict(headers or {})
        if csrf and self.csrf and "X-CSRF-Token" not in h:
            h["X-CSRF-Token"] = self.csrf
        return self.c.request(method, "/api/v1" + path, json=json, headers=h)

    def get(self, path, **kw):
        return self.req("GET", path, **kw)

    def post(self, path, json=None, **kw):
        return self.req("POST", path, json=json, **kw)


@pytest.fixture
def browser(app):
    return Browser(app)


@pytest.fixture
def new_browser(app):
    return lambda **kw: Browser(app, **kw)


@pytest.fixture
def login_as(kit):
    """login_as(browser, user): give a Browser a fully authenticated session for `user` (MFA enrolled on the way)."""
    def _login(browser, user, password=PASSWORD):
        iss = kit.full_login(user, password)
        # same domain and path the server's Set-Cookie will use, so later responses replace these cookies
        browser.c.cookies.set("aspm_session", iss.token, domain="testserver.local", path="/")
        browser.c.cookies.set("aspm_csrf", iss.csrf, domain="testserver.local", path="/")
        return browser
    return _login
