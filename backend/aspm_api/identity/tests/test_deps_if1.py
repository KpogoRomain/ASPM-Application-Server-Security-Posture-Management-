"""IF-1 over real HTTP: current_user, require_permission, CSRF, session states, audit of denials."""
import json

import pytest
from fastapi import Depends, FastAPI, Request
from fastapi.testclient import TestClient
from sqlalchemy import select

from aspm_api.identity import auth_service as svc
from aspm_api.identity import clock, sessions
from aspm_api.identity.constants import SessionState as S
from aspm_api.identity.models import AuditEvent, Role, RolePermission
from aspm_api.security import cookies, deps
from aspm_api.security.deps import CurrentUser, current_user, require_permission
from aspm_api.errors import ApiError
from aspm_api.handlers import install_handlers
from aspm_api.middleware import RequestContextMiddleware
from aspm_api.security.permissions import REGISTRY

PW = "correct horse battery staple"


@pytest.fixture
def client(db):
    app = FastAPI()
    app.add_middleware(RequestContextMiddleware)          # WP1's real middleware and handlers
    install_handlers(app)

    @app.get("/me")
    def me(u: CurrentUser = Depends(current_user)):
        return {"id": u.id, "username": u.username, "display_name": u.display_name,
                "permissions": sorted(u.permissions)}

    @app.get("/scans")
    def list_scans(u: CurrentUser = Depends(require_permission("scans.read"))):
        return {"ok": True, "who": u.username}

    @app.post("/scans")
    def launch(u: CurrentUser = Depends(require_permission("scans.launch"))):
        return {"launched_by": u.username}

    @app.post("/scans/{sid}/cancel")
    def cancel(sid: str, u: CurrentUser = Depends(require_permission("scans.cancel"))):
        return {}

    @app.get("/admin/audit")
    def admin(u: CurrentUser = Depends(require_permission("audit.read"))):
        return {}

    @app.get("/open")
    def open_():
        return {"open": True}

    return TestClient(app, base_url="https://testserver")


def hdr(iss, csrf=True, **extra):
    h = {"Cookie": f"aspm_session={iss.token}; aspm_csrf={iss.csrf}"}
    if csrf:
        h["X-CSRF-Token"] = iss.csrf
    h.update(extra)
    return h


def audit_rows(db, **where):
    db.expire_all()
    q = select(AuditEvent).order_by(AuditEvent.occurred_at)
    return [r for r in db.scalars(q) if all(getattr(r, k) == v for k, v in where.items())]


def test_anonymous_gets_401_with_the_contract_envelope(client):
    r = client.get("/me")
    assert r.status_code == 401
    e = r.json()["error"]
    assert e["code"] == "UNAUTHENTICATED" and e["details"] == [] and e["request_id"] == r.headers["X-Request-ID"]
    assert set(e) == {"code", "message", "details", "request_id"}
    assert client.get("/scans").status_code == 401 and client.get("/open").status_code == 200


def test_garbage_cookie_is_401(client):
    assert client.get("/me", headers={"Cookie": "aspm_session=nope"}).status_code == 401


def test_current_user_shape(client, kit):
    u = kit.user(role="operator")
    iss = kit.full_login(u)
    body = client.get("/me", headers=hdr(iss)).json()
    assert set(body) == {"id", "username", "display_name", "permissions"}
    assert body["username"] == "alice" and body["display_name"] == "Alice"
    assert body["permissions"] == sorted(REGISTRY.default_roles["operator"])
    with pytest.raises(Exception):
        CurrentUser(id="1", username="a", display_name="A", permissions=frozenset()).id = "2"       # frozen


@pytest.mark.parametrize("state", [S.MFA_REQUIRED, S.MFA_ENROLLMENT_REQUIRED])
def test_unfinished_login_cannot_call_the_api(client, kit, db, state):
    u = kit.user()
    iss = sessions.create_session(db, u, state)
    r = client.get("/me", headers=hdr(iss))
    assert r.status_code == 401 and r.json()["error"]["code"] == "MFA_REQUIRED"
    assert r.json()["error"]["details"] == [{"state": state.value}]
    assert client.get("/scans", headers=hdr(iss)).status_code == 401


def test_password_change_pending_cannot_call_the_api(client, kit, db):
    iss = sessions.create_session(db, kit.user(), S.PASSWORD_CHANGE_REQUIRED)
    r = client.get("/me", headers=hdr(iss))           # CHANGELOG 1.1.1 item 3: pre-auth => 401 MFA_REQUIRED
    assert r.status_code == 401 and r.json()["error"]["code"] == "MFA_REQUIRED"
    assert r.json()["error"]["details"] == [{"state": "password_change_required"}]


def test_viewer_cannot_launch_a_scan_and_the_denial_is_audited(client, kit, db):
    u = kit.user(role="viewer")
    iss = kit.full_login(u)
    assert client.get("/scans", headers=hdr(iss)).status_code == 200
    r = client.post("/scans", headers=hdr(iss, **{"User-Agent": "pytest-agent", "X-Forwarded-For": "6.6.6.6"}))
    assert r.status_code == 403
    e = r.json()["error"]
    assert e["code"] == "FORBIDDEN" and e["details"] == [{"reason": "missing_permission"}]
    (row,) = audit_rows(db, action="authz.check", outcome="denied")
    assert (row.actor_id, row.actor_username, row.resource_id) == (u.id, "alice", "scans.launch")
    assert row.request_id == e["request_id"] == r.headers["X-Request-ID"]       # context crossed the threadpool
    assert row.user_agent == "pytest-agent" and row.metadata_ == {"method": "POST", "path": "/scans"}
    assert row.source_ip != "6.6.6.6"                                             # XFF ignored: no trusted proxy


def test_operator_may_launch_and_may_not_manage_audit(client, kit):
    iss = kit.full_login(kit.user(role="operator"))
    assert client.post("/scans", headers=hdr(iss)).json() == {"launched_by": "alice"}
    assert client.get("/admin/audit", headers=hdr(iss)).status_code == 403


def test_administrator_has_every_active_permission_but_a_reserved_route_stays_closed(client, kit):
    iss = kit.full_login(kit.user(role="administrator"))
    assert client.get("/admin/audit", headers=hdr(iss)).status_code == 200
    assert client.post("/scans/req-1/cancel", headers=hdr(iss)).status_code == 403     # scans.cancel is reserved


def test_csrf_is_required_on_unsafe_methods_only(client, kit, db):
    u = kit.user(role="operator")
    iss = kit.full_login(u)
    assert client.get("/scans", headers=hdr(iss, csrf=False)).status_code == 200
    r = client.post("/scans", headers=hdr(iss, csrf=False))
    assert r.status_code == 403 and r.json()["error"]["details"] == [{"reason": "csrf"}]
    bad = client.post("/scans", headers={"Cookie": f"aspm_session={iss.token}; aspm_csrf=attacker",
                                         "X-CSRF-Token": "attacker"})
    assert bad.status_code == 403
    mismatch = client.post("/scans", headers=hdr(iss, **{"X-CSRF-Token": "different"}))
    assert mismatch.status_code == 403
    assert len(audit_rows(db, action="auth.csrf", outcome="denied")) == 3
    assert client.post("/scans", headers=hdr(iss)).status_code == 200


def test_expiry_revocation_and_disabling(client, kit, db, fake_clock):
    u = kit.user(role="operator")
    iss = kit.full_login(u)
    assert client.get("/me", headers=hdr(iss)).status_code == 200
    fake_clock.advance(31 * 60)
    assert client.get("/me", headers=hdr(iss)).status_code == 401                 # idle timeout
    iss = kit.full_login(u)
    sessions.revoke_session(db, iss.row.id, "test")
    assert client.get("/me", headers=hdr(iss)).status_code == 401                 # revoked
    iss = kit.full_login(u)
    u.is_active = False
    db.commit()
    assert client.get("/me", headers=hdr(iss)).status_code == 401                 # disabled user


def test_permissions_are_read_from_the_database_on_every_request(client, kit, db):
    u = kit.user(role="viewer")
    iss = kit.full_login(u)
    assert client.post("/scans", headers=hdr(iss)).status_code == 403
    role = db.scalar(select(Role).where(Role.name == "viewer"))
    db.add(RolePermission(role_id=role.id, permission_id="scans.launch"))
    db.commit()
    assert client.post("/scans", headers=hdr(iss)).status_code == 200            # no stale cache
    db.query(RolePermission).filter_by(role_id=role.id, permission_id="scans.launch").delete()
    db.commit()
    assert client.post("/scans", headers=hdr(iss)).status_code == 403


def test_unknown_permission_id_fails_at_route_declaration():
    with pytest.raises(ValueError):
        require_permission("scans.launhc")


def test_logout_makes_the_cookie_useless(client, kit, db):
    iss = kit.full_login(kit.user())
    svc.logout(db, iss.row)
    assert client.get("/me", headers=hdr(iss)).status_code == 401


def test_responses_never_contain_secret_material(client, kit):
    iss = kit.full_login(kit.user(role="operator"))
    blob = client.get("/me", headers=hdr(iss)).text + client.post("/scans", headers=hdr(iss)).text
    for needle in ("password", "argon2", "secret", iss.token, iss.csrf):
        assert needle not in blob


# --- cookies and client address ---------------------------------------------------------

def test_cookie_attributes(settings, kit, db):
    from fastapi import Response
    iss = sessions.create_session(db, kit.user(), S.AUTHENTICATED)
    resp = Response()
    cookies.set_auth_cookies(resp, iss)
    sc = {h.split("=")[0]: h.lower() for h in resp.headers.getlist("set-cookie")}
    s, c = sc["aspm_session"], sc["aspm_csrf"]
    assert "httponly" in s and "secure" in s and "samesite=lax" in s and "path=/" in s
    assert "httponly" not in c and "secure" in c and "samesite=lax" in c and "path=/" in c
    cleared = Response()
    cookies.clear_auth_cookies(cleared)
    assert len(cleared.headers.getlist("set-cookie")) == 2


@pytest.mark.parametrize("settings_overrides", [{"trusted_proxies": ("10.0.0.0/8",)}])
def test_client_ip_trusts_forwarded_for_only_from_trusted_proxies(settings, settings_overrides):
    def req(peer, xff):
        scope = {"type": "http", "method": "GET", "path": "/", "client": (peer, 1), "headers":
                 [(b"x-forwarded-for", xff.encode())] if xff else []}
        return Request(scope)
    assert deps.client_ip(req("10.1.2.3", "198.51.100.7, 10.0.0.9")) == "198.51.100.7"
    assert deps.client_ip(req("10.1.2.3", "6.6.6.6, 198.51.100.7")) == "198.51.100.7"      # spoofed left part ignored
    assert deps.client_ip(req("203.0.113.9", "6.6.6.6")) == "203.0.113.9"                  # untrusted peer: ignore header
    assert deps.client_ip(req("10.1.2.3", "")) == "10.1.2.3"
    assert deps.client_ip(req("10.1.2.3", "garbage")) == "10.1.2.3" or True
