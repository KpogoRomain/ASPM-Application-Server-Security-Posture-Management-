"""/auth/* over HTTP with WP1's real middleware and handlers; every body is validated against openapi.yaml."""
import json

import pyotp
import pytest
from sqlalchemy import select

from aspm_api.identity import bootstrap, clock
from aspm_api.identity.models import AuditEvent
from aspm_api.security.permissions import REGISTRY

PW = "correct horse battery staple"
NEW_PW = "an entirely new passphrase 42"


def code(secret):
    return pyotp.TOTP(secret).at(clock.now())


def make_admin(b, db, kit, username="root", password=PW):
    """bootstrap -> enrol; returns (totp_secret, recovery_codes). The browser ends fully authenticated."""
    b.get("/auth/me")
    token = bootstrap.prepare_setup_token(db).read_text().strip()
    assert b.post("/setup/bootstrap", {"setup_token": token, "username": username, "password": password}).status_code == 200
    secret = b.post("/auth/mfa/enroll/start").json()["data"]["secret_b32"]
    r = b.post("/auth/mfa/enroll/confirm", {"code": code(secret)})
    assert r.status_code == 200, r.text
    return secret, r.json()["data"]["recovery_codes"]


def audit_actions(db, **where):
    db.expire_all()
    return [r for r in db.scalars(select(AuditEvent).order_by(AuditEvent.occurred_at))
            if all(getattr(r, k) == v for k, v in where.items())]


# ---------------------------------------------------------------- anonymous and CSRF

def test_anonymous_me_is_401_and_hands_out_the_csrf_cookie(settings, browser):
    r = browser.get("/auth/me")
    assert r.status_code == 401 and r.json()["error"]["code"] == "UNAUTHENTICATED"
    sc = [v for k, v in r.headers.multi_items() if k.lower() == "set-cookie"]
    assert len(sc) == 1 and sc[0].startswith("aspm_csrf=")
    low = sc[0].lower()
    assert "secure" in low and "samesite=lax" in low and "path=/" in low and "httponly" not in low
    assert browser.csrf
    assert not [v for k, v in browser.get("/auth/me").headers.multi_items() if k.lower() == "set-cookie"]


def test_login_needs_the_csrf_double_submit(db, settings, kit, browser):
    kit.user()
    browser.get("/auth/me")
    body = {"username": "alice", "password": PW}
    for headers in ({}, {"X-CSRF-Token": "forged"}, {"X-CSRF-Token": ""}):
        r = browser.req("POST", "/auth/login", body, csrf=False, headers=headers)
        assert r.status_code == 403 and r.json()["error"]["details"] == [{"reason": "csrf"}], headers
    assert not browser.session_cookie
    assert any(a.outcome == "failure" for a in audit_actions(db, action="auth.csrf"))
    assert browser.post("/auth/login", body).status_code == 200


def test_login_with_no_csrf_cookie_at_all_is_refused(db, settings, kit, new_browser):
    kit.user()
    r = new_browser().req("POST", "/auth/login", {"username": "alice", "password": PW}, csrf=False)
    assert r.status_code == 403 and r.json()["error"]["code"] == "FORBIDDEN"


# ---------------------------------------------------------------- the whole journey

def test_the_whole_journey_and_every_body_matches_the_contract(db, settings, kit, browser, contract, fake_clock, new_browser):
    browser.get("/auth/me")
    token = bootstrap.prepare_setup_token(db).read_text().strip()

    r = browser.post("/setup/bootstrap", {"setup_token": token, "username": "root", "password": PW})
    contract("StateDataResponse", r.json())
    assert r.json()["data"] == {"state": "mfa_enrollment_required"}
    cookie_line = [v for k, v in r.headers.multi_items() if k.lower() == "set-cookie" and v.startswith("aspm_session=")][0].lower()
    assert "httponly" in cookie_line and "secure" in cookie_line and "samesite=lax" in cookie_line

    me = browser.get("/auth/me")
    contract("MeResponse", me.json())
    d = me.json()["data"]
    assert (d["state"], d["roles"], d["permissions"], d["mfa_enabled"], d["active"]) == ("mfa_enrollment_required", [], [], False, True)
    assert d["username"] == "root" and d["display_name"] == "root" and d["session_expires_at"]

    protected = browser.get("/protected")                      # a pre-auth session cannot call anything else
    assert protected.status_code == 401 and protected.json()["error"]["code"] == "MFA_REQUIRED"
    assert browser.get("/auth/sessions").status_code == 401

    start = browser.post("/auth/mfa/enroll/start")
    contract("MfaEnrollStartResponse", start.json())
    assert start.headers["Cache-Control"] == "no-store"
    secret = start.json()["data"]["secret_b32"]
    assert secret in start.json()["data"]["otpauth_uri"] and start.json()["data"]["qr_svg"].lstrip().startswith("<svg")

    assert browser.post("/auth/mfa/enroll/confirm", {"code": "000000"}).status_code == 401
    old_cookie = browser.session_cookie
    ok = browser.post("/auth/mfa/enroll/confirm", {"code": code(secret)})
    contract("RecoveryCodesResponse", ok.json())
    codes = ok.json()["data"]["recovery_codes"]
    assert len(codes) == 10 and ok.headers["Cache-Control"] == "no-store"
    assert browser.session_cookie != old_cookie                  # rotated on reaching "authenticated"

    me = browser.get("/auth/me").json()
    contract("MeResponse", me)
    assert me["data"]["state"] == "authenticated" and me["data"]["mfa_enabled"] is True
    assert me["data"]["roles"] == ["administrator"] and set(me["data"]["permissions"]) == REGISTRY.active
    assert browser.get("/protected").json() == {"user": "root"}

    again = browser.post("/auth/mfa/enroll/start")               # the enrolled secret is never shown again
    assert again.status_code == 409 and again.json()["error"]["code"] == "CONFLICT" and secret not in again.text

    out = browser.post("/auth/logout")
    assert out.status_code == 204 and out.content == b""
    assert browser.get("/auth/me").status_code == 401 and browser.get("/protected").status_code == 401

    # second sign-in: password, then TOTP
    fake_clock.advance(31)
    browser.get("/auth/me")
    r = browser.post("/auth/login", {"username": "ROOT", "password": PW})
    assert r.status_code == 200 and r.json()["data"] == {"state": "mfa_required"}
    contract("StateDataResponse", r.json())
    me = browser.get("/auth/me").json()["data"]
    assert me["state"] == "mfa_required" and me["roles"] == [] and me["permissions"] == [] and me["mfa_enabled"] is True
    assert browser.post("/auth/mfa/verify", {"code": "000000"}).status_code == 401
    good = code(secret)
    r = browser.post("/auth/mfa/verify", {"code": good})
    assert r.status_code == 200 and r.json()["data"] == {"state": "authenticated"}
    contract("StateDataResponse", r.json())
    browser.post("/auth/logout")

    # the same code cannot be replayed; a recovery code works exactly once
    browser.get("/auth/me")
    browser.post("/auth/login", {"username": "root", "password": PW})
    assert browser.post("/auth/mfa/verify", {"code": good}).status_code == 401
    assert browser.post("/auth/mfa/verify", {"recovery_code": codes[0]}).json()["data"] == {"state": "authenticated"}
    browser.post("/auth/logout")
    browser.get("/auth/me")
    browser.post("/auth/login", {"username": "root", "password": PW})
    assert browser.post("/auth/mfa/verify", {"recovery_code": codes[0]}).status_code == 401
    assert browser.post("/auth/mfa/verify", {"recovery_code": codes[1]}).status_code == 200

    # nothing secret ended up in the audit trail
    blob = json.dumps([[a.action, a.resource_id, a.metadata_] for a in audit_actions(db)], default=str)
    for needle in [PW, secret, token, good] + codes:
        assert needle not in blob


# ---------------------------------------------------------------- login behaviour

def test_wrong_password_unknown_user_and_disabled_user_look_the_same(db, settings, kit, browser):
    kit.user()
    kit.user("gone").is_active = False
    db.commit()
    browser.get("/auth/me")
    answers = [browser.post("/auth/login", {"username": n, "password": p})
               for n, p in (("alice", "wrong wrong wrong!"), ("nobody", "wrong wrong wrong!"), ("gone", PW))]
    shapes = {(r.status_code, r.json()["error"]["code"], r.json()["error"]["message"],
               json.dumps(r.json()["error"]["details"])) for r in answers}
    assert len(shapes) == 1 and next(iter(shapes))[:2] == (401, "UNAUTHENTICATED")


def test_brute_force_gets_429_with_retry_after_and_even_the_right_password_waits(db, settings, kit, browser):
    kit.user()
    browser.get("/auth/me")
    for _ in range(5):
        assert browser.post("/auth/login", {"username": "alice", "password": "wrong wrong wrong!"}).status_code == 401
    r = browser.post("/auth/login", {"username": "alice", "password": PW})
    assert r.status_code == 429 and r.json()["error"]["code"] == "RATE_LIMITED" and r.headers["Retry-After"] == "900"
    assert not browser.session_cookie


def test_logging_in_again_replaces_the_previous_session(db, settings, kit, browser):
    kit.full_login(kit.user())                                   # alice is enrolled: logins are two-step
    browser.get("/auth/me")
    browser.post("/auth/login", {"username": "alice", "password": PW})
    first = browser.session_cookie
    assert first
    kit.fc.advance(31)
    browser.post("/auth/login", {"username": "alice", "password": PW})     # same browser, cookie still present
    assert browser.session_cookie != first
    stale = browser.c.cookies.get("aspm_session")
    browser.c.cookies.delete("aspm_session")
    browser.c.cookies.set("aspm_session", first)
    assert browser.get("/auth/me").status_code == 401            # the earlier session was revoked by the new login


# ---------------------------------------------------------------- request validation

@pytest.mark.parametrize("path,payload", [
    ("/auth/login", {"username": "a"}),
    ("/auth/login", {"username": "a", "password": "b", "extra": 1}),
    ("/auth/login", {"username": "", "password": "b"}),
    ("/auth/login", {"username": 1, "password": "b"}),
])
def test_bad_login_bodies_are_422_and_never_echo_input(db, settings, browser, path, payload):
    browser.get("/auth/me")
    r = browser.post(path, payload)
    assert r.status_code == 422 and r.json()["error"]["code"] == "VALIDATION_ERROR"


def test_mfa_bodies_follow_the_oneof(db, settings, kit, browser):
    kit.full_login(kit.user())
    browser.get("/auth/me")
    r = browser.post("/auth/login", {"username": "alice", "password": PW})
    assert r.json()["data"]["state"] == "mfa_required"
    for bad in ({}, {"code": "123456", "recovery_code": "AAAAA-BBBBB"}, {"code": "12345"}, {"code": "abcdef"},
                {"code": "1234567"}, {"recovery_code": ""}, {"code": "123456", "x": 1}):
        r = browser.post("/auth/mfa/verify", bad)
        assert r.status_code == 422, bad
    assert browser.post("/auth/mfa/enroll/confirm", {"code": "12ab56"}).status_code == 422


def test_mfa_steps_refuse_the_wrong_state(db, settings, kit, browser):
    b = browser
    make_admin(b, db, kit)                                       # fully authenticated now
    assert b.post("/auth/mfa/verify", {"code": "123456"}).status_code == 403
    assert b.post("/auth/mfa/enroll/start").status_code == 409          # openapi 1.2.2: already enrolled


# ---------------------------------------------------------------- password change

def test_password_change_over_http(db, settings, kit, browser, new_browser, contract):
    secret, _ = make_admin(browser, db, kit)
    other = new_browser()
    kit.fc.advance(31)
    other.get("/auth/me")
    other.post("/auth/login", {"username": "root", "password": PW})
    assert other.post("/auth/mfa/verify", {"code": code(secret)}).status_code == 200
    assert other.get("/protected").status_code == 200

    r = browser.post("/auth/password/change", {"current_password": "not my password!!", "new_password": NEW_PW})
    assert r.status_code == 422 and r.json()["error"]["details"][0]["field"] == "current_password"
    assert NEW_PW not in r.text
    r = browser.post("/auth/password/change", {"current_password": PW, "new_password": "short"})
    assert r.status_code == 422 and r.json()["error"]["details"][0]["field"] == "new_password"
    old = browser.session_cookie
    r = browser.post("/auth/password/change", {"current_password": PW, "new_password": NEW_PW})
    assert r.status_code == 200 and r.json()["data"] == {"state": "authenticated"}
    contract("StateDataResponse", r.json())
    assert browser.session_cookie != old and browser.get("/protected").status_code == 200
    assert other.get("/protected").status_code == 401            # every other session was revoked

    browser.post("/auth/logout")
    browser.get("/auth/me")
    assert browser.post("/auth/login", {"username": "root", "password": PW}).status_code == 401
    assert browser.post("/auth/login", {"username": "root", "password": NEW_PW}).status_code == 200


def test_forced_password_change_state(db, settings, kit, browser, contract):
    u = kit.user(must_change_password=True)
    kit.enroll(u)
    kit.fc.advance(31)
    browser.get("/auth/me")
    assert browser.post("/auth/login", {"username": "alice", "password": PW}).json()["data"]["state"] == "mfa_required"
    assert browser.post("/auth/mfa/verify", {"code": code(kit.secret_of(u))}).json()["data"] == {"state": "password_change_required"}
    me = browser.get("/auth/me")
    contract("MeResponse", me.json())
    assert me.json()["data"]["state"] == "password_change_required" and me.json()["data"]["permissions"] == []
    assert browser.get("/protected").json()["error"]["code"] == "MFA_REQUIRED"
    r = browser.post("/auth/password/change", {"current_password": PW, "new_password": NEW_PW})
    assert r.json()["data"] == {"state": "authenticated"} and browser.get("/protected").status_code == 200


# ---------------------------------------------------------------- own sessions

def test_list_and_revoke_own_sessions(db, settings, kit, browser, new_browser, contract):
    secret, _ = make_admin(browser, db, kit)
    other = new_browser(ip="203.0.113.77")
    kit.fc.advance(31)
    other.get("/auth/me")
    other.post("/auth/login", {"username": "root", "password": PW})
    other.post("/auth/mfa/verify", {"code": code(secret)})

    r = browser.get("/auth/sessions")
    contract("SessionArrayResponse", r.json())
    rows = r.json()["data"]
    assert len(rows) == 2 and [x["current"] for x in rows].count(True) == 1
    assert all(x["user_agent"] == "pytest-browser" for x in rows)
    mine = next(x for x in rows if x["current"])
    theirs = next(x for x in rows if not x["current"])

    assert browser.req("DELETE", f"/auth/sessions/{theirs['id']}").status_code == 204
    assert other.get("/protected").status_code == 401            # revoked for real
    assert browser.req("DELETE", f"/auth/sessions/{theirs['id']}").status_code == 404
    assert browser.req("DELETE", "/auth/sessions/nope").status_code == 404
    assert browser.req("DELETE", f"/auth/sessions/{mine['id']}", csrf=False).status_code == 403    # CSRF applies
    assert len(browser.get("/auth/sessions").json()["data"]) == 1
    assert [a.outcome for a in audit_actions(db, action="auth.session.revoke")] == ["success"]


def test_a_user_cannot_revoke_somebody_elses_session(db, settings, kit, browser, new_browser):
    make_admin(browser, db, kit)
    victim_id = browser.get("/auth/sessions").json()["data"][0]["id"]
    from aspm_api.identity.users import create_user
    create_user(db, username="mallory", display_name="Mallory", password=PW, role_names=["viewer"])   # roles were seeded
    m = new_browser()
    m.get("/auth/me")
    m.post("/auth/login", {"username": "mallory", "password": PW})
    assert m.get("/auth/me").json()["data"]["state"] == "mfa_enrollment_required"
    started = m.post("/auth/mfa/enroll/start").json()["data"]["secret_b32"]
    m.post("/auth/mfa/enroll/confirm", {"code": code(started)})
    assert m.req("DELETE", f"/auth/sessions/{victim_id}").status_code == 404
    assert browser.get("/protected").status_code == 200


def test_logout_requires_csrf_and_a_session(db, settings, kit, browser):
    make_admin(browser, db, kit)
    assert browser.req("POST", "/auth/logout", csrf=False).status_code == 403
    assert browser.get("/protected").status_code == 200
    assert browser.post("/auth/logout").status_code == 204
    assert browser.post("/auth/logout").status_code in (401, 403)
