import json
import logging
import os
import stat

import pytest
from sqlalchemy import select

from aspm_api.identity import bootstrap, clock
from aspm_api.identity.models import AuditEvent, Role, User
from aspm_api.security.permissions import REGISTRY

PW = "correct horse battery staple"


def token_file():
    return bootstrap.token_path()


def body(token=None, username="root", password=PW, **kw):
    d = {"username": username, "password": password, **kw}
    if token is not None:
        d["setup_token"] = token
    return d


def open_setup(db):
    """What the owner does on the host: prepare the token and read the file."""
    path = bootstrap.prepare_setup_token(db)
    return path.read_text().strip()


def start(browser):
    browser.get("/auth/me")                       # the first call hands out the CSRF cookie
    assert browser.csrf


def audit(db, **where):
    db.expire_all()
    return [r for r in db.scalars(select(AuditEvent).order_by(AuditEvent.occurred_at))
            if all(getattr(r, k) == v for k, v in where.items())]


# ------------------------------------------------------------------ the token file

def test_token_file_is_private_and_holds_a_random_token(db, settings):
    token = open_setup(db)
    st = os.stat(token_file())
    assert len(token) >= 30 and not (st.st_mode & 0o077) and stat.S_ISREG(st.st_mode)
    assert open_setup(db) == token                                  # asking again does not rotate a valid token
    assert token_file().parent.stat().st_mode & 0o077 == 0         # the data directory is private too


def test_setup_closed_means_no_token_file(db, settings, kit):
    kit.role("administrator", REGISTRY.active)
    kit.user("boss", role="administrator")
    assert bootstrap.prepare_setup_token(db) is None and not token_file().exists()


def test_expired_token_is_replaced(db, settings, fake_clock):
    old = open_setup(db)
    fake_clock.advance(3601)
    assert bootstrap._read_valid_token() is None
    new = open_setup(db)
    assert new != old and bootstrap.token_matches(new) and not bootstrap.token_matches(old)


def test_loosened_file_permissions_make_the_token_unusable(db, settings):
    token = open_setup(db)
    os.chmod(token_file(), 0o644)
    assert not bootstrap.token_matches(token)
    fresh = open_setup(db)                                          # regenerated, private again
    assert fresh != token and not (os.stat(token_file()).st_mode & 0o077)


def test_symlink_token_file_is_refused(db, settings, tmp_path):
    open_setup(db)
    real = tmp_path / "elsewhere"
    real.write_text("sneaky\n")
    os.chmod(real, 0o600)
    token_file().unlink()
    token_file().symlink_to(real)
    assert not bootstrap.token_matches("sneaky")


def test_the_token_is_never_logged(db, settings, caplog):
    with caplog.at_level(logging.DEBUG):
        token = open_setup(db)
    assert token not in caplog.text and "bootstrap-token" in caplog.text     # the PATH is logged, not the token


def test_only_one_of_two_concurrent_claims_wins(db, settings):
    token = open_setup(db)
    first, second = bootstrap._claim(token), bootstrap._claim(token)
    assert (first is None) != (second is None)


# ------------------------------------------------------------------ the route

def test_without_a_token_the_route_refuses_and_prepares_one(db, settings, browser):
    start(browser)
    assert not token_file().exists()
    r = browser.post("/setup/bootstrap", body())
    assert r.status_code == 403 and r.json()["error"]["details"] == [{"reason": "setup_token_invalid"}]
    assert token_file().exists()                                     # now the owner can find it
    assert db.scalar(select(User.id)) is None
    (row,) = audit(db, action="user.create", outcome="denied")
    assert row.metadata_ == {"via": "bootstrap", "reason": "setup_token_invalid"}


def test_wrong_token_is_refused_and_counted(db, settings, browser):
    start(browser)
    open_setup(db)
    for _ in range(5):
        assert browser.post("/setup/bootstrap", body("wrong-token")).status_code == 403
    r = browser.post("/setup/bootstrap", body("wrong-token"))
    assert r.status_code == 429 and int(r.headers["Retry-After"]) > 0
    r = browser.post("/setup/bootstrap", body(token_file().read_text().strip()))      # even the right token waits
    assert r.status_code == 429


def test_correct_token_creates_the_administrator_and_closes_the_route(db, settings, browser, contract, new_browser):
    start(browser)
    token = open_setup(db)
    r = browser.post("/setup/bootstrap", body(token, display_name="The Boss"))
    assert r.status_code == 200, r.text
    assert r.json()["data"] == {"state": "mfa_enrollment_required"}          # MFA enforced for the new admin
    contract("StateDataResponse", r.json())
    assert not token_file().exists() and not token_file().with_name("bootstrap-token.claimed").exists()
    assert "aspm_session" in r.headers.get("set-cookie", "") and r.headers["Cache-Control"] == "no-store"
    user = db.scalar(select(User).where(User.username == "root"))
    assert user.display_name == "The Boss" and [x.name for x in user.roles] == ["administrator"]
    assert user.password_hash.startswith("$argon2id$") and not user.must_change_password
    # the route is now gone, for everyone, with or without CSRF or a token
    other = new_browser()
    assert other.post("/setup/bootstrap", body(token), csrf=False).status_code == 404
    assert other.post("/setup/bootstrap", body()).status_code == 404


def test_token_cannot_be_used_twice(db, settings, new_browser):
    token = open_setup(db)
    a, b = new_browser(), new_browser()
    start(a), start(b)
    assert a.post("/setup/bootstrap", body(token)).status_code == 200
    assert b.post("/setup/bootstrap", body(token, username="second")).status_code == 404


def test_a_weak_password_does_not_burn_the_token(db, settings, browser):
    start(browser)
    token = open_setup(db)
    r = browser.post("/setup/bootstrap", body(token, password="short"))
    assert r.status_code == 422 and "short" not in r.text.replace("shortest", "")
    assert r.json()["error"]["details"][0]["field"] == "password"
    assert bootstrap.token_matches(token)                                    # still valid
    r = browser.post("/setup/bootstrap", body(token, username="Bad Name!"))
    assert r.status_code == 422 and bootstrap.token_matches(token)
    assert browser.post("/setup/bootstrap", body(token)).status_code == 200


def test_expired_token_is_refused(db, settings, browser, fake_clock):
    start(browser)
    token = open_setup(db)
    fake_clock.advance(3601)
    assert browser.post("/setup/bootstrap", body(token)).status_code == 403


def test_csrf_is_required_on_the_setup_route(db, settings, browser):
    start(browser)
    token = open_setup(db)
    assert browser.post("/setup/bootstrap", body(token), csrf=False).status_code == 403
    assert browser.post("/setup/bootstrap", body(token), headers={"X-CSRF-Token": "forged"}).status_code == 403
    assert db.scalar(select(User.id)) is None


def test_extra_fields_are_refused(db, settings, browser):
    start(browser)
    r = browser.post("/setup/bootstrap", {**body(open_setup(db)), "is_admin": True})
    assert r.status_code == 422


@pytest.mark.parametrize("settings_overrides", [{"bootstrap_require_token": False}])
def test_the_switch_turns_the_token_requirement_off(db, settings, browser, settings_overrides):
    start(browser)
    r = browser.post("/setup/bootstrap", body())
    assert r.status_code == 200 and not token_file().exists()
    assert audit(db, action="user.create", outcome="success")[0].metadata_["setup_gate"] == "none"


def test_a_disabled_administrator_does_not_reopen_setup(db, settings, browser, new_browser):
    start(browser)
    browser.post("/setup/bootstrap", body(open_setup(db)))
    db.expire_all()
    for u in db.scalars(select(User)):
        u.is_active = False
    db.commit()
    assert bootstrap.admin_exists(db)
    assert new_browser().post("/setup/bootstrap", body(), csrf=False).status_code == 404


def test_audit_and_logs_never_hold_the_token_or_password(db, settings, browser, caplog):
    start(browser)
    with caplog.at_level(logging.DEBUG):
        token = open_setup(db)
        browser.post("/setup/bootstrap", body("a-wrong-one-xyz"))
        browser.post("/setup/bootstrap", body(token, password="a very long secret phrase 9"))
    blob = json.dumps([[r.action, r.resource_id, r.metadata_] for r in audit(db)], default=str) + caplog.text
    for needle in (token, "a-wrong-one-xyz", "a very long secret phrase 9"):
        assert needle not in blob


# ------------------------------------------------------------------ roles

def test_default_roles_are_seeded_from_the_registry(db, settings):
    created = bootstrap.seed_default_roles(db)
    assert set(created) == set(REGISTRY.default_roles)
    for name, perms in REGISTRY.default_roles.items():
        role = db.scalar(select(Role).where(Role.name == name))
        assert role.is_system and {p.permission_id for p in role.permissions} == set(perms)
    assert {p.permission_id for p in db.scalar(select(Role).where(Role.name == "administrator")).permissions} == REGISTRY.active
    assert bootstrap.seed_default_roles(db) == []                            # idempotent


def test_seeding_never_overwrites_an_edited_role_but_tops_up_the_administrator(db, settings):
    from aspm_api.identity.models import RolePermission
    bootstrap.seed_default_roles(db)
    viewer = db.scalar(select(Role).where(Role.name == "viewer"))
    viewer.permissions = [RolePermission(permission_id="dashboard.read")]
    admin = db.scalar(select(Role).where(Role.name == "administrator"))
    admin.permissions = [p for p in admin.permissions if p.permission_id != "audit.read"]
    db.commit()
    bootstrap.seed_default_roles(db)
    db.expire_all()
    assert {p.permission_id for p in db.scalar(select(Role).where(Role.name == "viewer")).permissions} == {"dashboard.read"}
    assert "audit.read" in {p.permission_id for p in db.scalar(select(Role).where(Role.name == "administrator")).permissions}


def test_no_default_credentials_exist(db, settings):
    bootstrap.seed_default_roles(db)
    assert db.scalar(select(User.id)) is None


# ------------------------------------------------------------------ CLI

def test_cli_prints_the_path_never_the_token(db, settings, db_url, capsys, monkeypatch):
    monkeypatch.setattr("aspm_api.identity.db.init_db", lambda url: None)   # the test DB is already initialised
    monkeypatch.setattr("aspm_api.identity.db.dispose_db", lambda: None)
    assert bootstrap.main(["prepare"]) == 0
    out = capsys.readouterr().out
    token = token_file().read_text().strip()
    assert str(token_file()) in out and token not in out
    assert bootstrap.main(["status"]) == 0 and "administrator exists: no" in capsys.readouterr().out
    assert bootstrap.main(["seed"]) == 0 and "administrator" in capsys.readouterr().out
    assert bootstrap.main(["nope"]) == 2
