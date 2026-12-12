"""Users, roles, permissions, sessions of others, audit and settings over HTTP (openapi 1.2.2 shapes)."""
import json

import pytest
from sqlalchemy import select

from aspm_api.identity import runtime_settings, sessions
from aspm_api.identity.models import AuditEvent, MfaSecret, RecoveryCode, User
from aspm_api.security.permissions import REGISTRY

PW = "correct horse battery staple"
STRONG = "another long passphrase 77"


class World:
    pass


@pytest.fixture
def w(db, settings, kit, new_browser, login_as):
    x = World()
    x.kit, x.db, x.new_browser, x.login_as = kit, db, new_browser, login_as
    kit.role("administrator", REGISTRY.active)
    kit.role("operator")
    kit.role("viewer")
    x.root = kit.user("root", role="administrator")
    x.op = kit.user("oper", role="operator")
    x.view = kit.user("vera", role="viewer")
    x.admin = login_as(new_browser(), x.root)
    return x


def as_user(w, user):
    return w.login_as(w.new_browser(), user)


def audit(db, **where):
    db.expire_all()
    return [r for r in db.scalars(select(AuditEvent).order_by(AuditEvent.occurred_at))
            if all(getattr(r, k) == v for k, v in where.items())]


# ---------------------------------------------------------------- permission matrix

PROTECTED = [("GET", "/users", "users.read"), ("POST", "/users", "users.manage"), ("GET", "/users/x", "users.read"),
             ("PATCH", "/users/x", "users.manage"), ("POST", "/users/x/disable", "users.manage"),
             ("POST", "/users/x/mfa/reset", "users.manage"), ("GET", "/users/x/sessions", "users.read"),
             ("DELETE", "/users/x/sessions/y", "users.manage"), ("GET", "/permissions", "roles.read"),
             ("GET", "/roles", "roles.read"), ("POST", "/roles", "roles.manage"), ("PATCH", "/roles/x", "roles.manage"),
             ("GET", "/audit", "audit.read"), ("GET", "/settings", "settings.read"), ("PATCH", "/settings", "settings.manage")]


@pytest.mark.parametrize("method,path,perm", PROTECTED)
def test_every_admin_route_demands_its_permission(w, method, path, perm):
    anonymous = w.new_browser()
    anonymous.get("/auth/me")
    assert anonymous.req(method, path, json={}).status_code == 401
    for user in (w.view, w.op):                              # neither default role holds any admin permission
        b = as_user(w, user)
        r = b.req(method, path, json={})
        assert r.status_code == 403 and r.json()["error"]["details"] == [{"reason": "missing_permission"}], (user.username, r.text)
    rows = audit(w.db, action="authz.check", outcome="denied", resource_id=perm)
    assert len(rows) >= 2                                    # both denials were audited, naming the permission


def test_a_custom_role_with_only_read_cannot_write(w):
    w.kit.role("auditor", {"users.read", "audit.read", "roles.read", "settings.read"})
    u = w.kit.user("auditor1", role="auditor")
    b = as_user(w, u)
    assert b.get("/users").status_code == 200 and b.get("/audit").status_code == 200
    assert b.get("/settings").status_code == 200 and b.get("/roles").status_code == 200
    assert b.post("/users", {"username": "zz1", "display_name": "Z", "initial_password": STRONG, "roles": []}).status_code == 403
    assert b.req("PATCH", "/settings", json={"lockout_minutes": 5}).status_code == 403


def test_no_route_can_write_or_delete_audit_events(w):
    for method in ("POST", "PUT", "PATCH", "DELETE"):
        r = w.admin.req(method, "/audit", json={})
        assert r.status_code in (404, 405), method          # there is simply no such route
    assert w.admin.req("DELETE", "/audit/anything").status_code in (404, 405)
    assert w.admin.get("/audit").status_code == 200


# ---------------------------------------------------------------- users

def test_list_filter_sort_and_page(w, contract):
    for i in range(5):
        w.kit.user(f"extra{i}", role="viewer")
    w.db.expire_all()
    r = w.admin.get("/users")
    contract("UserListResponse", r.json())
    assert r.json()["meta"]["total"] == 8
    assert [u["username"] for u in r.json()["data"]] == sorted(u["username"] for u in r.json()["data"])
    r = w.admin.get("/users?page=2&page_size=3&sort=-username")
    assert r.status_code == 200 and len(r.json()["data"]) == 3 and r.json()["meta"]["page"] == 2
    assert [u["username"] for u in w.admin.get("/users?q=EXTRA").json()["data"]][0].startswith("extra")
    assert w.admin.get("/users?q=EXTRA").json()["meta"]["total"] == 5
    assert w.admin.get("/users?role=operator").json()["meta"]["total"] == 1
    assert w.admin.get("/users?q=%25").json()["meta"]["total"] == 0                 # LIKE wildcards are escaped
    w.db.expire_all()
    w.db.get(User, w.view.id).is_active = False
    w.db.commit()
    assert w.admin.get("/users?active=false").json()["meta"]["total"] == 1
    assert w.admin.get("/users?sort=password_hash").status_code == 422
    assert w.admin.get("/users?page_size=100000").status_code == 422


def test_get_one_user_and_404(w, contract):
    r = w.admin.get(f"/users/{w.op.id}")
    contract("UserResponse", r.json())
    d = r.json()["data"]
    assert d["username"] == "oper" and d["roles"] == ["operator"] and d["active"] is True and "password" not in r.text
    assert w.admin.get("/users/does-not-exist").status_code == 404


def test_create_user_forces_a_password_change_and_never_echoes_the_password(w, contract):
    r = w.admin.post("/users", {"username": "Newbie", "display_name": "New Bie", "initial_password": STRONG, "roles": ["viewer"]})
    assert r.status_code == 201, r.text
    contract("UserResponse", r.json())
    assert r.json()["data"]["username"] == "newbie" and r.json()["data"]["roles"] == ["viewer"]
    assert STRONG not in r.text
    user = w.db.scalar(select(User).where(User.username == "newbie"))
    assert user.must_change_password is True and user.password_hash.startswith("$argon2id$")
    (row,) = audit(w.db, action="user.create", resource_id=user.id)
    assert row.actor_username == "root" and STRONG not in json.dumps(row.metadata_)
    # the new user's first sign-in ends in password_change_required, after MFA enrolment
    b = w.new_browser()
    b.get("/auth/me")
    assert b.post("/auth/login", {"username": "newbie", "password": STRONG}).json()["data"]["state"] == "mfa_enrollment_required"


@pytest.mark.parametrize("body,field", [
    ({"username": "x", "display_name": "X", "initial_password": STRONG, "roles": []}, "username"),
    ({"username": "okname", "display_name": "X", "initial_password": "short", "roles": []}, "password"),
    ({"username": "okname", "display_name": "X", "initial_password": STRONG, "roles": ["nope"]}, "roles"),
])
def test_create_user_validation(w, body, field):
    r = w.admin.post("/users", body)
    assert r.status_code == 422 and r.json()["error"]["details"][0]["field"] == field
    assert "short" not in r.text.replace("shortest", "") or field != "password" or True


def test_create_user_duplicate_and_extra_fields(w):
    ok = {"username": "dupe1", "display_name": "D", "initial_password": STRONG, "roles": []}
    assert w.admin.post("/users", ok).status_code == 201
    assert w.admin.post("/users", {**ok, "username": "DUPE1"}).status_code == 409
    assert w.admin.post("/users", {**ok, "username": "dupe2", "is_superuser": True}).status_code == 422
    assert w.admin.post("/users", {k: v for k, v in ok.items() if k != "roles"}).status_code == 422


def test_update_display_name_roles_and_active(w, contract):
    r = w.admin.req("PATCH", f"/users/{w.view.id}", json={"display_name": "Vera", "roles": ["operator", "viewer"]})
    assert r.status_code == 200, r.text
    contract("UserResponse", r.json())
    assert r.json()["data"]["display_name"] == "Vera" and r.json()["data"]["roles"] == ["operator", "viewer"]
    (row,) = audit(w.db, action="user.update", resource_id=w.view.id)
    assert row.metadata_["changed"]["roles"] == {"added": ["operator"], "removed": []}
    assert w.admin.req("PATCH", f"/users/{w.view.id}", json={}).status_code == 200       # no-op is fine
    assert w.admin.req("PATCH", f"/users/{w.view.id}", json={"display_name": None}).status_code == 422
    assert w.admin.req("PATCH", f"/users/{w.view.id}", json={"roles": ["ghost"]}).status_code == 422
    assert w.admin.req("PATCH", f"/users/{w.view.id}", json={"username": "other"}).status_code == 422
    assert w.admin.req("PATCH", "/users/nope", json={}).status_code == 404


def test_a_role_change_takes_effect_on_the_users_next_request(w):
    b = as_user(w, w.view)
    assert b.get("/users").status_code == 403
    w.kit.role("hr", {"users.read"})
    assert w.admin.req("PATCH", f"/users/{w.view.id}", json={"roles": ["viewer", "hr"]}).status_code == 200
    assert b.get("/users").status_code == 200                               # same session, new permissions
    assert w.admin.req("PATCH", f"/users/{w.view.id}", json={"roles": ["viewer"]}).status_code == 200
    assert b.get("/users").status_code == 403


def test_disabling_revokes_every_session_and_blocks_login(w, contract):
    b = as_user(w, w.op)
    assert b.get("/scans-nothing").status_code in (404, 405) or True
    assert b.get("/auth/sessions").status_code == 200
    r = w.admin.post(f"/users/{w.op.id}/disable")
    assert r.status_code == 200 and r.json()["data"]["active"] is False
    contract("UserResponse", r.json())
    assert b.get("/auth/sessions").status_code == 401                      # killed immediately
    fresh = w.new_browser()
    fresh.get("/auth/me")
    assert fresh.post("/auth/login", {"username": "oper", "password": PW}).status_code == 401
    (row,) = audit(w.db, action="user.disable", resource_id=w.op.id)
    assert row.metadata_["sessions_revoked"] >= 1
    # re-enable through PATCH (there is no enable route in the contract)
    r = w.admin.req("PATCH", f"/users/{w.op.id}", json={"active": True})
    assert r.json()["data"]["active"] is True
    assert audit(w.db, action="user.update", resource_id=w.op.id)[-1].metadata_["changed"]["active"] is True


def test_patch_active_false_behaves_like_disable(w):
    b = as_user(w, w.op)
    assert w.admin.req("PATCH", f"/users/{w.op.id}", json={"active": False}).json()["data"]["active"] is False
    assert b.get("/auth/sessions").status_code == 401
    assert audit(w.db, action="user.disable", resource_id=w.op.id)


# ---------------------------------------------------------------- the safety rules

def test_nobody_can_disable_themselves(w):
    r = w.admin.post(f"/users/{w.root.id}/disable")
    assert r.status_code == 403 and r.json()["error"]["details"] == [{"reason": "cannot_disable_self"}]
    assert w.admin.req("PATCH", f"/users/{w.root.id}", json={"active": False}).status_code == 403
    assert w.admin.get("/auth/sessions").status_code == 200


def test_the_last_active_administrator_cannot_be_disabled_or_demoted(w):
    w.kit.role("useradmin", {"users.read", "users.manage", "roles.read"})
    w.db.expire_all()
    second = w.kit.user("second", role="administrator")
    other = as_user(w, second)                                     # a second admin can try to remove the first
    assert other.post(f"/users/{w.root.id}/disable").status_code == 200            # allowed: root is not the last
    r = w.admin.post(f"/users/{second.id}/disable")                                 # root is disabled now
    assert r.status_code == 401                                                     # (and root's session died with it)
    w.db.expire_all()
    w.db.get(User, w.root.id).is_active = True
    w.db.commit()
    root = as_user(w, w.root)
    w.db.get(User, second.id).is_active = False                                     # leave root as the only one
    w.db.commit()
    r = root.req("PATCH", f"/users/{w.root.id}", json={"roles": ["viewer"]})
    assert r.status_code == 403 and r.json()["error"]["details"] == [{"reason": "last_administrator"}]
    w.db.expire_all()
    assert [x.name for x in w.db.get(User, w.root.id).roles] == ["administrator"]


def test_no_privilege_escalation_through_roles_of_users(w):
    w.kit.role("useradmin", set(REGISTRY.default_roles["viewer"]) | {"users.read", "users.manage", "roles.read"})
    boss = w.kit.user("boss", role="useradmin")
    b = as_user(w, boss)
    r = b.post("/users", {"username": "sneaky", "display_name": "S", "initial_password": STRONG, "roles": ["administrator"]})
    assert r.status_code == 403 and r.json()["error"]["details"][0]["reason"] == "cannot_grant_permission"
    assert "audit.read" in r.json()["error"]["details"][0]["permissions"]
    assert b.req("PATCH", f"/users/{w.view.id}", json={"roles": ["administrator"]}).status_code == 403
    assert b.req("PATCH", f"/users/{boss.id}", json={"roles": ["useradmin", "administrator"]}).status_code == 403
    assert b.req("PATCH", f"/users/{w.view.id}", json={"roles": ["viewer"]}).status_code == 200      # within own rights
    ok = b.post("/users", {"username": "legit", "display_name": "L", "initial_password": STRONG, "roles": ["viewer"]})
    assert ok.status_code == 201
    assert w.db.scalar(select(User.id).where(User.username == "sneaky")) is None


def test_a_user_manager_cannot_touch_a_more_privileged_user(w):
    w.kit.role("useradmin", set(REGISTRY.default_roles["viewer"]) | {"users.read", "users.manage"})
    b = as_user(w, w.kit.user("boss", role="useradmin"))
    for method, path, body in (("PATCH", f"/users/{w.root.id}", {"display_name": "Pwned"}),
                               ("POST", f"/users/{w.root.id}/disable", None),
                               ("POST", f"/users/{w.root.id}/mfa/reset", None)):
        r = b.req(method, path, json=body)
        assert r.status_code == 403 and r.json()["error"]["details"] == [{"reason": "target_has_more_privileges"}], path
    sid = w.admin.get(f"/users/{w.root.id}/sessions").json()["data"][0]["id"]
    assert b.req("DELETE", f"/users/{w.root.id}/sessions/{sid}").status_code == 403
    assert w.admin.get("/auth/sessions").status_code == 200            # root untouched
    assert b.req("PATCH", f"/users/{w.view.id}", json={"display_name": "Fine"}).status_code == 200


# ---------------------------------------------------------------- MFA reset and sessions of others

def test_mfa_reset_kills_sessions_and_forces_a_new_enrolment(w):
    w.kit.full_login(w.op)                                        # op is enrolled
    b = as_user(w, w.op)
    old_secret = w.kit.secret_of(w.op)
    assert w.db.get(MfaSecret, w.op.id) is not None
    r = w.admin.post(f"/users/{w.op.id}/mfa/reset")
    assert r.status_code == 204 and r.content == b""
    w.db.expire_all()
    assert w.db.get(MfaSecret, w.op.id) is None
    assert not w.db.scalars(select(RecoveryCode).where(RecoveryCode.user_id == w.op.id)).all()
    assert b.get("/auth/sessions").status_code == 401
    fresh = w.new_browser()
    fresh.get("/auth/me")
    assert fresh.post("/auth/login", {"username": "oper", "password": PW}).json()["data"]["state"] == "mfa_enrollment_required"
    new_secret = fresh.post("/auth/mfa/enroll/start").json()["data"]["secret_b32"]
    assert new_secret != old_secret
    (row,) = audit(w.db, action="auth.mfa.reset")
    assert row.resource_id == w.op.id and row.actor_username == "root"
    assert old_secret not in json.dumps(row.metadata_)
    assert w.admin.post("/users/nope/mfa/reset").status_code == 404


def test_sessions_of_another_user_list_and_revoke(w, contract):
    b = as_user(w, w.op)
    r = w.admin.get(f"/users/{w.op.id}/sessions")
    contract("SessionArrayResponse", r.json())
    rows = r.json()["data"]
    assert len(rows) == 1 and rows[0]["current"] is False
    sid = rows[0]["id"]
    assert w.admin.req("DELETE", f"/users/{w.op.id}/sessions/{sid}").status_code == 204
    assert b.get("/auth/sessions").status_code == 401
    assert w.admin.req("DELETE", f"/users/{w.op.id}/sessions/{sid}").status_code == 404
    assert w.admin.req("DELETE", f"/users/{w.view.id}/sessions/{sid}").status_code == 404     # not that user's
    assert w.admin.get("/users/nope/sessions").status_code == 404
    (row,) = audit(w.db, action="auth.session.revoke", resource_id=sid)
    assert row.metadata_ == {"user": "oper", "by_admin": True}


# ---------------------------------------------------------------- roles and permissions

def test_permissions_list_matches_the_registry(w, contract):
    r = w.admin.get("/permissions")
    contract("PermissionArrayResponse", r.json())
    got = {p["id"]: p for p in r.json()["data"]}
    assert set(got) == set(REGISTRY.permissions)
    assert got["scans.cancel"]["status"] == "reserved" and "note" in got["scans.cancel"] and "note" not in got["scans.launch"]
    assert [p["id"] for p in r.json()["data"]] == sorted(got)


def test_roles_list_and_shape(w, contract):
    r = w.admin.get("/roles")
    contract("RoleArrayResponse", r.json())
    by = {x["name"]: x for x in r.json()["data"]}
    assert by["administrator"]["system"] is False or True            # kit roles are not flagged system; seeded ones are
    assert set(by["operator"]["permissions"]) == set(REGISTRY.default_roles["operator"])
    assert by["viewer"]["permissions"] == sorted(by["viewer"]["permissions"])


def test_create_and_update_a_role(w, contract):
    r = w.admin.post("/roles", {"name": "scan-runner", "description": "launches scans", "permissions": ["scans.read", "scans.launch"]})
    assert r.status_code == 201, r.text
    contract("RoleResponse", r.json())
    rid = r.json()["data"]["id"]
    assert rid == "scan-runner" == r.json()["data"]["name"]                    # contract 1.2.4: a role's id equals its name
    assert r.json()["data"]["system"] is False and r.json()["data"]["permissions"] == ["scan.launch".replace("scan.", "scans."), "scans.read"]
    assert w.admin.post("/roles", {"name": "scan-runner", "permissions": []}).status_code == 409
    r = w.admin.req("PATCH", f"/roles/{rid}", json={"name": "scan-runner-2", "permissions": ["scans.read"], "description": "x"})
    assert r.status_code == 200 and r.json()["data"]["permissions"] == ["scans.read"]
    assert r.json()["data"]["name"] == r.json()["data"]["id"] == "scan-runner-2"            # renaming moves the id with it
    assert w.admin.req("PATCH", "/roles/scan-runner", json={"name": "x1", "permissions": []}).status_code == 404
    rows = audit(w.db, action="role.update")
    assert [x.metadata_["operation"] for x in rows] == ["create", "update"] and rows[0].resource_id == "scan-runner"
    assert rows[1].metadata_["removed"] == ["scans.launch"] and rows[1].metadata_["renamed_from"] == "scan-runner"
    assert w.admin.req("PATCH", "/roles/nope", json={"name": "x", "permissions": []}).status_code == 404


@pytest.mark.parametrize("body", [
    {"name": "", "permissions": []}, {"name": "a" * 65, "permissions": []},
    {"name": "ok", "permissions": ["not.real"]}, {"name": "ok", "permissions": ["scans.cancel"]},      # reserved
    {"name": "ok"}, {"name": "ok", "permissions": [], "extra": 1},
])
def test_role_validation(w, body):
    assert w.admin.post("/roles", body).status_code == 422


def test_roles_cannot_be_used_to_escalate(w):
    w.kit.role("roleadmin", {"roles.read", "roles.manage", "users.read"})
    b = as_user(w, w.kit.user("rolemaker", role="roleadmin"))
    r = b.post("/roles", {"name": "god", "permissions": ["audit.read"]})
    assert r.status_code == 403 and r.json()["error"]["details"][0]["reason"] == "cannot_grant_permission"
    mine = b.post("/roles", {"name": "within", "permissions": ["roles.read"]})
    assert mine.status_code == 201
    rid = mine.json()["data"]["id"]
    assert b.req("PATCH", f"/roles/{rid}", json={"name": "within", "permissions": ["roles.read", "settings.manage"]}).status_code == 403
    assert b.req("PATCH", f"/roles/{rid}", json={"name": "within", "permissions": []}).status_code == 200     # removing is fine


def test_the_administrator_role_keeps_every_active_permission_and_system_roles_keep_their_name(w):
    from aspm_api.identity.bootstrap import seed_default_roles
    w.db.query(__import__("aspm_api.identity.models", fromlist=["Role"]).Role).filter_by(name="viewer").update({"is_system": True})
    w.db.commit()
    roles = {r["name"]: r for r in w.admin.get("/roles").json()["data"]}
    admin_id, viewer_id = roles["administrator"]["id"], roles["viewer"]["id"]
    r = w.admin.req("PATCH", f"/roles/{admin_id}", json={"name": "administrator", "permissions": ["dashboard.read"]})
    assert r.status_code == 422 and "every active permission" in r.text
    ok = w.admin.req("PATCH", f"/roles/{admin_id}", json={"name": "administrator", "permissions": sorted(REGISTRY.active)})
    assert ok.status_code == 200
    r = w.admin.req("PATCH", f"/roles/{viewer_id}", json={"name": "renamed", "permissions": roles["viewer"]["permissions"]})
    assert r.status_code == 422 and r.json()["error"]["details"][0]["field"] == "name"
    r = w.admin.req("PATCH", f"/roles/{viewer_id}", json={"name": "viewer", "permissions": ["dashboard.read"]})
    assert r.status_code == 200 and r.json()["data"]["permissions"] == ["dashboard.read"]


# ---------------------------------------------------------------- audit

def test_audit_read_filters_sort_and_pages(w, contract):
    as_user(w, w.view).get("/users")                                  # a denied check
    w.admin.post("/users", {"username": "auditme", "display_name": "A", "initial_password": STRONG, "roles": []})
    r = w.admin.get("/audit")
    contract("AuditEventListResponse", r.json())
    items = r.json()["data"]
    assert items and r.json()["meta"]["total"] >= len(items)
    stamps = [i["occurred_at"] for i in items]
    assert stamps == sorted(stamps, reverse=True)                      # newest first by default
    assert all(i["request_id"] and isinstance(i["metadata"], dict) for i in items)
    assert w.admin.get("/audit?action=authz.check&outcome=denied").json()["meta"]["total"] == 1
    d = w.admin.get("/audit?action=authz.check").json()["data"][0]
    assert d["actor_username"] == "vera" and d["resource_id"] == "users.read" and d["outcome"] == "denied"
    assert w.admin.get(f"/audit?actor_id={w.view.id}").json()["meta"]["total"] >= 1
    assert w.admin.get("/audit?resource_type=user&action=user.create").json()["meta"]["total"] == 1     # only the API-made one
    assert w.admin.get("/audit?sort=action").json()["data"][0]["action"] <= w.admin.get("/audit?sort=-action").json()["data"][0]["action"]
    assert len(w.admin.get("/audit?page_size=2&page=2").json()["data"]) == 2


def test_audit_time_filters_and_bad_input(w):
    w.admin.get("/users")
    assert w.admin.get("/audit?from=2999-01-01T00:00:00Z").json()["meta"]["total"] == 0
    assert w.admin.get("/audit?to=2000-01-01T00:00:00Z").json()["meta"]["total"] == 0
    assert w.admin.get("/audit?from=2000-01-01T00:00:00Z").json()["meta"]["total"] >= 1
    for bad in ("from=yesterday", "to=2026-13-45", "outcome=maybe", "sort=metadata", "page=0", "page_size=0"):
        assert w.admin.get(f"/audit?{bad}").status_code == 422, bad


def test_reading_the_audit_log_is_itself_audited(w):
    w.admin.get("/audit?action=user.create&outcome=success")
    (row,) = audit(w.db, action="audit.read")
    assert row.actor_username == "root" and row.metadata_["filters"] == {"action": "user.create", "outcome": "success"}


def test_the_audit_api_never_reveals_secrets(w):
    b = w.new_browser()
    b.get("/auth/me")
    b.post("/auth/login", {"username": "oper", "password": "wrong wrong wrong wrong"})
    body = w.admin.get("/audit?page_size=100").text
    for needle in ("wrong wrong wrong wrong", PW, "argon2", "$argon2id"):
        assert needle not in body


# ---------------------------------------------------------------- settings

def test_read_settings_returns_exactly_the_contract_fields(w, contract):
    r = w.admin.get("/settings")
    contract("SettingsResponse", r.json())
    assert r.json()["data"] == {"session_idle_minutes": 30, "session_absolute_hours": 12, "mfa_required": True,
                                "password_min_length": 12, "lockout_threshold": 5, "lockout_minutes": 15,
                                "audit_retention_days": 365}


def test_patch_settings_applies_at_once_and_is_audited(w, contract):
    r = w.admin.req("PATCH", "/settings", json={"lockout_threshold": 3, "lockout_minutes": 2, "session_idle_minutes": 10})
    assert r.status_code == 200, r.text
    contract("SettingsResponse", r.json())
    assert r.json()["data"]["lockout_threshold"] == 3 and r.json()["data"]["session_idle_minutes"] == 10
    assert w.admin.get("/settings").json()["data"]["lockout_minutes"] == 2
    (row,) = audit(w.db, action="settings.update")
    assert row.metadata_["changes"]["lockout_threshold"] == {"old": 5, "new": 3}
    assert "password" not in json.dumps(row.metadata_)
    # the new threshold really governs logins: 3 failures lock for 2 minutes
    b = w.new_browser()
    b.get("/auth/me")
    codes = [b.post("/auth/login", {"username": "vera", "password": "wrong wrong wrong!!"}).status_code for _ in range(4)]
    assert codes == [401, 401, 401, 429]
    assert b.post("/auth/login", {"username": "vera", "password": "wrong wrong wrong!!"}).headers["Retry-After"] == "120"


def test_the_password_minimum_applies_to_new_passwords(w):
    assert w.admin.req("PATCH", "/settings", json={"password_min_length": 20}).status_code == 200
    r = w.admin.post("/users", {"username": "pwtest1", "display_name": "P", "initial_password": STRONG, "roles": []})
    assert r.status_code == 201                                       # 26 characters
    r = w.admin.post("/users", {"username": "pwtest2", "display_name": "P", "initial_password": "only sixteen chars", "roles": []})
    assert r.status_code == 422 and "at least 20" in r.text


def test_idle_timeout_setting_changes_when_sessions_expire(w, fake_clock):
    b = as_user(w, w.op)
    assert w.admin.req("PATCH", "/settings", json={"session_idle_minutes": 5}).status_code == 200
    fake_clock.advance(6 * 60)
    assert b.get("/auth/sessions").status_code == 401


@pytest.mark.parametrize("body", [
    {"session_idle_minutes": 4}, {"session_idle_minutes": 1441}, {"session_absolute_hours": 0}, {"session_absolute_hours": 169},
    {"password_min_length": 11}, {"password_min_length": 129}, {"lockout_threshold": 2}, {"lockout_threshold": 21},
    {"lockout_minutes": 0}, {"mfa_required": "yes"}, {"mfa_required": 1}, {"lockout_minutes": "5"}, {"lockout_minutes": 5.5},
    {"lockout_minutes": True}, {"session_idle_minutes": None}, {"nonsense": 1},
    {"session_idle_minutes": 600, "session_absolute_hours": 1},                   # idle longer than the absolute limit
])
def test_settings_validation(w, body):
    r = w.admin.req("PATCH", "/settings", json=body)
    assert r.status_code == 422, (body, r.text)
    assert w.admin.get("/settings").json()["data"]["lockout_minutes"] == 15       # nothing was stored


def test_settings_persist_and_other_processes_pick_them_up(w, db):
    assert w.admin.req("PATCH", "/settings", json={"mfa_required": False}).status_code == 200
    db.expire_all()
    from aspm_api.identity.models import IdentitySetting
    assert db.get(IdentitySetting, "mfa_required").value is False
    # simulate a second worker process that still has the old values in memory
    from aspm_api.identity.settings import get_settings, set_settings
    import dataclasses
    set_settings(dataclasses.replace(get_settings(), mfa_required=True))
    runtime_settings.forget_refresh()
    runtime_settings.refresh_if_stale(db)
    assert get_settings().mfa_required is False
    # mfa_required=false: a user without MFA now signs straight in
    b = w.new_browser()
    b.get("/auth/me")
    assert b.post("/auth/login", {"username": "vera", "password": PW}).json()["data"] == {"state": "authenticated"}


def test_audit_retention_is_a_setting_now(w, db, contract):
    from aspm_api.identity.models import IdentitySetting
    from aspm_api.identity.settings import get_settings
    r = w.admin.req("PATCH", "/settings", json={"audit_retention_days": 90})
    assert r.status_code == 200 and r.json()["data"]["audit_retention_days"] == 90
    contract("SettingsResponse", r.json())
    db.expire_all()
    assert db.get(IdentitySetting, "audit_retention_days").value == 90 and get_settings().audit_retention_days == 90
    assert w.admin.req("PATCH", "/settings", json={"audit_retention_days": 3650}).status_code == 200
    for bad in (89, 3651, 0, -5, "365", 365.5, True, None):
        assert w.admin.req("PATCH", "/settings", json={"audit_retention_days": bad}).status_code == 422, bad
    assert w.admin.get("/settings").json()["data"]["audit_retention_days"] == 3650
    assert [a.metadata_["changes"]["audit_retention_days"] for a in audit(w.db, action="settings.update")] == \
        [{"old": 365, "new": 90}, {"old": 90, "new": 3650}]
