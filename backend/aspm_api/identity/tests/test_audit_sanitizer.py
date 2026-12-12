"""Over-redaction fix: yes/no flags keep their value; anything else under a sensitive key is still hidden."""
import pytest

from aspm_api.security.audit import REDACTED, sanitize


def test_boolean_flags_are_visible():
    assert sanitize({"must_change_password": True, "mfa_enabled": False, "mfa_required": True}) == {
        "must_change_password": True, "mfa_enabled": False, "mfa_required": True}


@pytest.mark.parametrize("value", ["hunter2", "true", 1, 0, None, ["x"], {"a": 1}])
def test_a_non_boolean_under_a_flag_key_is_still_redacted(value):
    assert sanitize({"must_change_password": value})["must_change_password"] == REDACTED


def test_other_sensitive_keys_are_unchanged_even_with_boolean_values():
    d = sanitize({"password": True, "new_password": False, "token": True, "secret": True, "recovery_code": True,
                  "password_changed": True})
    assert all(v == REDACTED for v in d.values())


def test_flags_work_inside_nested_metadata():
    assert sanitize({"changed": {"must_change_password": True, "password": "x"}}) == {
        "changed": {"must_change_password": True, "password": REDACTED}}


def test_admin_created_user_audit_row_shows_the_flag(db, settings, kit, new_browser, login_as):
    from sqlalchemy import select
    from aspm_api.identity.models import AuditEvent
    from aspm_api.security.permissions import REGISTRY
    kit.role("administrator", REGISTRY.active)
    kit.role("viewer")
    admin = login_as(new_browser(), kit.user("rooty", role="administrator"))
    r = admin.post("/users", {"username": "newperson", "display_name": "N", "initial_password": "another long passphrase 77",
                              "roles": ["viewer"]})
    assert r.status_code == 201
    db.expire_all()
    row = db.scalar(select(AuditEvent).where(AuditEvent.action == "user.create"))
    assert row.metadata_["must_change_password"] is True
    assert "another long passphrase" not in str(row.metadata_)
