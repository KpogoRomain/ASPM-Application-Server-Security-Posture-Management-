import json

import pytest
from sqlalchemy import select, text
from sqlalchemy.exc import DBAPIError

from aspm_api.identity.models import AuditEvent
from aspm_api.security import audit
from aspm_api.security.audit import AuditContext, audit_record, sanitize


def rows(db):
    db.expire_all()
    return list(db.scalars(select(AuditEvent).order_by(AuditEvent.occurred_at)))


def test_record_uses_the_bound_request_context(db, fake_clock):
    audit.set_context(AuditContext(request_id="req-abc", source_ip="198.51.100.9", user_agent="UA/1",
                                   actor_id="11111111-1111-1111-1111-111111111111", actor_username="alice"))
    audit_record("scan.request", "scan", "req-17", "success", {"asset": "billing-portal"})
    (r,) = rows(db)
    assert (r.action, r.resource_type, r.resource_id, r.outcome) == ("scan.request", "scan", "req-17", "success")
    assert (r.request_id, r.source_ip, r.actor_username, r.user_agent) == ("req-abc", "198.51.100.9", "alice", "UA/1")
    assert r.metadata_ == {"asset": "billing-portal"} and r.occurred_at == fake_clock.now()


def test_record_without_context_and_without_metadata(db):
    audit_record("auth.login", "user", None, "failure")
    (r,) = rows(db)
    assert r.actor_id is None and r.resource_id is None
    assert r.metadata_ == {}                                   # openapi AuditEvent: metadata is always an object
    assert r.request_id.startswith("sys-")                     # ... and request_id is never null


@pytest.mark.parametrize("action,outcome", [("login", "success"), ("Auth.Login", "success"), ("auth.login", "ok"),
                                            ("auth.login", "denied ")])
def test_vocabulary_is_enforced(db, action, outcome):
    with pytest.raises(ValueError):
        audit_record(action, "user", None, outcome)
    assert rows(db) == []


def test_denied_outcome_is_accepted(db):
    audit_record("authz.check", "permission", "scans.launch", "denied")
    assert rows(db)[0].outcome == "denied"


def test_sanitize_strips_secrets_by_key_and_bounds_size():
    dirty = {"password": "x", "new_password": "x", "Authorization": "Bearer abc", "session_token": "t",
             "cookie": "c", "totp_secret": "s", "recovery_code": "r", "code": "123456", "otp": "1",
             "api_key": "k", "output": "command output", "stderr": "e",
             "error_code": "STEP_FAILED", "reason": "ok", "nested": {"secret": "x", "fine": 1},
             "list": [{"token": "t"}, "plain"], "long": "a" * 2000}
    clean = sanitize(dirty)
    for key in ("password", "new_password", "Authorization", "session_token", "cookie", "totp_secret",
                "recovery_code", "code", "otp", "api_key", "output", "stderr"):
        assert clean[key] == audit.REDACTED, key
    assert clean["error_code"] == "STEP_FAILED" and clean["reason"] == "ok"
    assert clean["nested"] == {"secret": audit.REDACTED, "fine": 1}
    assert clean["list"][0] == {"token": audit.REDACTED}
    assert len(clean["long"]) < 600
    assert "x" * 5 not in json.dumps(clean).replace("a" * 5, "")        # nothing leaked


def test_sanitize_handles_odd_values():
    assert sanitize({"a": object()})["a"].startswith("<object")
    deep = {"l": {"l": {"l": {"l": {"l": {"l": 1}}}}}}
    assert "[TRUNCATED]" in json.dumps(sanitize(deep))
    assert len(sanitize({str(i): i for i in range(500)})) <= 51


def test_secrets_passed_by_mistake_never_reach_the_table(db):
    audit_record("command.execute", "command", "cmd-1", "success",
                 {"password": "hunter2hunter2", "output": "token=abcdef", "command": "enrich.status"})
    blob = json.dumps(rows(db)[0].metadata_)
    assert "hunter2" not in blob and "abcdef" not in blob and "enrich.status" in blob


def test_audit_events_cannot_be_updated_or_deleted(db):
    audit_record("auth.login", "user", None, "success")
    with pytest.raises(DBAPIError, match="append-only"):
        db.execute(text("UPDATE audit_events SET outcome = 'failure'"))
    db.rollback()
    with pytest.raises(DBAPIError, match="append-only"):
        db.execute(text("DELETE FROM audit_events"))
    db.rollback()
    assert len(rows(db)) == 1


def test_audit_events_check_constraint(db):
    with pytest.raises(DBAPIError):
        db.execute(text("INSERT INTO audit_events (id, occurred_at, action, resource_type, outcome) "
                        "VALUES ('x', '2026-12-05 12:00:00', 'a.b', 'c', 'maybe')"))
    db.rollback()
