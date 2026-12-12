"""CHANGELOG 1.2.2: after a lockout starts, further attempts are counted and audited in ONE row per window."""
import pytest
from sqlalchemy import select

from aspm_api.identity import auth_service, lockout
from aspm_api.identity import db as dbmod
from aspm_api.identity.models import AuditEvent, LoginAttempt
from aspm_api.errors import ApiError

BAD = "definitely the wrong password"


def hit(db, username="alice", ip="198.51.100.1", password=BAD):
    with pytest.raises(ApiError) as e:
        auth_service.login(db, username=username, password=password, source_ip=ip)
    return e.value


def locked_rows(db):
    db.expire_all()
    return [r for r in db.scalars(select(AuditEvent).order_by(AuditEvent.occurred_at)) if (r.metadata_ or {}).get("reason") == "locked_out"]


def test_hammering_a_locked_account_writes_one_row_not_one_per_attempt(kit, db, fake_clock):
    kit.user()
    for _ in range(5):
        hit(db)
    before = len(db.scalars(select(AuditEvent)).all())
    for _ in range(200):
        assert hit(db).code == "RATE_LIMITED"
    assert len(db.scalars(select(AuditEvent)).all()) == before            # nothing audited per attempt
    assert locked_rows(db) == []                                          # window still open
    fake_clock.advance(15 * 60 + 1)
    assert lockout.flush_blocked_summaries(db) == 1
    (row,) = locked_rows(db)
    assert row.action == "auth.login" and row.outcome == "failure" and row.source_ip == "198.51.100.1"
    assert row.metadata_["attempts"] == 200 and row.resource_id
    assert row.metadata_["first_attempt_at"] <= row.metadata_["last_attempt_at"]
    assert lockout.flush_blocked_summaries(db) == 0                       # idempotent
    assert len(locked_rows(db)) == 1


def test_blocked_attempts_never_extend_the_lock_or_hide_real_failures(kit, db, fake_clock):
    kit.user()
    for _ in range(5):
        hit(db)
    for _ in range(300):                                                   # more than the 200-row look-back
        hit(db)
    fake_clock.advance(15 * 60 + 1)
    assert hit(db).code == "UNAUTHENTICATED"                               # lock ended on schedule
    assert hit(db).code == "RATE_LIMITED"                                  # and the streak was not forgotten


def test_each_window_gets_its_own_row(kit, db, fake_clock):
    kit.user()
    for _ in range(5):
        hit(db)
    for _ in range(3):
        hit(db)
    fake_clock.advance(15 * 60 + 1)
    hit(db)                                                                # failure 6 (also flushes window 1)
    for _ in range(4):
        hit(db)
    fake_clock.advance(15 * 60 + 1)
    lockout.flush_blocked_summaries(db)
    assert [r.metadata_["attempts"] for r in locked_rows(db)] == [3, 4]


def test_different_addresses_get_different_rows(kit, db, fake_clock):
    kit.user()
    for _ in range(5):
        hit(db, ip="198.51.100.1")
    for _ in range(2):
        hit(db, ip="198.51.100.1")
    for _ in range(20):
        hit(db, username=f"u{_}", ip="203.0.113.9")                        # trips the per-address lock
    hit(db, username="other", ip="203.0.113.9")
    fake_clock.advance(15 * 60 + 1)
    lockout.flush_blocked_summaries(db)
    rows = locked_rows(db)
    assert sorted((r.source_ip, r.metadata_["attempts"]) for r in rows) == [("198.51.100.1", 2), ("203.0.113.9", 1)]


def test_unknown_username_is_never_written_to_the_audit_row(kit, db, fake_clock):
    for _ in range(5):
        hit(db, username="hunter2-typed-in-the-wrong-box")
    hit(db, username="hunter2-typed-in-the-wrong-box")
    fake_clock.advance(15 * 60 + 1)
    lockout.flush_blocked_summaries(db)
    assert "hunter2" not in repr([(r.metadata_, r.resource_id, r.actor_username) for r in locked_rows(db)])


def test_a_later_login_attempt_flushes_the_finished_window(kit, db, fake_clock):
    kit.user()
    for _ in range(5):
        hit(db)
    hit(db)
    fake_clock.advance(15 * 60 + 1)
    assert locked_rows(db) == []
    hit(db)                                                                # any new attempt closes the old window
    assert len(locked_rows(db)) == 1


def test_mfa_and_setup_blocks_are_summarised_under_their_own_actions(kit, db, fake_clock):
    u = kit.user()
    kit.enroll(u)
    fake_clock.advance(31)
    row = kit.session_row(auth_service.login(db, username="alice", password="correct horse battery staple"))
    for _ in range(5):
        with pytest.raises(ApiError):
            auth_service.verify_mfa(db, row, code="000000")
    for _ in range(3):
        with pytest.raises(ApiError) as e:
            auth_service.verify_mfa(db, row, code="000000")
        assert e.value.code == "RATE_LIMITED"
    fake_clock.advance(15 * 60 + 1)
    lockout.flush_blocked_summaries(db)
    (r,) = locked_rows(db)
    assert r.action == "auth.mfa.verify" and r.metadata_["attempts"] == 3


# ---------------------------------------------------------------- idempotent, and never in the way of a request

def _locked(kit, db):
    kit.user()
    for _ in range(5):
        hit(db)
    for _ in range(6):
        hit(db)


def test_simultaneous_flushers_write_the_window_exactly_once(kit, db, fake_clock):
    import threading
    _locked(kit, db)
    fake_clock.advance(15 * 60 + 1)
    written, barrier = [], threading.Barrier(4)

    def flusher():
        with dbmod.get_sessionmaker()() as s:
            barrier.wait(timeout=10)
            written.append(lockout.flush_blocked_summaries(s))

    ts = [threading.Thread(target=flusher) for _ in range(4)]
    [t.start() for t in ts]
    [t.join(30) for t in ts]
    assert sum(written) == 1, written
    (row,) = locked_rows(db)
    assert row.metadata_["attempts"] == 6


def test_a_failed_audit_write_gives_the_rows_back_for_the_next_flush(kit, db, fake_clock, monkeypatch):
    import aspm_api.security.audit as audit_mod
    _locked(kit, db)
    fake_clock.advance(15 * 60 + 1)
    real = audit_mod.audit_record
    monkeypatch.setattr(audit_mod, "audit_record", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("audit store is down")))
    with pytest.raises(RuntimeError):
        lockout.flush_blocked_summaries(db)
    assert locked_rows(db) == []
    monkeypatch.setattr(audit_mod, "audit_record", real)
    assert lockout.flush_blocked_summaries(db) == 1                      # nothing was lost
    assert [r.metadata_["attempts"] for r in locked_rows(db)] == [6]


def test_flush_safely_never_raises(kit, db, fake_clock, monkeypatch):
    _locked(kit, db)
    fake_clock.advance(15 * 60 + 1)
    monkeypatch.setattr(lockout, "flush_blocked_summaries", lambda s: (_ for _ in ()).throw(RuntimeError("boom")))
    assert lockout.flush_safely(db) == 0                                  # logged, swallowed
    monkeypatch.undo()
    assert lockout.flush_safely(db) == 1


def test_a_failing_flush_never_blocks_reading_the_audit_log_or_signing_in(kit, db, fake_clock, monkeypatch, new_browser, login_as):
    from aspm_api.security.permissions import REGISTRY
    kit.role("administrator", REGISTRY.active)
    admin = login_as(new_browser(), kit.user("rootadmin", role="administrator"))
    monkeypatch.setattr(lockout, "flush_blocked_summaries", lambda s: (_ for _ in ()).throw(RuntimeError("boom")))
    r = admin.get("/audit")
    assert r.status_code == 200 and r.json()["meta"]["total"] >= 0
    b = new_browser()
    b.get("/auth/me")
    assert b.post("/auth/login", {"username": "rootadmin", "password": "correct horse battery staple"}).status_code == 200


def test_reading_the_audit_log_writes_at_most_the_one_summary_row_per_window(kit, db, fake_clock, new_browser, login_as):
    from aspm_api.security.permissions import REGISTRY
    kit.role("administrator", REGISTRY.active)
    admin = login_as(new_browser(), kit.user("rootadmin", role="administrator"))
    _locked(kit, db)
    fake_clock.advance(15 * 60 + 1)
    before = len(db.scalars(select(AuditEvent)).all())
    for _ in range(3):
        assert admin.get("/audit").status_code == 200                     # repeated reads
    db.expire_all()
    new_rows = len(db.scalars(select(AuditEvent)).all()) - before
    assert len(locked_rows(db)) == 1 and new_rows == 1 + 3                # one summary + one audit.read per read


def test_maintenance_purge_points_to_the_separate_owner_role_command(capsys):
    from aspm_api.identity import maintenance
    assert maintenance.main(["purge"]) == 2
    err = capsys.readouterr().err
    assert "aspm_api.identity.audit_purge" in err and "OWNER" in err
