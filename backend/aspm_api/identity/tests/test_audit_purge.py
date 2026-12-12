"""Old audit rows go only through the owner-role command, only by the retention setting, and are accounted for."""
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import select, text
from sqlalchemy.exc import DBAPIError

from aspm_api.identity import audit_purge, clock
from aspm_api.identity import db as dbmod
from aspm_api.identity.models import AuditEvent, IdentitySetting, SystemFlag
from aspm_api.security.audit import audit_record


def real_now():
    return datetime.now(timezone.utc)


def write_row(monkeypatch, age_days: float, action="auth.login", outcome="success"):
    when = real_now() - timedelta(days=age_days)
    monkeypatch.setattr(clock, "now", lambda: when)
    audit_record(action, "user", None, outcome, {"age_days": age_days})


def rows(db):
    db.expire_all()
    return list(db.scalars(select(AuditEvent).order_by(AuditEvent.occurred_at)))


@pytest.fixture
def seeded(db, settings, monkeypatch):
    for age in (800, 500, 400, 366, 364, 100, 91, 10, 1):
        write_row(monkeypatch, age)
    monkeypatch.undo()                                   # the real clock again: the purge command uses it
    return db


def ages(db):
    return sorted(r.metadata_["age_days"] for r in rows(db) if r.action == "auth.login")


def test_default_retention_removes_only_rows_older_than_a_year(seeded, db):
    res = audit_purge.purge(dbmod.get_engine())
    assert res.retention_days == 365 and res.deleted == 4 and not res.dry_run
    assert ages(db) == [1, 10, 91, 100, 364]
    (row,) = [r for r in rows(db) if r.action == "audit.purge"]
    assert row.outcome == "success" and row.actor_username == "audit_purge" and row.request_id.startswith("sys-purge-")
    assert row.metadata_["deleted"] == 4 and row.metadata_["retention_days"] == 365


def test_the_retention_setting_is_honoured(seeded, db):
    db.add(IdentitySetting(key="audit_retention_days", value=90))
    db.commit()
    res = audit_purge.purge(dbmod.get_engine())
    assert res.retention_days == 90 and res.deleted == 7
    assert ages(db) == [1, 10]                                            # 91 days is older than 90, so it goes too
    assert [r.metadata_["deleted"] for r in rows(db) if r.action == "audit.purge"] == [7]


@pytest.mark.parametrize("stored,expected", [(30, 90), (5, 90), (99999, 3650), ("junk", 365), (True, 365)])
def test_a_stored_value_outside_the_contract_range_is_clamped(seeded, db, stored, expected):
    db.add(IdentitySetting(key="audit_retention_days", value=stored))
    db.commit()
    assert audit_purge.retention_days(dbmod.get_engine()) == expected


def test_dry_run_changes_nothing_and_writes_no_row(seeded, db):
    before = len(rows(db))
    res = audit_purge.purge(dbmod.get_engine(), dry_run=True)
    assert res.dry_run and res.deleted == 4
    assert len(rows(db)) == before and not [r for r in rows(db) if r.action == "audit.purge"]


def test_batches_and_a_second_run_that_finds_nothing(seeded, db):
    first = audit_purge.purge(dbmod.get_engine(), batch=1)
    assert first.deleted == 4
    second = audit_purge.purge(dbmod.get_engine())
    assert second.deleted == 0
    assert [r.metadata_["deleted"] for r in rows(db) if r.action == "audit.purge"] == [4, 0]      # one row per run


def test_the_gate_is_closed_again_afterwards(seeded, db):
    audit_purge.purge(dbmod.get_engine())
    db.expire_all()
    assert db.get(SystemFlag, "audit_purge_cutoff") is None
    with pytest.raises(DBAPIError, match="append-only"):
        db.execute(text("DELETE FROM audit_events"))
    db.rollback()
    with pytest.raises(DBAPIError, match="append-only"):
        db.execute(text("UPDATE audit_events SET outcome = 'failure'"))
    db.rollback()


def test_without_the_purge_command_old_rows_cannot_be_deleted(seeded, db):
    with pytest.raises(DBAPIError, match="append-only"):
        db.execute(text("DELETE FROM audit_events WHERE occurred_at < '2999-01-01'"))
    db.rollback()
    assert len(ages(db)) == 9


def test_cli_prints_counts_only(seeded, db, db_url, monkeypatch, capsys):
    monkeypatch.setattr(dbmod, "init_db", lambda url: dbmod.get_engine())          # the test database is already open
    monkeypatch.setattr(dbmod, "dispose_db", lambda: None)
    monkeypatch.setenv("ASPM_IDENTITY_DB_URL", db_url)
    assert audit_purge.main(["--dry-run"]) == 0
    out = capsys.readouterr().out
    assert "would remove 4 rows" in out and "retention 365 days" in out and "age_days" not in out
    assert audit_purge.main([]) == 0 and "removed 4 rows" in capsys.readouterr().out
    assert audit_purge.main(["--batch", "0"]) == 2
    monkeypatch.delenv("ASPM_IDENTITY_DB_URL")
    assert audit_purge.main([]) == 2


def test_the_purge_needs_no_api_secrets(seeded, db, monkeypatch):
    for name in ("ASPM_SECRET_KEY", "ASPM_TOTP_ENCRYPTION_KEYS"):
        monkeypatch.delenv(name, raising=False)
    assert audit_purge.purge(dbmod.get_engine()).deleted == 4


def test_audit_purge_is_in_the_approved_action_vocabulary():
    from aspm_api.security import audit_actions
    assert audit_actions.AUDIT_PURGE == "audit.purge"
