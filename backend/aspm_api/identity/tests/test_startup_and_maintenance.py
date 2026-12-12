"""Fix 1: the setup token file exists from server start. Plus the scheduled maintenance command."""
import logging
import os
import stat

import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
from sqlalchemy import select

from aspm_api.identity import bootstrap, lifecycle, lockout, maintenance
from aspm_api.identity import db as dbmod
from aspm_api.identity.models import AuditEvent, AuthSession, LoginAttempt
from aspm_api.identity.settings import set_settings
from aspm_api.security.permissions import REGISTRY

BAD = "definitely the wrong password"


@pytest.fixture
def started(settings, db_url, db, caplog):
    """init_identity() against the already migrated test database, the way the API's lifespan calls it."""
    dbmod.dispose_db()
    with caplog.at_level(logging.WARNING):
        lifecycle.init_identity()
    yield
    lifecycle.shutdown_identity()


# ---------------------------------------------------------------- the token file at start-up

def test_the_token_file_exists_as_soon_as_the_server_starts(started, settings, caplog):
    path = bootstrap.token_path()
    assert path.exists(), "no request was made, yet the file must exist"
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600 and stat.S_IMODE(os.stat(path.parent).st_mode) == 0o700
    token = path.read_text().strip()
    assert len(token) >= 30
    logged = "\n".join(r.getMessage() for r in caplog.get_records("setup"))      # the fixture started the server
    assert str(path) in logged and "valid until" in logged
    assert token not in logged                                              # path and expiry, never the token


def test_the_log_line_is_repeated_at_every_start_while_setup_is_open(db, settings, db_url, caplog):
    dbmod.dispose_db()
    lifecycle.init_identity()
    first = bootstrap.token_path().read_text()
    lifecycle.shutdown_identity()
    caplog.clear()
    with caplog.at_level(logging.WARNING):
        lifecycle.init_identity()
    assert bootstrap.token_path().read_text() == first                      # a valid token is kept, not rotated
    assert str(bootstrap.token_path()) in caplog.text and "valid until" in caplog.text
    assert first.strip() not in caplog.text
    lifecycle.shutdown_identity()


def test_an_expired_file_is_replaced_at_start(db, settings, db_url, fake_clock):
    dbmod.dispose_db()
    lifecycle.init_identity()
    old = bootstrap.token_path().read_text()
    lifecycle.shutdown_identity()
    fake_clock.advance(3601)
    lifecycle.init_identity()
    assert bootstrap.token_path().read_text() != old
    lifecycle.shutdown_identity()


def test_no_file_once_an_administrator_exists_and_a_stale_one_is_removed(db, settings, db_url, kit):
    bootstrap.prepare_setup_token(db)
    assert bootstrap.token_path().exists()
    kit.role("administrator", REGISTRY.active)
    kit.user("boss", role="administrator")
    dbmod.dispose_db()
    lifecycle.init_identity()
    assert not bootstrap.token_path().exists()
    lifecycle.shutdown_identity()


@pytest.mark.parametrize("settings_overrides", [{"bootstrap_require_token": False}])
def test_no_file_when_the_token_switch_is_off(db, settings, db_url, settings_overrides, caplog):
    dbmod.dispose_db()
    with caplog.at_level(logging.WARNING):
        lifecycle.init_identity()
    assert not bootstrap.token_path().exists()
    assert "ASPM_BOOTSTRAP_REQUIRE_TOKEN is false" in caplog.text
    lifecycle.shutdown_identity()


def test_an_unwritable_data_directory_stops_the_start(db, settings, db_url, tmp_path):
    blocker = tmp_path / "blocked"
    blocker.write_text("a file where the data directory should be")
    set_settings(__import__("dataclasses").replace(settings, data_dir=str(blocker / "data")))
    dbmod.dispose_db()
    with pytest.raises(RuntimeError, match="cannot write the setup token file"):
        lifecycle.init_identity()


def test_the_real_app_creates_the_file_at_start_without_any_request(tmp_path, monkeypatch):
    """Through WP1's lifespan, with environment variables only: no request is sent before the check."""
    from pathlib import Path
    from aspm_api.app import create_app
    from aspm_api.identity import migrate
    from aspm_api.settings import ApiSettings
    root = Path(__file__).resolve().parents[4]
    data = tmp_path / "data"
    monkeypatch.setenv("ASPM_CONFIG", str(root / "tests" / "aspm.test.yml"))
    monkeypatch.setenv("ASPM_DATA_DIR", str(data))
    monkeypatch.setenv("ASPM_IDENTITY_DB_URL", f"sqlite:///{tmp_path / 'identity.db'}")
    monkeypatch.setenv("ASPM_SECRET_KEY", "s" * 48)
    monkeypatch.setenv("ASPM_TOTP_ENCRYPTION_KEYS", Fernet.generate_key().decode())
    monkeypatch.setenv("ASPM_ARGON2_TIME_COST", "1")
    monkeypatch.setenv("ASPM_ARGON2_MEMORY_KIB", "64")
    set_settings(None)
    migrate.upgrade(os.environ["ASPM_IDENTITY_DB_URL"])
    app = create_app(ApiSettings(orchestrator_config=root / "tests" / "aspm.test.yml", contracts_dir=root / "contracts"))
    assert not (data / "bootstrap-token").exists()
    with TestClient(app, base_url="https://testserver"):
        f = data / "bootstrap-token"
        assert f.exists() and stat.S_IMODE(os.stat(f).st_mode) == 0o600
    set_settings(None)


# ---------------------------------------------------------------- maintenance

def test_maintenance_flush_closes_finished_lockout_windows(kit, db, fake_clock):
    from aspm_api.errors import ApiError
    from aspm_api.identity import auth_service
    kit.user()
    for _ in range(8):
        with pytest.raises(ApiError):
            auth_service.login(db, username="alice", password=BAD, source_ip="198.51.100.1")
    fake_clock.advance(15 * 60 + 1)
    assert maintenance.flush(db) == 1
    assert maintenance.flush(db) == 0
    db.expire_all()
    rows = [r for r in db.scalars(select(AuditEvent)) if (r.metadata_ or {}).get("reason") == "locked_out"]
    assert [r.metadata_["attempts"] for r in rows] == [3]


def test_maintenance_housekeeping(kit, db, fake_clock):
    from aspm_api.identity import sessions
    from aspm_api.identity.constants import SessionState as S
    u = kit.user()
    sessions.create_session(db, u, S.AUTHENTICATED)
    dead = sessions.create_session(db, u, S.AUTHENTICATED)
    sessions.revoke_session(db, dead.row.id, "test")
    lockout.record(db, account="alice", source_ip="1.1.1.1", kind="password", success=False)
    fake_clock.advance(8 * 86400)
    assert maintenance.housekeeping(db) == {"login_attempts_deleted": 0, "sessions_deleted": 2}   # both sessions expired 7.5 days ago; the 8-day-old attempt is younger than 30 days


def test_maintenance_cli(kit, db, db_url, monkeypatch, capsys):
    monkeypatch.setattr(dbmod, "init_db", lambda url: dbmod.get_engine())
    monkeypatch.setattr(dbmod, "dispose_db", lambda: None)
    assert maintenance.main(["flush"]) == 0 and "lockout summaries written: 0" in capsys.readouterr().out
    assert maintenance.main(["housekeeping"]) == 0 and "login attempts deleted" in capsys.readouterr().out
    assert maintenance.main([]) == 0
    out = capsys.readouterr().out
    assert "lockout summaries written" in out and "sessions deleted" in out
    assert maintenance.main(["nonsense"]) == 2
