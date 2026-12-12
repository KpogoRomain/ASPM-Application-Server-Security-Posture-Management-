"""SqlCommandStore on WP3's command_runs table (SQLite). Needs sqlalchemy and the identity package."""
from datetime import datetime, timezone

import pytest
from cryptography.fernet import Fernet

from aspm_api.commands.store import SqlCommandStore
from aspm_api.identity import db as dbmod, migrate
from aspm_api.identity.settings import IdentitySettings, set_settings
from aspm_api.identity.users import create_user

NOW = datetime(2026, 12, 7, 12, 0, tzinfo=timezone.utc)


@pytest.fixture
def world(tmp_path):
    url = f"sqlite:///{tmp_path / 'identity.db'}"
    set_settings(IdentitySettings(database_url=url, secret_key="k" * 40, totp_keys=(Fernet.generate_key().decode(),),
                                  argon2_time_cost=1, argon2_memory_kib=64, argon2_parallelism=1))
    migrate.upgrade(url)
    dbmod.init_db(url)
    with dbmod.get_sessionmaker()() as db:
        user = create_user(db, username="alice", display_name="Alice", password="correct horse battery staple", role_names=[])
        uid = str(user.id)
    yield SqlCommandStore(), uid
    set_settings(None)
    dbmod.dispose_db()


def test_lifecycle(world):
    store, uid = world
    store.create("cmd-1", "enrich.refresh", uid, {"a": 1}, "rid-1", NOW)
    row = store.get("cmd-1")
    assert (row["status"], row["user_id"], row["params"], row["request_id"]) == ("queued", uid, {"a": 1}, "rid-1")
    assert store.active_run(["enrich.refresh", "enrich.run"]) == "cmd-1" and store.active_run(["doctor.run"]) is None
    store.mark_running("cmd-1", NOW)
    assert store.get("cmd-1")["status"] == "running" and store.active_run(["enrich.run", "enrich.refresh"]) == "cmd-1"
    store.finish("cmd-1", status="failed", exit_code=2, output="out", error="e" * 800, now=NOW)
    done = store.get("cmd-1")
    assert (done["status"], done["exit_code"], done["output"]) == ("failed", 2, "out") and len(done["error"]) == 500
    assert store.active_run(["enrich.refresh"]) is None and store.get("cmd-missing") is None


def test_recover_stale_only_touches_active_rows(world):
    store, uid = world
    store.create("cmd-a", "doctor.run", uid, {}, None, NOW)
    store.create("cmd-b", "doctor.run", uid, {}, None, NOW); store.mark_running("cmd-b", NOW)
    store.create("cmd-c", "doctor.run", uid, {}, None, NOW); store.finish("cmd-c", status="succeeded", exit_code=0, output="", error=None, now=NOW)
    assert store.recover_stale(NOW, "restarted") == 2
    assert [store.get(i)["status"] for i in ("cmd-a", "cmd-b", "cmd-c")] == ["failed", "failed", "succeeded"]
    assert store.get("cmd-a")["error"] == "restarted"
