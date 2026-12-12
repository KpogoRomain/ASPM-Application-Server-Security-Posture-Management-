"""OC-1 step 1: schema v3 (stage/trigger/request columns, scan_requests, run_events)."""
import sqlite3

import pytest

from aspm import state

RUN_COLS = {"stage", "trigger_kind", "request_id"}


def cols(conn, table):
    return {r[1] for r in conn.execute(f"PRAGMA table_info({table})")}


def tables(conn):
    return {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}


def version(conn):
    return conn.execute("PRAGMA user_version").fetchone()[0]


def make_v2_db(path):
    """A database exactly as the released (v2) code leaves it, with one finished run."""
    raw = sqlite3.connect(str(path))
    raw.executescript(state.SCHEMA_V1)
    raw.executescript(state.SCHEMA_V2)
    raw.execute("PRAGMA user_version=2")
    raw.execute("INSERT INTO runs(asset,tool,profile,env,target,status,started,finished) "
                "VALUES('app','nuclei','passive','prod','https://a.example','success',"
                "'2026-01-01T00:00:00+00:00','2026-01-01T00:05:00+00:00')")
    raw.commit()
    raw.close()


def test_fresh_database_is_v3(tmp_path):
    conn = state.connect(tmp_path / "state.db")
    assert version(conn) == 3
    assert RUN_COLS <= cols(conn, "runs")
    assert {"scan_requests", "run_events"} <= tables(conn)


def test_v2_database_upgrades_and_keeps_data(tmp_path):
    db = tmp_path / "state.db"
    make_v2_db(db)
    conn = state.connect(db)
    assert version(conn) == 3
    row = conn.execute("SELECT * FROM runs").fetchone()
    assert (row["asset"], row["status"]) == ("app", "success")
    assert row["stage"] is None and row["trigger_kind"] is None and row["request_id"] is None


def test_migration_is_idempotent(tmp_path):
    db = tmp_path / "state.db"
    state.connect(db).close()
    conn = state.connect(db)              # opening a v3 database again changes nothing
    state._migrate_v3(conn)               # and forcing the step again is harmless
    assert version(conn) == 3
    assert RUN_COLS <= cols(conn, "runs")


def test_interrupted_migration_recovers(tmp_path):
    """A crash after ALTER but before user_version=3 must not break the next start."""
    db = tmp_path / "state.db"
    make_v2_db(db)
    raw = sqlite3.connect(str(db))
    raw.execute("ALTER TABLE runs ADD COLUMN stage TEXT")
    raw.commit()
    raw.close()
    conn = state.connect(db)
    assert version(conn) == 3
    assert RUN_COLS <= cols(conn, "runs")


def test_existing_run_functions_still_work(tmp_path):
    """insert_run, running_rows and recover_stale behave as before, new columns stay NULL."""
    conn = state.connect(tmp_path / "state.db")
    rid = state.insert_run(conn, asset="app", tool="nuclei", profile="passive", env="prod",
                           target="https://a.example", status="running", started=state.now_iso())
    row = conn.execute("SELECT * FROM runs WHERE id=?", (rid,)).fetchone()
    assert row["stage"] is None and row["trigger_kind"] is None and row["request_id"] is None
    assert [r["id"] for r in state.running_rows(conn)] == [rid]
    assert state.recover_stale(conn, older_than_hours=0) == 1
    assert conn.execute("SELECT status FROM runs WHERE id=?", (rid,)).fetchone()[0] == "failed"


def test_scan_requests_defaults_and_status_check(tmp_path):
    conn = state.connect(tmp_path / "state.db")
    now = state.now_iso()
    conn.execute("INSERT INTO scan_requests(asset,tool,profile,created_at,updated_at) "
                 "VALUES('app','nuclei','passive',?,?)", (now, now))
    assert conn.execute("SELECT status FROM scan_requests").fetchone()[0] == "requested"
    for bad in ("running", "completed", ""):
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute("INSERT INTO scan_requests(asset,tool,profile,status,created_at,updated_at) "
                         "VALUES('app','nuclei','passive',?,?,?)", (bad, now, now))
    for good in ("queued", "claimed", "rejected", "expired"):
        conn.execute("INSERT INTO scan_requests(asset,tool,profile,status,created_at,updated_at) "
                     "VALUES('app','nuclei','passive',?,?,?)", (good, now, now))


def test_run_events_sequence_is_unique_per_scan(tmp_path):
    conn = state.connect(tmp_path / "state.db")
    now = state.now_iso()
    conn.execute("INSERT INTO run_events(scan_key,seq,at,type) VALUES('req-1',1,?,'scan.requested')", (now,))
    conn.execute("INSERT INTO run_events(scan_key,seq,at,type) VALUES('req-2',1,?,'scan.requested')", (now,))
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute("INSERT INTO run_events(scan_key,seq,at,type) VALUES('req-1',1,?,'x')", (now,))


def test_retention_prune_works_with_linked_request(tmp_path):
    """prune_runs deletes old runs; a request pointing at one must not block it."""
    conn = state.connect(tmp_path / "state.db")
    conn.execute("INSERT INTO runs(asset,tool,profile,status,started,finished) "
                 "VALUES('app','nuclei','passive','success','2020-01-01T00:00:00+00:00',"
                 "'2020-01-01T00:05:00+00:00')")
    run_id = conn.execute("SELECT id FROM runs").fetchone()[0]
    now = state.now_iso()
    conn.execute("INSERT INTO scan_requests(asset,tool,profile,status,run_id,created_at,updated_at) "
                 "VALUES('app','nuclei','passive','claimed',?,?,?)", (run_id, now, now))
    conn.commit()
    assert state.prune_runs(conn, older_than_days=30) == 1
    assert conn.execute("SELECT run_id FROM scan_requests").fetchone()[0] is None
