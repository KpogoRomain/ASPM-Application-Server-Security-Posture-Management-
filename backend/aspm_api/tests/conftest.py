from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

BACKEND = Path(__file__).resolve().parents[2]
PROJECT_ROOT = BACKEND.parent                     # the folder that holds aspm/, tests/, backend/, contracts/
CONTRACTS = PROJECT_ROOT / "contracts"
ORCH_TEST_CONFIG = PROJECT_ROOT / "tests" / "aspm.test.yml"       # frozen config, never config/aspm.yml


@pytest.fixture(autouse=True)
def _isolated_environment(monkeypatch):
    for name in ("ASPM_CONFIG", "ASPM_API_CONTRACTS_DIR", "ASPM_API_LOG_LEVEL", "DOJO_TOKEN", "DT_TOKEN"):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture(scope="session")
def contracts_dir() -> Path:
    for name in ("errors.json", "permissions.json"):
        assert (CONTRACTS / name).is_file(), (
            f"contracts/{name} is missing from the project root ({CONTRACTS}). "
            f"Copy the frozen contract files there (they belong to WP0).")
    return CONTRACTS


@pytest.fixture
def state_db(tmp_path):
    """An empty state.db created by the orchestrator's own migration (schema v3) + a writer connection."""
    from aspm.state import connect
    path = tmp_path / "data" / "state.db"
    conn = connect(path)
    yield path, conn
    conn.close()


def add_run(conn: sqlite3.Connection, **kw) -> int:
    """Insert a run row the way the orchestrator would (only the columns a test cares about)."""
    from aspm.state import insert_run
    fields = {"asset": "billing-portal", "tool": "nuclei", "profile": "passive", "env": "prod",
              "target": "https://app.example.com", "status": "success",
              "started": "2026-12-01T10:00:00+00:00", "finished": "2026-12-01T10:05:00+00:00",
              "attempt": 1, "trigger_kind": "scheduler"}
    fields.update(kw)
    return insert_run(conn, **fields)


def add_request(conn: sqlite3.Connection, requested_by="11111111-2222-3333-4444-555555555555",
                created_at="2026-12-01T09:59:00+00:00", **kw) -> int:
    f = {"asset": "billing-portal", "tool": "nuclei", "profile": "passive", "target": "https://app.example.com",
         "status": "claimed"}
    f.update(kw)
    cur = conn.execute(
        "INSERT INTO scan_requests(asset,tool,profile,target,requested_by,status,created_at,updated_at) "
        "VALUES(?,?,?,?,?,?,?,?)",
        (f["asset"], f["tool"], f["profile"], f["target"], requested_by, f["status"], created_at, created_at))
    conn.commit()
    return int(cur.lastrowid)
