"""End to end: a REAL launch with WP3's real record_scan_link and audit_record (identity database), the
orchestrator's real create_request, and the SSE stream of the new scan validated against the contract.

Runs only when WP3 (aspm_api.identity) and its libraries are installed; skipped otherwise.
"""
import json
import sqlite3

import pytest

pytest.importorskip("sqlalchemy")
pytest.importorskip("aspm_api.identity.users")

from fastapi import FastAPI                                                    # noqa: E402
from fastapi.testclient import TestClient                                      # noqa: E402
from sqlalchemy import select                                                  # noqa: E402

from aspm_api.scans import deps                                                # noqa: E402
from aspm_api.scans.limits import StreamLimiter                                # noqa: E402
from aspm_api.scans.router import router                                       # noqa: E402
from aspm_api.scans.service import ScanService                                 # noqa: E402
from aspm_api.scans.stream import StreamSettings                               # noqa: E402
from .conftest import ASSETS, MANIFESTS                                        # noqa: E402
from .test_step_c_events import parse, validator                               # noqa: E402

PASSWORD = "correct horse battery staple"


@pytest.fixture
def identity(tmp_path):
    from cryptography.fernet import Fernet
    from aspm_api.identity import db as dbmod, migrate
    from aspm_api.identity.settings import IdentitySettings, set_settings
    from aspm_api.identity.users import create_role, create_user
    url = f"sqlite:///{tmp_path / 'identity.db'}"
    set_settings(IdentitySettings(database_url=url, secret_key="k" * 40, totp_keys=(Fernet.generate_key().decode(),),
                                  argon2_time_cost=1, argon2_memory_kib=64, argon2_parallelism=1,
                                  data_dir=str(tmp_path / "data")))
    migrate.upgrade(url)
    dbmod.init_db(url)
    with dbmod.get_sessionmaker()() as db:
        create_role(db, name="operator", permissions=["scans.read", "scans.launch"])
        user = create_user(db, username="olivia", display_name="Olivia", password=PASSWORD, role_names=["operator"])
        uid = user.id
    yield uid, dbmod
    dbmod.dispose_db()
    set_settings(None)


@pytest.fixture
def stack(identity, db_path, runs_dir):
    uid, dbmod = identity
    state = {"user": {"id": uid}}

    def connect():
        c = sqlite3.connect(str(db_path), timeout=10)
        c.row_factory = sqlite3.Row
        return c
    audit, links = deps._load_audit(), deps._load_links()
    assert audit is not None and links is not None, "WP3 seams must resolve when WP3 is installed"
    service = ScanService(connect=connect, assets=lambda: ASSETS, manifests=lambda: MANIFESTS,
                          audit=audit, links=links, runs_dir=lambda: runs_dir, raw_retention_days=lambda: 14)
    app = FastAPI()
    app.include_router(router, prefix="/api/v1")
    app.dependency_overrides[deps.get_scan_service] = lambda: service
    app.dependency_overrides[deps.scans_read] = lambda: None
    app.dependency_overrides[deps.scans_launch] = lambda: None
    app.dependency_overrides[deps.get_current_user] = lambda: state["user"]
    app.dependency_overrides[deps.get_stream_limiter] = lambda: StreamLimiter(5)
    app.dependency_overrides[deps.get_stream_settings] = lambda: StreamSettings(0.05, 0.1, 0.5, 10)
    return TestClient(app), uid, dbmod, state, connect


BODY = {"asset_id": "billing-portal", "scanner": "nuclei", "profile": "passive"}


def test_a_real_launch_leaves_the_user_the_request_the_audit_row_and_the_event(stack):
    from aspm_api.identity.models import AuditEvent, ScanRequestLink
    client, uid, dbmod, _, connect = stack
    r = client.post("/api/v1/scans", json=BODY)
    assert r.status_code == 202, r.text
    scan, rid = r.json()["data"], r.json()["meta"]["request_id"]
    assert scan["id"] == "req-1" and scan["requested_by"] == uid and scan["status"] == "requested"

    c = connect()                                                            # the orchestrator's request row
    row = c.execute("SELECT * FROM scan_requests WHERE id=1").fetchone()
    assert (row["asset"], row["tool"], row["profile"], row["status"], row["requested_by"]) == (
        "billing-portal", "nuclei", "passive", "requested", uid) and row["api_request_id"] == rid
    ev = c.execute("SELECT seq, type, data FROM run_events WHERE scan_key='req-1'").fetchall()
    assert [(e["seq"], e["type"]) for e in ev] == [(1, "scan.requested")]
    c.close()

    with dbmod.get_sessionmaker()() as db:                                   # WP3: link and audit
        link = db.scalar(select(ScanRequestLink).where(ScanRequestLink.scan_id == "req-1"))
        assert (link.user_id, link.api_request_id) == (uid, rid)
        aud = db.scalars(select(AuditEvent).where(AuditEvent.action == "scan.request")).all()
        assert [(a.resource_type, a.resource_id, a.outcome) for a in aud] == [("scan", "req-1", "success")]
        meta = json.dumps(aud[0].metadata_)
        assert "billing-portal" in meta and PASSWORD not in meta

    text = client.get("/api/v1/jobs/req-1/events").text                      # the stream of the new scan
    frames, _, _ = parse(text)
    assert [f["event"]["event_type"] for f in frames] == ["scan.requested"]
    assert not list(validator().iter_errors(frames[0]["event"]))
    assert frames[0]["event"]["data"] == {"asset": "billing-portal", "scanner": "nuclei", "profile": "passive",
                                          "environment": "production", "target": "https://app.example.com"}
    assert client.get("/api/v1/scans/req-1").json()["data"]["requested_by"] == uid


def test_a_rejected_launch_is_audited_as_a_failure_and_stores_nothing(stack):
    from aspm_api.identity.models import AuditEvent, ScanRequestLink
    client, uid, dbmod, _, connect = stack
    r = client.post("/api/v1/scans", json={"asset_id": "zap-noauth", "scanner": "zap", "profile": "baseline"})
    assert r.status_code == 422
    assert connect().execute("SELECT COUNT(*) FROM scan_requests").fetchone()[0] == 0
    with dbmod.get_sessionmaker()() as db:
        aud = db.scalars(select(AuditEvent).where(AuditEvent.action == "scan.request")).all()
        assert [(a.resource_type, a.resource_id, a.outcome) for a in aud] == [("asset", "zap-noauth", "failure")]
        assert aud[0].metadata_["reason"] == "AUTHORIZATION_REQUIRED"
        assert db.scalars(select(ScanRequestLink)).all() == []


def test_a_failing_link_never_undoes_the_request(stack):
    client, uid, dbmod, state, connect = stack
    state["user"] = {"id": "00000000-0000-0000-0000-000000000000"}          # WP3 refuses an unknown user
    r = client.post("/api/v1/scans", json=BODY)
    assert r.status_code == 202
    assert connect().execute("SELECT COUNT(*) FROM scan_requests").fetchone()[0] == 1


def test_the_wp3_dependencies_are_the_real_ones_when_wp3_is_installed():
    import aspm_api.security as security
    assert deps.get_current_user is security.current_user
    assert deps.scans_read.__name__ == "require_scans_read" and deps.scans_launch.__name__ == "require_scans_launch"
