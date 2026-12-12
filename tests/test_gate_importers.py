from datetime import datetime, timedelta, timezone

import pytest

from aspm.dojo import DojoError
from aspm.gate import GateError, claim_run
from aspm.importers import import_scan
from aspm.state import connect, get_run, now_iso, update_run
from fakes import FakeDojo


@pytest.fixture
def conn(tmp_path):
    return connect(tmp_path / "state.db")


def claim(conn, settings, tool, **kw):
    return claim_run(conn, settings, tool, asset="a", profile="p", env="prod", target="t", **kw)


def test_global_limit(conn, settings):
    claim(conn, settings, "trivy")
    claim(conn, settings, "nuclei")
    with pytest.raises(GateError, match="global"):
        claim(conn, settings, "wpscan")
    claim(conn, settings, "wpscan", force=True)            # --force overrides


def test_per_tool_and_exclusive(conn, settings):
    r = claim(conn, settings, "zap")
    with pytest.raises(GateError, match="zap limit"):
        claim(conn, settings, "zap")
    with pytest.raises(GateError, match="cannot run while zap"):
        claim(conn, settings, "gvm")
    update_run(conn, r, status="success", finished=now_iso())
    claim(conn, settings, "gvm")                           # free once zap finished


def test_stale_running_rows_do_not_block(conn, settings):
    old = (datetime.now(timezone.utc) - timedelta(hours=20)).isoformat(timespec="seconds")
    for _ in range(2):
        conn.execute("INSERT INTO runs(asset,tool,profile,status,started) VALUES('a','trivy','p','running',?)", (old,))
    conn.commit()
    rid = claim(conn, settings, "trivy")                   # would fail if stale rows counted
    assert get_run(conn, rid)["status"] == "running"
    assert conn.execute("SELECT count(*) FROM runs WHERE status='failed'").fetchone()[0] == 2


def test_import_prefers_reimport(tmp_path):
    f = tmp_path / "r.json"; f.write_text("{}")
    d = FakeDojo()
    res = import_scan(d, product="p", engagement="trivy-prod", scan_type="Trivy Scan",
                      test_title="img:1", file_path=f)
    assert res.mode == "reimport" and res.test_id == 42 and res.active_findings == 3
    path, data, _ = d.posts[0]
    assert path == "/api/v2/reimport-scan/" and data["close_old_findings"] == "true"
    assert data["auto_create_context"] == "true" and data["test_title"] == "img:1"
    assert data["engagement_name"] == "trivy-prod" and data["product_name"] == "p"


def test_import_falls_back_then_raises(tmp_path):
    f = tmp_path / "r.json"; f.write_text("{}")
    res = import_scan(FakeDojo(reimport_status=400), product="p", engagement="e",
                      scan_type="s", test_title="t", file_path=f)
    assert res.mode == "import"
    with pytest.raises(DojoError, match="import failed"):
        import_scan(FakeDojo(reimport_status=400, import_status=500), product="p",
                    engagement="e", scan_type="s", test_title="t", file_path=f)
    with pytest.raises(DojoError):
        import_scan(FakeDojo(reimport_status=500), product="p", engagement="e",
                    scan_type="s", test_title="t", file_path=f)
