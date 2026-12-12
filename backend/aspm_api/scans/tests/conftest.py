"""Fixtures for the scans package. Never reads the owner's config: assets and manifests are built here."""
import sqlite3
import sys
from pathlib import Path

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))      # .../backend, so `aspm_api` imports

from aspm.models import Asset, Manifest, Schedule
from aspm.state import connect as orchestrator_connect

from aspm_api.scans import deps
from aspm_api.scans.router import router
from aspm_api.scans.redaction import Redactor
from aspm_api.scans.service import ScanService

TODAY_AUTH = {"ref": "SEC-42", "expires": "2099-12-31"}


def _manifest(name, image, profiles):
    return Manifest(name=name, image=image, profiles={
        p: {"applies_to": field, "env": env, "steps": [{"name": "scan", "args": ["{target}"]}]}
        for p, (field, env) in profiles.items()})


MANIFESTS = {
    "nuclei": _manifest("nuclei", "projectdiscovery/nuclei:v3.1.0",
                        {"passive": ("prod_url", "prod"), "standard": ("preprod_url", "preprod")}),
    "zap": _manifest("zap", "zaproxy/zap-stable:2.14.0", {"baseline": ("preprod_url", "preprod")}),
}


def _asset(id_, name, tags, targets, schedule, **kw):
    return Asset(id=id_, name=name, product_type="Applications", kind="app", criticality="high",
                 criticality_weight=4, tags=tags, targets=targets,
                 schedule=[Schedule(**s) for s in schedule], **kw)


S_PASSIVE = dict(tool="nuclei", profile="passive", env="prod", target="prod_url", every="3d")
S_STANDARD = dict(tool="nuclei", profile="standard", env="preprod", target="preprod_url", every="7d")
S_ZAP = dict(tool="zap", profile="baseline", env="preprod", target="preprod_url", every="7d")

ASSETS = [
    _asset(1, "billing-portal", ["scan:nuclei"], {"prod_url": "https://app.example.com",
           "preprod_url": "https://pre.example.com"}, [S_PASSIVE, S_STANDARD]),
    _asset(2, "prod-only", ["scan:nuclei"], {"prod_url": "https://prod.example.com"}, [S_PASSIVE]),
    _asset(3, "zap-noauth", ["scan:zap"], {"preprod_url": "https://zap.example.com"}, [S_ZAP]),
    _asset(4, "zap-auth", ["scan:zap"], {"preprod_url": "https://zap2.example.com"}, [S_ZAP],
           authorization=TODAY_AUTH),
    _asset(5, "paused-app", ["scan:nuclei", "scan:off"], {"prod_url": "https://paused.example.com"}, [S_PASSIVE]),
]


class FakeAudit:
    def __init__(self):
        self.events = []

    def record(self, action, resource_type, resource_id, outcome, metadata):
        self.events.append((action, resource_type, resource_id, outcome, metadata))


class FakeLinks:
    def __init__(self):
        self.calls = []

    def record_scan_link(self, scan_id, user_id, api_request_id):
        self.calls.append((scan_id, user_id, api_request_id))


SECRETS = ["S3cr3t-Dojo-Token-9981", "hunter2-password"]


@pytest.fixture
def runs_dir(tmp_path):
    d = tmp_path / "data" / "runs"
    d.mkdir(parents=True)
    return d


@pytest.fixture
def db_path(tmp_path):
    p = tmp_path / "state.db"
    orchestrator_connect(p).close()          # schema v3, exactly as the daemon creates it
    return p


@pytest.fixture
def conn(db_path):
    c = orchestrator_connect(db_path)
    yield c
    c.close()


@pytest.fixture
def audit():
    return FakeAudit()


@pytest.fixture
def links():
    return FakeLinks()


@pytest.fixture
def service(db_path, audit, links, runs_dir):
    def connect():
        c = sqlite3.connect(str(db_path), timeout=10)
        c.row_factory = sqlite3.Row
        return c
    return ScanService(connect=connect, assets=lambda: ASSETS, manifests=lambda: MANIFESTS,
                       audit=audit, links=links, runs_dir=lambda: runs_dir, raw_retention_days=lambda: 14,
                       redact=Redactor(lambda: SECRETS))


@pytest.fixture
def limiter():
    from aspm_api.scans.limits import StreamLimiter
    return StreamLimiter(5)


@pytest.fixture
def app(service, limiter):
    a = FastAPI()
    a.include_router(router, prefix="/api/v1")
    a.dependency_overrides[deps.get_scan_service] = lambda: service
    a.dependency_overrides[deps.scans_read] = lambda: None
    a.dependency_overrides[deps.scans_launch] = lambda: None
    a.dependency_overrides[deps.scans_cancel] = lambda: None
    a.dependency_overrides[deps.get_stream_limiter] = lambda: limiter
    a.dependency_overrides[deps.get_current_user] = lambda: {"id": "user-uuid-1"}
    return a


@pytest.fixture
def client(app):
    return TestClient(app)


def find_contract_file(name):
    for parent in Path(__file__).resolve().parents:
        f = parent / "contracts" / name
        if f.exists():
            return f
    return None
