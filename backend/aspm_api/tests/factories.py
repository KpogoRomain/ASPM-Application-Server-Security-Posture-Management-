"""TEST DATA and fakes for the reader and for WP4's services (IF-2). Never imported by application code.

The fakes implement the Protocols of aspm_api/adapters/interfaces.py (WP4) and return its real pydantic models.
Where that module cannot be imported (a sandbox without pydantic or without WP4), `model()` falls back to a
plain stand-in with `model_dump`, so the pure parts of the suite can still run; the route tests always need WP4.
"""
from __future__ import annotations

import copy
from dataclasses import dataclass
from pathlib import Path
from datetime import datetime, timezone
from types import SimpleNamespace as NS
from typing import Any, Optional

from aspm_api.orchestrator.mapping import to_api_asset, to_api_schedule_entry
from aspm_api.orchestrator.reader import AssetCacheUnavailable
from aspm_api.orchestrator.runs import StateDbUnavailable

try:
    from aspm_api.adapters import interfaces as IF2
except ModuleNotFoundError:                    # WP4 (or pydantic) not importable here
    IF2 = None

NOW = datetime(2026, 12, 2, 12, 0, tzinfo=timezone.utc)
SYNCED = "2026-12-05T10:00:00+00:00"


# ------------------------------------------------------------------ WP4 models, errors, pages
class _Plain:
    """Stand-in for a pydantic model (only when WP4's models are not importable)."""
    def __init__(self, data):
        self._d = data

    def model_dump(self, **kw):
        return copy.deepcopy(self._d)


@dataclass
class _PagePlain:
    items: list
    page: int
    page_size: int
    total: int


def model(name: str, data: dict[str, Any]):
    return getattr(IF2, name)(**data) if IF2 is not None else _Plain(data)


def make_page(items: list, page: int, page_size: int, total: int):
    if IF2 is not None:
        return IF2.Page(items=items, page=page, page_size=page_size, total=total)
    return _PagePlain(items, page, page_size, total)


if IF2 is not None:
    UpstreamUnavailable, NotFound = IF2.UpstreamUnavailable, IF2.NotFound
else:
    class UpstreamUnavailable(Exception):
        def __init__(self, source, reason="error"):
            self.source, self.reason = source, reason
            super().__init__(f"{source} unavailable ({reason})")

    class NotFound(Exception):
        def __init__(self, resource):
            self.resource = resource
            super().__init__(f"{resource} not found")

if IF2 is not None:
    AlreadyExists, ValidationFailed, ErrorDetail = IF2.AlreadyExists, IF2.ValidationFailed, IF2.ErrorDetail
else:
    class AlreadyExists(Exception):
        def __init__(self, resource):
            self.resource = resource
            super().__init__(f"{resource} already exists")

    @dataclass(frozen=True)
    class ErrorDetail:
        field: Optional[str]
        reason: str

    class ValidationFailed(Exception):
        def __init__(self, details):
            self.details = list(details)
            super().__init__("; ".join(d.reason for d in self.details))

UP = (UpstreamUnavailable,)


# ------------------------------------------------------------------ orchestrator-side data
def make_asset(**kw):
    base = dict(id=42, name="billing-portal", product_type="Applications", kind="app", criticality="high",
                criticality_weight=4, tags=["kind:app", "scan:nuclei"],
                targets={"prod_url": "https://app.example.com", "preprod_url": None, "repo": None,
                         "repo_ref": "main", "images": [], "servers": [], "hosts": [], "wazuh_agents": []},
                credential_ref=None, tool_options={}, authorization=None, errors=[], warnings=[],
                schedule=[NS(tool="nuclei", profile="passive", env="prod", target="prod_url", every="3d")])
    base.update(kw)
    return NS(**base)


def api_asset(last=None, nxt=None, **kw) -> dict[str, Any]:
    return to_api_asset(make_asset(**kw), last_scan_at=last, next_scan_at=nxt, synced_at=SYNCED)


def three_assets() -> list[dict[str, Any]]:
    return [
        api_asset(name="billing-portal", id=1, tags=["kind:app", "scan:nuclei", "team:payments"],
                  last="2026-12-01T00:00:00Z", nxt="2026-12-04T00:00:00Z"),
        api_asset(name="old-site", id=2, criticality="low", criticality_weight=2, tags=["kind:app", "scan:off"],
                  schedule=[]),
        api_asset(name="db-01", id=3, kind="server", product_type="Infrastructure", criticality="very high",
                  criticality_weight=5, tags=["kind:server"], schedule=[],
                  targets={"hosts": ["192.0.2.10"]}),
    ]


def entry(asset="billing-portal", decision="wait", last="2026-12-01T12:00:00Z", failures=0, every="3d",
          tool="nuclei", profile="passive", target="https://app.example.com", reason="not due until x"):
    dec = NS(job=NS(asset=NS(name=asset), tool=tool, profile=profile, target=target, env="prod",
                    every=every, every_s=3 * 86400),
             action=decision, reason=reason,
             hist={"last_success": datetime.fromisoformat(last.replace("Z", "+00:00")) if last else None,
                   "consecutive_failures": failures})
    return to_api_schedule_entry(dec, now=NOW)


def sample_scan(asset="billing-portal", n=1, status="completed", error=None) -> dict[str, Any]:
    return {"id": f"run-{n}", "run_id": n, "trigger": "scheduler", "asset_id": asset, "scanner": "nuclei",
            "profile": "passive", "environment": "production", "target": "https://app.example.com",
            "requested_by": None, "requested_at": "2026-12-01T10:00:00Z", "status": status, "stage": "enriching",
            "queue_reason": None, "progress": None, "started_at": "2026-12-01T10:00:00Z",
            "updated_at": "2026-12-01T10:05:00Z", "finished_at": "2026-12-01T10:05:00Z", "attempt": 1,
            "exit_code": 0, "error": error, "result": {"dojo_test_id": "31", "findings_total": 7}}


# ------------------------------------------------------------------ WP4-shaped sample data
def sample_finding(fid="dojo-1", **kw) -> dict[str, Any]:
    f = {"id": fid, "external_id": fid.split("-")[-1], "source": "defectdojo", "origin": "nuclei",
         "title": "Exposed admin", "description": None, "severity": "high", "original_severity": "medium",
         "priority": "p2", "status": "active", "asset": {"id": "billing-portal", "name": "billing-portal"},
         "environment": "production", "engagement": {"id": "5", "name": "nuclei-prod"}, "test_id": "31",
         "component": None, "cve": ["CVE-2026-0001"], "epss_score": 0.42, "epss_percentile": 0.9,
         "known_exploited": False, "kev_date": None, "first_seen": "2026-11-01T00:00:00Z", "last_seen": None,
         "remediation": None, "source_url": None, "retrieved_at": "2026-12-02T12:00:00Z"}
    f.update(kw)
    return f


def sample_project() -> dict[str, Any]:
    return {"uuid": "11111111-1111-1111-1111-111111111111", "name": "billing-portal", "version": None,
            "asset_id": "billing-portal", "last_bom_import": "2026-12-01T00:00:00Z",
            "metrics": {"critical": 0, "high": 1, "medium": 2, "low": 0, "unassigned": 0, "components": 40},
            "source_url": None, "retrieved_at": "2026-12-02T12:00:00Z"}


def sample_component() -> dict[str, Any]:
    return {"uuid": "22222222-2222-2222-2222-222222222222", "name": "lodash", "version": "4.17.20",
            "purl": "pkg:npm/lodash@4.17.20", "vulnerability_count": 2, "retrieved_at": "2026-12-02T12:00:00Z"}


def sample_vulnerability() -> dict[str, Any]:
    return {"id": "dt-1", "source": "dependency_track",
            "project": {"uuid": "11111111-1111-1111-1111-111111111111", "name": "billing-portal", "version": None,
                        "asset_id": "billing-portal"},
            "component": {"uuid": "22222222-2222-2222-2222-222222222222", "name": "lodash",
                          "version": "4.17.20", "purl": None},
            "vulnerability": {"id": "CVE-2026-0002", "source": "NVD", "severity": "high", "cvss": 7.5},
            "analysis_state": "not_set", "source_url": None, "retrieved_at": "2026-12-02T12:00:00Z"}


def sample_summary(**kw) -> dict[str, Any]:
    d = {"open_total": 7, "by_priority": {"p1": 1, "p2": 2, "p3": 2, "p4": 1, "p5": 0, "unprioritized": 1},
         "by_severity": {"critical": 1, "high": 2, "medium": 3, "low": 1, "info": 0}, "known_exploited": 1,
         "aggregation": "unique_cve_per_asset"}
    d.update(kw)
    return d


def sample_health(i: str, status: str = "ok") -> dict[str, Any]:
    return {"id": i, "status": status, "detail": "reachable", "checked_at": "2026-12-02T12:00:00Z", "latency_ms": 12}


UUID = sample_project()["uuid"]


# ------------------------------------------------------------------ fakes
class FakeReader:
    """Same public surface as OrchestratorReader (a test checks that), with canned data."""

    def __init__(self, assets=None, entries=None, scans=None, *, cache_error: Optional[str] = None,
                 state_error: Optional[str] = None, schema: Optional[int] = 3, counts=None,
                 reports_dir: Optional[Path] = None):
        self._reports_dir = Path(reports_dir) if reports_dir else Path("/nonexistent-reports-dir")
        self._assets = list(three_assets() if assets is None else assets)
        self._entries = list(entries or [])
        self._scans = list(scans or [])
        self.cache_error, self.state_error, self._schema = cache_error, state_error, schema
        self._counts = counts or {"completed": 4, "failed": 1, "running": 0}
        self.runs_calls: list[dict] = []
        self.schedule_calls: list[dict] = []

    def clock(self):
        return NOW

    @property
    def reports_dir(self) -> Path:
        return self._reports_dir

    @property
    def timezone(self) -> str:
        return "Africa/Lome"

    def _need_cache(self):
        if self.cache_error:
            raise AssetCacheUnavailable(self.cache_error)

    def _need_state(self):
        if self.state_error:
            raise StateDbUnavailable(self.state_error)

    def state(self):
        raise NotImplementedError

    def asset_cache(self):
        raise NotImplementedError

    def manifests(self):
        return {"nuclei": object(), "trivy": object(), "zap": object()}, {}

    def snapshot(self):
        self._need_cache()
        return {"assets": self._assets, "entries": [] if self.state_error else self._entries,
                "synced_at": SYNCED, "state_db": self.state_error}

    def assets(self):
        s = self.snapshot()
        return s["assets"], {"synced_at": s["synced_at"], "state_db": s["state_db"]}

    def has_asset(self, name):
        self._need_cache()
        return any(a["id"] == name for a in self._assets)

    def asset(self, name):
        items, info = self.assets()
        found = next((a for a in items if a["id"] == name), None)
        return (found, info) if found else None

    def authorization(self, name):
        self._need_cache()
        a = next((x for x in self._assets if x["id"] == name), None)
        return a["authorization"] if a else None

    def schedule(self, *, asset=None, tool=None, decision=None):
        self.schedule_calls.append({"asset": asset, "tool": tool, "decision": decision})
        self._need_cache()
        self._need_state()
        return [e for e in self._entries if (asset is None or e["asset_id"] == asset)
                and (tool is None or e["tool"] == tool) and (decision is None or e["decision"] == decision)]

    def runs(self, **kw):
        self.runs_calls.append(kw)
        self._need_state()
        rows = [s for s in self._scans if kw.get("asset") in (None, s["asset_id"])]
        off, lim = kw.get("offset", 0), kw.get("limit", 25)
        return rows[off: off + lim], len(rows)

    def scan_by_run_id(self, run_id):
        return None

    def scan_by_request_id(self, request_id):
        return None

    def scan_counts(self, days=7):
        self._need_state()
        return dict(self._counts)

    def state_db_health(self):
        bad = bool(self.state_error)
        return {"id": "state_db", "status": "fail" if bad else "ok", "detail": self.state_error or "state.db is readable",
                "checked_at": "2026-12-02T12:00:00Z", "latency_ms": 1}

    def schema_version(self):
        return self._schema

    def report_targets(self, period, lang, as_of, html_only):
        """Same naming as the orchestrator: the LAST COMPLETED quarter or month, or the 90 days ending on as_of."""
        day = as_of or NOW.date()
        kind = period or "quarter"
        if kind == "quarter":
            q = (day.month - 1) // 3                      # index of the current quarter; the report covers the previous one
            year, q = (day.year, q) if q > 0 else (day.year - 1, 4)
            stem = f"aspm-report-{year}-Q{q}"
        elif kind == "month":
            year, mon = (day.year, day.month - 1) if day.month > 1 else (day.year - 1, 12)
            stem = f"aspm-report-{year}-{mon:02d}"
        else:
            stem = f"aspm-report-90d-{day.isoformat()}"
        langs = ["en", "fr"] if (lang or "both") == "both" else [lang]
        return [f"{stem}-{code}.{'html' if html_only else 'pdf'}" for code in langs]


class FakeRunner:
    """Replaces the subprocess runner in route tests. Optionally blocks until `gate` is set."""

    def __init__(self, result=None, gate=None):
        from aspm_api.commands.runner import RunResult
        self.result = result or RunResult("succeeded", 0, "ok\n", False, None)
        self.gate, self.calls = gate, []

    def __call__(self, argv, *, env, cwd, timeout_s, secrets, on_start=None):
        self.calls.append({"argv": argv, "timeout_s": timeout_s, "env": dict(env)})
        if self.gate is not None:
            self.gate.wait(10)
        return self.result


class InMemoryCommandStore:
    """Test store with the CommandStore interface (the SQL one needs WP3's identity database)."""

    def __init__(self):
        self.rows: dict[str, dict] = {}

    def create(self, run_id, command_id, user_id, params, request_id, now):
        self.rows[run_id] = {"id": run_id, "command_id": command_id, "user_id": user_id, "params": dict(params),
                             "status": "queued", "exit_code": None, "output": None, "error": None,
                             "request_id": request_id, "created_at": now, "started_at": None, "finished_at": None}

    def active_run(self, command_ids):
        return next((r["id"] for r in self.rows.values()
                     if r["command_id"] in command_ids and r["status"] in ("queued", "running")), None)

    def mark_running(self, run_id, now):
        self.rows[run_id].update(status="running", started_at=now)

    def finish(self, run_id, *, status, exit_code, output, error, now):
        self.rows[run_id].update(status=status, exit_code=exit_code, output=output, error=error, finished_at=now)

    def get(self, run_id):
        return dict(self.rows[run_id]) if run_id in self.rows else None

    def recover_stale(self, now, message):
        n = 0
        for r in self.rows.values():
            if r["status"] in ("queued", "running"):
                r.update(status="failed", error=message, finished_at=now)
                n += 1
        return n


class FakeFindings:
    """Implements WP4's FindingsService: list / get / summary."""

    def __init__(self, items=None, summary=None, fail=False):
        self.items = list(items if items is not None else [sample_finding("dojo-1"), sample_finding("dojo-2", priority="p4")])
        self._summary = summary or sample_summary()
        self.fail = fail
        self.calls: list[dict] = []

    def _check(self):
        if self.fail:
            raise UpstreamUnavailable("defectdojo", "timeout")

    def list(self, filters, *, page=1, page_size=25, sort=None):
        self.calls.append({"filters": filters.model_dump(exclude_none=True) if hasattr(filters, "model_dump") else filters,
                           "page": page, "page_size": page_size, "sort": sort})
        self._check()
        return make_page([model("Finding", i) for i in self.items], page, page_size, len(self.items))

    def get(self, finding_id):
        self._check()
        for i in self.items:
            if i["id"] == finding_id:
                return model("Finding", i)
        raise NotFound("finding")

    def summary(self):
        self._check()
        return model("FindingsSummary", self._summary)


class FakeDeps:
    """Implements WP4's DependencyService: projects / project / components / vulnerabilities."""

    def __init__(self):
        self.calls: list[tuple] = []

    def projects(self, *, q=None, asset=None, page=1, page_size=25):
        self.calls.append(("projects", {"q": q, "asset": asset, "page": page, "page_size": page_size}))
        return make_page([model("DependencyProject", sample_project())], page, page_size, 1)

    def project(self, uuid):
        if uuid != UUID:
            raise NotFound("project")
        return model("DependencyProject", sample_project())

    def components(self, uuid, *, page=1, page_size=25):
        self.project(uuid)
        return make_page([model("DependencyComponent", sample_component())], page, page_size, 1)

    def vulnerabilities(self, uuid, *, severity=None, page=1, page_size=25):
        self.project(uuid)
        self.calls.append(("vulnerabilities", {"severity": severity, "page": page, "page_size": page_size}))
        return make_page([model("DependencyVulnerability", sample_vulnerability())], page, page_size, 1)


class FakeHealth:
    """Implements WP4's HealthService: check_all / check."""

    def __init__(self, ids=("defectdojo", "docker")):
        self.ids = ids

    def check_all(self):
        return [model("IntegrationHealth", sample_health(i)) for i in self.ids]

    def check(self, integration_id):
        if integration_id not in self.ids:
            raise NotFound("integration")
        return model("IntegrationHealth", sample_health(integration_id))


def sample_agent(n=1, **kw) -> dict[str, Any]:
    a = {"id": f"{n:03d}", "name": f"web-{n:02d}", "status": "active", "ip": "192.0.2.10", "os": "Ubuntu 24.04",
         "last_keepalive": "2026-12-02T11:59:00Z", "category": "agent"}
    a.update(kw)
    return a


def sample_agent_vuln(**kw) -> dict[str, Any]:
    v = {"agent_id": "001", "agent_name": "web-01", "cve": "CVE-2026-0003", "severity": "high", "package": "openssl",
         "detected_at": "2026-12-01T00:00:00Z", "category": "vulnerability"}
    v.update(kw)
    return v


class FakeMonitoring:
    """Implements WP4's MonitoringService: summary / agents / vulnerabilities."""

    def __init__(self, summary=None, fail=False):
        self._summary = summary or {"agents": {"total": 3, "active": 2, "disconnected": 1},
                                    "vulnerabilities": {"critical": 1, "high": 2, "medium": 3, "low": 4}}
        self.fail, self.calls = fail, []

    def _check(self):
        if self.fail:
            raise UpstreamUnavailable("wazuh", "unreachable")

    def summary(self):
        self._check()
        return model("MonitoringSummary", self._summary)

    def agents(self, *, page=1, page_size=25):
        self.calls.append(("agents", {"page": page, "page_size": page_size}))
        self._check()
        return make_page([model("MonitoringAgent", sample_agent(1)), model("MonitoringAgent", sample_agent(2))],
                         page, page_size, 2)

    def vulnerabilities(self, *, severity=None, agent=None, page=1, page_size=25):
        self.calls.append(("vulnerabilities", {"severity": severity, "agent": agent, "page": page, "page_size": page_size}))
        self._check()
        return make_page([model("MonitoringVulnerability", sample_agent_vuln())], page, page_size, 1)


class FakeAssetWrite:
    """Implements WP4's AssetWriteService: create / update / pause / resume / set_scans. Records every call; results carry
    null scan dates, as WP4's do (WP1 fills them). `raises` makes the next call fail with that exception."""

    def __init__(self, raises=None):
        self.calls: list[tuple] = []
        self.raises = raises

    def _result(self, name, **kw):
        if self.raises is not None:
            raise self.raises
        return model("Asset", api_asset(name=name, id=99, last=None, nxt=None, **kw))

    def create(self, body):
        self.calls.append(("create", body.model_dump(exclude_none=True) if hasattr(body, "model_dump") else body))
        return self._result(body.name, tags=["kind:app", "scan:nuclei"])

    def update(self, asset_id, body):
        self.calls.append(("update", asset_id, body.model_dump(exclude_unset=True) if hasattr(body, "model_dump") else body))
        return self._result(asset_id)

    def pause(self, asset_id):
        self.calls.append(("pause", asset_id))
        return self._result(asset_id, tags=["kind:app", "scan:off"])

    def resume(self, asset_id):
        self.calls.append(("resume", asset_id))
        return self._result(asset_id)

    def set_scans(self, asset_id, body):
        self.calls.append(("set_scans", asset_id, {"add": list(body.add), "remove": list(body.remove)}))
        return self._result(asset_id)
