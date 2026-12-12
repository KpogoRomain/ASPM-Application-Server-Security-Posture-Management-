"""Test doubles. FakeDojo imitates the parts of the DefectDojo API the adapter uses, with the filter semantics
documented for DefectDojo [VERIFY against a live instance]. `ignore_unknown_filters` makes it behave like a server
that silently ignores filters it does not know (django-filter does), to prove the adapter's safety checks."""
from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any, Optional

from aspm_api.adapters.interfaces import NotFound, UpstreamUnavailable

FIX = Path(__file__).parent / "fixtures"


def load(name: str) -> Any:
    return json.loads((FIX / name).read_text())


def dataset() -> list[dict]:
    """Real records (1-3, 54) and SYNTHETIC variants (100-105) built from them."""
    real = load("dojo_findings.json")["results"] + load("dojo_finding_enriched.json")["results"]
    by_id = {f["id"]: f for f in real}
    base = by_id[54]

    def variant(fid: int, **over) -> dict:
        f = copy.deepcopy(base)
        f.update(id=fid, vulnerability_ids=[], tags=[], known_exploited=False, kev_date=None, epss_score=None,
                 epss_percentile=None, numerical_severity="S2", severity="Medium", title=f"synthetic {fid}",
                 created=f"2026-11-{10 + (fid % 10):02d}T00:00:00Z")
        f.update(over)
        return f

    extra = [
        variant(100, test=2, vulnerability_ids=[{"vulnerability_id": "CVE-2026-96951"}], tags=["prio:p2", "wazuh"]),
        variant(101, test=3, severity="Critical", numerical_severity="S0", epss_score=0.9),
        variant(102, test=4, severity="High", numerical_severity="S1", is_mitigated=True, active=False,
                vulnerability_ids=[{"vulnerability_id": "CVE-2025-0001"}], tags=["prio:p3"], epss_score=0.1),
        variant(103, test=3, severity="Low", numerical_severity="S3", false_p=True, tags=["prio:p4"]),
        variant(104, test=5, severity="Low", numerical_severity="S3", risk_accepted=True),
        variant(105, test=5, duplicate=True, false_p=True),
    ]
    return sorted(real + extra, key=lambda f: f["id"])


def engagements() -> list[dict]:
    real = load("dojo_engagements.json")["results"]
    syn = [{"id": 3, "name": "zap-preprod", "product": 5}, {"id": 4, "name": "dependency-track-prod", "product": 5},
           {"id": 5, "name": "manual import", "product": 5}]
    return real + syn


NAMES = {1: "lab-network", 5: "aspm-server"}


class FakeDojo:
    def __init__(self, ignore_unknown_filters: bool = False, no_not_tags: bool = False):
        self.findings = dataset()
        self.calls: list[tuple[str, dict]] = []
        self.ignore_unknown = ignore_unknown_filters
        self.no_not_tags = no_not_tags
        self.tests = load("dojo_tests.json")["results"]
        self.engs = engagements()
        self.product_get_count = 0

    # ---- the client surface the adapter uses
    def get(self, path: str, **params: Any) -> dict:
        self.calls.append((path, dict(params)))
        if path == "/api/v2/findings/":
            return self._findings(params)
        if path.startswith("/api/v2/findings/"):
            fid = int(path.rstrip("/").split("/")[-1])
            for f in self.findings:
                if f["id"] == fid:
                    return f
            raise NotFound("x")
        if path in ("/api/v2/tests/", "/api/v2/engagements/"):
            rows = self.tests if "tests" in path else self.engs
            return {"count": len(rows), "next": "http://localhost:8080/x", "results": rows[: int(params.get("limit", 100))]}
        if path.startswith("/api/v2/tests/"):
            tid = int(path.rstrip("/").split("/")[-1])
            for t in self.tests:
                if t["id"] == tid:
                    return t
            raise NotFound("x")
        if path.startswith("/api/v2/engagements/"):
            eid = int(path.rstrip("/").split("/")[-1])
            for e in self.engs:
                if e["id"] == eid:
                    return e
            raise NotFound("x")
        if path.startswith("/api/v2/products/"):
            self.product_get_count += 1
            pid = int(path.rstrip("/").split("/")[-1])
            if pid in NAMES:
                return {"id": pid, "name": NAMES[pid], "findings_list": [1, 2, 3]}
            raise NotFound("x")
        raise AssertionError(f"unexpected path {path}")

    def paged(self, path: str, page: int = 100, **params: Any):
        self.calls.append((path, {"page": page, **params}))
        rows = {"/api/v2/tests/": self.tests, "/api/v2/engagements/": self.engs}[path]
        yield from rows

    def product_by_name(self, name: str) -> Optional[dict]:
        for pid, n in NAMES.items():
            if n == name:
                return {"id": pid, "name": n}
        return None

    def ping(self) -> int:
        return 2

    # ---- DefectDojo-like filtering
    def _findings(self, p: dict) -> dict:
        rows = list(self.findings)
        eng_product = {e["id"]: e["product"] for e in self.engs}
        test_eng = {t["id"]: t["engagement"] for t in self.tests}

        def csv(v):
            return {int(x) for x in str(v).split(",")}

        for k, v in p.items():
            if k in ("limit", "offset", "o"):
                continue
            if k == "tags":
                rows = [f for f in rows if v in f["tags"]]
            elif k == "not_tags":
                if not self.no_not_tags:
                    rows = [f for f in rows if not (set(v.split(",")) & set(f["tags"]))]
            elif k == "severity":
                rows = [f for f in rows if f["severity"] == v]
            elif k in ("duplicate", "false_p", "out_of_scope", "risk_accepted", "is_mitigated", "known_exploited"):
                rows = [f for f in rows if bool(f[k]) == (v == "true")]
            elif k == "test__engagement__product":
                rows = [f for f in rows if eng_product[test_eng[f["test"]]] == int(v)]
            elif k == "test__engagement":
                rows = [f for f in rows if test_eng[f["test"]] in csv(v)]
            elif k == "vulnerability_id":
                rows = [f for f in rows if v in [x["vulnerability_id"] for x in f["vulnerability_ids"]]]
            elif k == "title":
                rows = [f for f in rows if v.lower() in f["title"].lower()]
            elif not self.ignore_unknown:
                raise AssertionError(f"unknown filter {k}")
        if self.ignore_unknown:                      # a server that ignores the filters it was sent
            rows = list(self.findings)
        o = p.get("o")
        if o:
            desc, col = o.startswith("-"), o.lstrip("-")
            rows.sort(key=lambda f: (f.get(col) is None, f.get(col) if f.get(col) is not None else 0, f["id"]),
                      reverse=desc)
        off, lim = int(p.get("offset", 0)), int(p.get("limit", 100))
        return {"count": len(rows), "next": "http://localhost:8080/api/v2/findings/?x=1", "previous": None,
                "results": copy.deepcopy(rows[off: off + lim])}


# ====================================================================================================== Dependency-Track
import uuid as _uuid

JUICE = "7e02e552-4762-422a-a3a5-c85cc32619f2"
BILLING = "11111111-1111-4111-8111-111111111111"
OTHER = "22222222-2222-4222-8222-222222222222"
INACTIVE = "33333333-3333-4333-8333-333333333333"
KNOWN_ASSETS = {"demo-webapp", "billing-portal"}


def dt_projects() -> list[dict]:
    juice = load("dt_project_trimmed.json")[0]
    mk = lambda uuid, name, active=True, metrics=None: {"uuid": uuid, "name": name, "version": "main", "active": active,
        "directDependencies": "[" + "x" * 5000 + "]", "lastBomImport": 1795549674580, "metrics": metrics}
    return [mk(BILLING, "billing-portal/repo", metrics={"critical": 1, "high": 2, "medium": 3, "low": 4,
                                                          "unassigned": 5, "components": 60}),
            juice, mk(OTHER, "other-thing/x"), mk(INACTIVE, "billing-portal/old", active=False)]


def dt_vuln_objects() -> list[dict]:
    """The 6 REAL vulnerabilities of dt_vulns_trimmed.json plus SYNTHETIC cases: a repeated object (the real page had
    101 objects for 97 unique), one vulnerability affecting two components, one component of another project."""
    real = load("dt_vulns_trimmed.json")
    out = copy.deepcopy(real)
    out.append(copy.deepcopy(real[1]))                                          # the same object twice
    two = copy.deepcopy(real[2])
    c2 = copy.deepcopy(two["components"][0])
    c2.update(uuid="c0000000-0000-4000-8000-000000000002", name="second-component")
    two["components"].append(c2)
    out[2] = two
    foreign = copy.deepcopy(real[3])
    foreign["components"][0]["project"]["uuid"] = OTHER
    foreign["uuid"] = "f0000000-0000-4000-8000-00000000000f"
    foreign["vulnId"] = "GHSA-foreign"
    out.append(foreign)
    return out


def dt_components() -> list[dict]:
    """SYNTHETIC (the owner's component sample did not arrive) [VERIFY]."""
    big_project = {"uuid": JUICE, "name": "demo-webapp/bkimminich/juice-shop", "directDependencies": "[" + "y" * 5000 + "]"}
    return [
        {"uuid": "c0000000-0000-4000-8000-000000000001", "name": "base64url", "group": None, "version": "0.0.6",
         "purl": "pkg:npm/base64url@0.0.6", "project": big_project, "metrics": {"vulnerabilities": 2, "critical": 1}},
        {"uuid": "c0000000-0000-4000-8000-000000000003", "name": "types-node", "group": "@types", "version": None,
         "purl": None, "project": big_project, "metrics": {"vulnerabilities": 0}},
        {"uuid": "c0000000-0000-4000-8000-000000000004", "name": "no-metrics", "version": "1", "project": big_project},
    ]


class FakeDT:
    """Imitates the Dependency-Track API surface the adapter uses. `read` returns (body, headers) like ReadDTrackClient."""

    def __init__(self, ignore_search: bool = False, no_metrics: bool = False, no_analysis: bool = False):
        self.projects = dt_projects()
        self.vulns = dt_vuln_objects()
        self.components = dt_components()
        self.calls: list[tuple[str, dict]] = []
        self.ignore_search, self.no_metrics, self.no_analysis = ignore_search, no_metrics, no_analysis
        self.states = {("c1", "v1"): "x"}

    def _page(self, rows, p):
        assert "pageSize" in p and "pageNumber" in p, "both pageSize and pageNumber must be sent"
        size, n = int(p["pageSize"]), int(p["pageNumber"])
        return copy.deepcopy(rows[(n - 1) * size: n * size]), {"X-Total-Count": str(len(rows))}

    def read(self, path: str, **p):
        self.calls.append((path, dict(p)))
        if path == "/api/v1/project":
            rows = [r for r in self.projects if not (p.get("excludeInactive") == "true" and not r.get("active", True))]
            if p.get("searchText") and not self.ignore_search:
                rows = [r for r in rows if p["searchText"].lower() in r["name"].lower()]
            if p.get("orderBy") == "name":
                rows = sorted(rows, key=lambda r: r["name"])
            return self._page(rows, p)
        parts = path.strip("/").split("/")
        if parts[:3] == ["api", "v1", "project"] and len(parts) == 4:
            for r in self.projects:
                if r["uuid"] == parts[3]:
                    return copy.deepcopy(r), {}
            raise NotFound("x")
        known = {r["uuid"] for r in self.projects}
        if parts[:4] == ["api", "v1", "component", "project"]:
            if parts[4] not in known:
                raise NotFound("x")
            rows = self.components
            if self.no_metrics or p.get("includeMetrics") != "true":
                rows = [{k: v for k, v in r.items() if k != "metrics"} for r in rows]
            return self._page(rows, p)
        if parts[:4] == ["api", "v1", "vulnerability", "project"]:
            if parts[4] not in known:
                raise NotFound("x")
            return self._page(self.vulns, p)
        if parts[:4] == ["api", "v1", "finding", "project"]:
            if self.no_analysis:
                return [], {"X-Total-Count": "0"}
            out = []
            for v in self.vulns:
                for c in v.get("components", []):
                    state = {"GHSA-qwph-4952-7xr6": "FALSE_POSITIVE", "GHSA-rg76-677x-56q9": "NOT_SET"}.get(v["vulnId"])
                    if state:
                        out.append({"component": {"uuid": c["uuid"]}, "vulnerability": {"uuid": v["uuid"]},
                                    "analysis": {"state": state, "isSuppressed": False}})
            return out, {"X-Total-Count": str(len(out))}
        raise AssertionError(f"unexpected path {path}")


# ====================================================================================================== Wazuh
def _wz_get(doc, dotted):
    from aspm.pull import get_path
    return get_path(doc, dotted)


def wazuh_docs() -> list[dict]:
    """The 2 REAL documents of wazuh_vulns.json plus SYNTHETIC ones (other agents, Untriaged, no severity, upper case)."""
    real = [h["_source"] for h in load("wazuh_vulns.json")["hits"]["hits"]]
    base = copy.deepcopy(real[0])

    def v(aid, name, cve, sev, detected, pkg="openssl", ver="3.0.1"):
        d = copy.deepcopy(base)
        d["agent"].update(id=aid, name=name)
        d["package"] = {"name": pkg, "version": ver}
        d["vulnerability"].update(id=cve, severity=sev, detected_at=detected)
        if sev is None:
            d["vulnerability"].pop("severity")
        return d

    return real + [
        v("001", "srv-a", "CVE-2026-0001", "Critical", "2026-11-28T10:00:00.000Z"),
        v("001", "srv-a", "CVE-2026-0002", "Low", "2026-11-26T10:00:00.000Z"),
        v("001", "srv-a", "CVE-2026-0003", "CRITICAL", "2026-11-25T10:00:00.000Z"),
        v("003", "old-host", "CVE-2026-0004", "Untriaged", "2026-11-24T10:00:00.000Z"),
        v("003", "old-host", "CVE-2026-0005", None, "2026-11-23T10:00:00.000Z"),
        v("002", "PEAK", "CVE-2026-0006", "Low", "2026-11-22T10:00:00.000Z", pkg="curl", ver=""),
    ]


class FakeIndexer:
    """Imitates the indexer search API for the queries the adapter builds."""

    def __init__(self, text_severity=False, ignore_query=False):
        self.docs = wazuh_docs()
        self.calls: list[tuple[str, dict]] = []
        self.text_severity, self.ignore_query = text_severity, ignore_query

    def _match(self, d, q) -> bool:
        if "match_all" in q:
            return True
        if "term" in q:
            (f, v), = q["term"].items()
            return str(_wz_get(d, f)) == str(v)
        if "terms" in q:
            (f, vs), = q["terms"].items()
            if self.text_severity and f == "vulnerability.severity":
                return False                                    # analysed text: exact values never match
            return _wz_get(d, f) in vs
        b = q["bool"]
        ok = all(self._match(d, c) for c in b.get("filter", [])) and not any(self._match(d, c) for c in b.get("must_not", []))
        if "should" in b:
            ok = ok and any(self._match(d, c) for c in b["should"])
        return ok

    def search(self, index, body):
        self.calls.append((index, copy.deepcopy(body)))
        if body.get("from", 0) + body.get("size", 10) > 10_000:
            raise UpstreamUnavailable("wazuh", "error")
        rows = [d for d in self.docs if self.ignore_query or self._match(d, body.get("query", {"match_all": {}}))]
        if body.get("sort"):
            rows.sort(key=lambda d: (_wz_get(d, "agent.id"), _wz_get(d, "vulnerability.id")))
            rows.sort(key=lambda d: _wz_get(d, "vulnerability.detected_at") or "", reverse=True)
        out = {"hits": {"total": {"value": len(rows), "relation": "eq"},
                        "hits": [{"_source": copy.deepcopy(d)} for d in rows[body.get("from", 0): body.get("from", 0) + body.get("size", 10)]]}}
        if "aggs" in body:
            counts: dict = {}
            for d in rows:
                k = _wz_get(d, "vulnerability.severity")
                if k is not None:
                    counts[k] = counts.get(k, 0) + 1
            out["aggregations"] = {"sev": {"buckets": [{"key": k, "doc_count": n} for k, n in counts.items()]}}
        return out

    def ping(self, index):
        return len(self.docs)


def wazuh_agents() -> list[dict]:
    return [
        {"id": "000", "name": "wazuh-manager", "status": "active", "ip": "127.0.0.1"},
        {"id": "001", "name": "srv-a", "status": "active", "ip": "10.0.0.5", "lastKeepAlive": "2026-12-07T09:59:50Z",
         "os": {"name": "Ubuntu", "version": "24.04.1 LTS", "platform": "ubuntu"}},
        {"id": "002", "name": "PEAK", "status": "active", "ip": "10.0.0.6", "lastKeepAlive": "2026-12-07T09:59:58Z",
         "os": {"name": "Microsoft Windows 10 Pro", "version": "10.0.19045.6466"}},
        {"id": "003", "name": "old-host", "status": "disconnected", "ip": "10.0.0.7", "lastKeepAlive": "2026-11-01T00:00:00Z"},
        {"id": "004", "name": "new-host", "status": "never_connected", "ip": "", "lastKeepAlive": "9999-12-31T23:59:59Z"},
    ]


class FakeManager:
    def __init__(self, include_manager=False, fail=None):
        self.agents = wazuh_agents()
        self.calls: list[tuple[str, dict]] = []
        self.include_manager, self.fail = include_manager, fail

    def get(self, path, **p):
        self.calls.append((path, dict(p)))
        if self.fail:
            raise self.fail
        assert path == "/agents", path
        rows = list(self.agents)
        if "id!=000" in p.get("q", "") and not self.include_manager:
            rows = [a for a in rows if a["id"] != "000"]
        if p.get("status"):
            rows = [a for a in rows if a["status"] == p["status"]]
        if p.get("sort") == "+name":
            rows.sort(key=lambda a: a["name"].lower())
        off, lim = int(p.get("offset", 0)), int(p.get("limit", 500))
        return {"affected_items": copy.deepcopy(rows[off: off + lim]), "total_affected_items": len(rows),
                "total_failed_items": 0, "failed_items": []}


# ====================================================================================================== asset writes
from aspm.dojo import DojoError          # noqa: E402
from aspm.models import Manifest         # noqa: E402


def manifests() -> dict:
    """Enabled tools for the tests: nuclei (prod_url / preprod_url) and trivy (images)."""
    step = [{"name": "scan", "args": ["-u", "{{target}}"]}]
    mk = lambda name, profiles, cadence: Manifest(name=name, image="example/img:1.0", cadence=cadence, profiles=profiles)
    return {"nuclei": mk("nuclei", {"passive": {"applies_to": "prod_url", "env": "prod", "steps": step},
                                    "standard": {"applies_to": "preprod_url", "env": "preprod", "steps": step}}, "3d"),
            "trivy": mk("trivy", {"image": {"applies_to": "images", "env": "prod", "steps": step}}, "7d")}


def products() -> list[dict]:
    server = load("dojo_product.json")["results"][0]                                   # the REAL aspm-server product
    app = {"id": 7, "name": "billing-portal", "prod_type": 1, "business_criticality": "medium",
           "tags": ["kind:app", "scan:nuclei"],
           "description": "Billing portal.\n\n---aspm---\nprod_url: https://billing.example.org\n"
                          "repo: https://github.com/acme/billing\n---end---"}
    broken = {"id": 8, "name": "broken-one", "prod_type": 1, "business_criticality": "low",
              "tags": ["kind:app", "scan:nuclei"], "description": "Broken.\n\n---aspm---\nrepo: https://github.com/acme/b\n---end---"}
    zap = {"id": 9, "name": "zap-app", "prod_type": 1, "business_criticality": "high", "tags": ["kind:app", "scan:nuclei"],
           "description": "---aspm---\nprod_url: https://zap.example.org\nauthorization:\n  ref: DOC-1\n  expires: '2027-01-31'\n"
                          "zap:\n  exclude: [/logout]\n---end---"}
    return [server, app, broken, zap]


class FakeWriteDojo:
    """In-memory DefectDojo products with the client surface the write service uses."""

    def __init__(self, fail_write=None, vanish_type=False):
        self.prods = products()
        self.ptypes = {1: "Applications", 2: "Infrastructure"}
        self.writes: list[tuple[str, Any, dict]] = []
        self.fail_write, self.vanish_type = fail_write, vanish_type
        self.create_hook = None

    def products(self):
        return copy.deepcopy(self.prods)

    def product_type_names(self):
        return dict(self.ptypes)

    def product_type_id(self, name):
        if self.vanish_type:
            raise DojoError("product type missing: http://secret-host/leak")
        return {v: k for k, v in self.ptypes.items()}[name]

    def product_by_name(self, name):
        return next((copy.deepcopy(p) for p in self.prods if p["name"] == name), None)

    def create_product(self, payload):
        if self.fail_write:
            raise self.fail_write
        if self.create_hook:
            self.create_hook(self)
        self.writes.append(("POST", None, copy.deepcopy(payload)))
        p = {**copy.deepcopy(payload), "id": 100 + len(self.prods)}
        self.prods.append(p)
        return copy.deepcopy(p)

    def update_product(self, pid, body):
        if self.fail_write:
            raise self.fail_write
        self.writes.append(("PATCH", pid, copy.deepcopy(body)))
        p = next(x for x in self.prods if x["id"] == pid)
        p.update(copy.deepcopy(body))
        return copy.deepcopy(p)

    def get(self, path, **p):
        return {"count": 1, "results": []}


class Audit:
    def __init__(self, fail=False):
        self.calls: list[dict] = []
        self.fail = fail

    def __call__(self, action, resource_type, resource_id, outcome, metadata=None):
        if self.fail:
            raise RuntimeError("audit store down")
        self.calls.append(dict(action=action, resource_type=resource_type, resource_id=resource_id, outcome=outcome,
                               metadata=metadata))
