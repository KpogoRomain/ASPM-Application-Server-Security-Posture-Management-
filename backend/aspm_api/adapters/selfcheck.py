"""Self-check of the [VERIFY] assumptions against the LIVE DefectDojo and Dependency-Track.

    python -m aspm_api.adapters.selfcheck [--only dojo|dt|wazuh] [--config path/to/aspm.yml]

Run it from any folder with the same environment as the API (DOJO_TOKEN, DT_TOKEN, WAZUH_*, ...). It sends only read
requests with the read credentials (GET; for Wazuh also the indexer's `_search` POST and the manager's login POST) and prints one line per item: OK, MISMATCH, SKIPPED (no data to test with) or ERROR (could
not run the test: credential, network). It prints no finding, project or component data, no counts, no URLs and no
secrets: every message is a fixed text written in this file.

Exit code: 0 = nothing is wrong, 1 = at least one MISMATCH (send the output to the WP4 instance), 2 = a test could not
run (ERROR). A filter is tested by sending a value that cannot match: a server that knows the filter answers 0
results (or rejects the value); a server that ignores it answers the unfiltered total.
"""
from __future__ import annotations

import argparse
import sys
from dataclasses import dataclass
from typing import Any, Callable, Optional

from .interfaces import NotFound, UpstreamUnavailable

OK, MISMATCH, SKIPPED, ERROR = "OK", "MISMATCH", "SKIPPED", "ERROR"
FINDINGS = "/api/v2/findings/"
FINDING_KEYS = ("id", "test", "severity", "tags", "vulnerability_ids", "created", "title", "known_exploited",
                "duplicate", "false_p", "out_of_scope", "risk_accepted", "is_mitigated", "numerical_severity")
PRIORITY_TAGS = [f"prio:p{i}" for i in range(1, 6)]
NO_MATCH_TITLE = "zz-aspm-selfcheck-no-such-title-zz"


@dataclass(frozen=True)
class Result:
    name: str
    status: str
    note: str = ""


class Skip(Exception):
    def __init__(self, note: str):
        self.note = note


def _run(name: str, fn: Callable[[], Optional[str]]) -> Result:
    """Run one check. `fn` returns a note on success, raises AssertionError(note) for a mismatch and Skip(note)."""
    try:
        return Result(name, OK, fn() or "")
    except Skip as s:
        return Result(name, SKIPPED, s.note)
    except AssertionError as a:
        return Result(name, MISMATCH, str(a))
    except UpstreamUnavailable as e:
        return Result(name, ERROR, f"request failed ({e.reason})")
    except NotFound:
        return Result(name, MISMATCH, "endpoint not found")
    except Exception as e:                                           # never print the message: it may hold a URL
        return Result(name, ERROR, f"unexpected error ({type(e).__name__})")


# ------------------------------------------------------------------------------------------------ DefectDojo
def check_dojo(c: Any) -> list[Result]:
    def count(**p: Any) -> int:
        n = c.get(FINDINGS, limit=1, **p).get("count")
        if not isinstance(n, int):
            raise AssertionError("response has no numeric count")
        return n

    total_cache: list[int] = []

    def total() -> int:
        if not total_cache:
            total_cache.append(count())
        return total_cache[0]

    def needs_data() -> int:
        t = total()
        if t == 0:
            raise Skip("DefectDojo has no findings to test with")
        return t

    def recognised(param: str, impossible: Any) -> Callable[[], str]:
        def fn() -> str:
            t = needs_data()
            try:
                n = count(**{param: impossible})
            except UpstreamUnavailable as e:
                if e.reason == "error":                              # HTTP 400: the filter exists, the value is invalid
                    return "recognised (the impossible value was rejected)"
                raise
            if n == 0:
                return "recognised"
            if n == t:
                raise AssertionError("ignored by DefectDojo: the filter did not change the result")
            raise AssertionError("unexpected result for an impossible value")
        return fn

    def ordering(value: str) -> Callable[[], str]:
        def fn() -> str:
            try:
                c.get(FINDINGS, limit=1, o=value)
            except UpstreamUnavailable as e:
                if e.reason == "error":
                    raise AssertionError("ordering value rejected by DefectDojo") from None
                raise
            return "accepted"
        return fn

    def boolean_split(param: str) -> Callable[[], str]:
        def fn() -> str:
            t = needs_data()
            if count(**{param: "true"}) + count(**{param: "false"}) != t:
                raise AssertionError("true + false does not add up to the total")
            return "true and false add up to the total"
        return fn

    def not_tags() -> str:
        t = needs_data()
        tagged = sum(count(tags=tag) for tag in PRIORITY_TAGS)
        untagged = count(not_tags=",".join(PRIORITY_TAGS))
        if tagged + untagged != t:
            raise AssertionError("prio tag buckets do not add up to the total (not_tags ignored, or a finding has "
                                 "two prio tags): priority sorting will fail")
        return "buckets add up"

    def shapes() -> str:
        rows = c.get(FINDINGS, limit=1).get("results")
        if not rows:
            raise Skip("DefectDojo has no findings to test with")
        missing = [k for k in FINDING_KEYS if k not in rows[0]]
        if missing:
            raise AssertionError("finding lacks fields: " + ", ".join(missing))
        return "all expected fields present"

    def tests_and_engagements() -> str:
        t = c.get("/api/v2/tests/", limit=1).get("results") or []
        e = c.get("/api/v2/engagements/", limit=1).get("results") or []
        if not t or not e:
            raise Skip("no tests or engagements to inspect")
        bad = []
        if not isinstance(t[0].get("engagement"), int):
            bad.append("tests.engagement")
        if not isinstance(e[0].get("product"), int):
            bad.append("engagements.product")
        if not isinstance(e[0].get("name"), str):
            bad.append("engagements.name")
        if bad:
            raise AssertionError("unexpected shape: " + ", ".join(bad))
        return "tests carry engagement, engagements carry product and name"

    def comma_list() -> str:
        needs_data()
        engs = [e["id"] for e in (c.get("/api/v2/engagements/", limit=20).get("results") or []) if "id" in e]
        have = [(i, count(test__engagement=i)) for i in engs]
        have = [(i, n) for i, n in have if n > 0][:2]
        if len(have) < 2:
            raise Skip("fewer than two engagements with findings")
        both = count(test__engagement=",".join(str(i) for i, _ in have))
        if both != sum(n for _, n in have):
            raise AssertionError("a comma list of ids is not treated as 'any of'")
        return "comma list works as 'any of'"

    return [
        _run("findings list: expected fields", shapes),
        _run("tests and engagements: expected fields", tests_and_engagements),
        _run("filter test__engagement__product", recognised("test__engagement__product", 0)),
        _run("filter test__engagement", recognised("test__engagement", 0)),
        _run("filter test__engagement with a comma list", comma_list),
        _run("filter vulnerability_id", recognised("vulnerability_id", "CVE-0000-0000")),
        _run("filter title", recognised("title", NO_MATCH_TITLE)),
        _run("filter tags", recognised("tags", "prio:p9")),
        _run("filter not_tags (priority buckets)", not_tags),
        _run("filter known_exploited", boolean_split("known_exploited")),
        _run("status flags (duplicate)", boolean_split("duplicate")),
        _run("status flags (is_mitigated)", boolean_split("is_mitigated")),
        _run("ordering numerical_severity", ordering("numerical_severity")),
        _run("ordering epss_score", ordering("-epss_score")),
        _run("ordering created", ordering("-created")),
    ]


# ------------------------------------------------------------------------------------------------ Dependency-Track
def check_dt(c: Any) -> list[Result]:
    P = "/api/v1/project"

    def listing(path: str, **p: Any) -> tuple[list, Optional[int]]:
        body, headers = c.read(path, pageSize=1, pageNumber=1, **p)
        if not isinstance(body, list):
            raise AssertionError("response is not a list")
        raw = headers.get("X-Total-Count")
        return body, int(raw) if raw is not None and str(raw).isdigit() else None

    def pick_project() -> str:
        body, _ = c.read(P, pageSize=10, pageNumber=1, excludeInactive="true")
        if not isinstance(body, list) or not body:
            raise Skip("Dependency-Track has no projects")
        with_vulns = [p for p in body if isinstance(p.get("metrics"), dict) and p["metrics"].get("vulnerabilities")]
        return str((with_vulns or body)[0]["uuid"])

    def paging() -> str:
        _, total = listing(P)
        if total is None:
            raise AssertionError("no X-Total-Count header")
        return "pageSize + pageNumber work, total in X-Total-Count"

    def search() -> str:
        _, total = listing(P)
        if not total:
            raise Skip("Dependency-Track has no projects")
        _, none = listing(P, searchText=NO_MATCH_TITLE)
        if none != 0:
            raise AssertionError("searchText is ignored")
        return "recognised"

    def accepted(**p: Any) -> Callable[[], str]:
        def fn() -> str:
            listing(P, **p)
            return "accepted"
        return fn

    def project_shape() -> str:
        body, _ = listing(P)
        if not body:
            raise Skip("Dependency-Track has no projects")
        p = body[0]
        missing = [k for k in ("uuid", "name", "metrics") if k not in p]
        m = p.get("metrics") if isinstance(p.get("metrics"), dict) else {}
        missing += [f"metrics.{k}" for k in ("critical", "high", "medium", "low", "unassigned", "components")
                    if k not in m]
        if missing:
            raise AssertionError("project lacks fields: " + ", ".join(missing))
        return "uuid, name and metrics counters present"

    def components() -> str:
        uuid = pick_project()
        body, _ = listing(f"/api/v1/component/project/{uuid}", includeMetrics="true")
        if not body:
            raise Skip("the sampled project has no components")
        if not isinstance(body[0].get("metrics"), dict) or "vulnerabilities" not in body[0]["metrics"]:
            raise AssertionError("includeMetrics did not add metrics.vulnerabilities")
        return "includeMetrics adds metrics.vulnerabilities"

    def vulnerabilities() -> str:
        uuid = pick_project()
        body, _ = listing(f"/api/v1/vulnerability/project/{uuid}", suppressed="false")
        if not body:
            raise Skip("the sampled project has no vulnerabilities")
        v = body[0]
        missing = [k for k in ("uuid", "vulnId", "source", "severity", "components") if k not in v]
        if missing:
            raise AssertionError("vulnerability lacks fields: " + ", ".join(missing))
        if not isinstance(v["components"], list) or not v["components"] or "uuid" not in v["components"][0]:
            raise AssertionError("components[] is empty or has no uuid")
        return "uuid, vulnId, source, severity and components[] present"

    def findings() -> str:
        uuid = pick_project()
        body, _ = c.read(f"/api/v1/finding/project/{uuid}", suppressed="false")
        if not isinstance(body, list):
            raise AssertionError("response is not a list")
        if not body:
            raise Skip("the sampled project has no findings")
        f = body[0]
        try:
            f["component"]["uuid"], f["vulnerability"]["uuid"], f["analysis"]["state"]
        except (KeyError, TypeError):
            raise AssertionError("finding lacks component.uuid, vulnerability.uuid or analysis.state") from None
        return "analysis.state present (used for analysis_state)"

    return [
        _run("projects: pageSize + pageNumber and X-Total-Count", paging),
        _run("projects: searchText", search),
        _run("projects: excludeInactive", accepted(excludeInactive="true")),
        _run("projects: orderBy and sortOrder", accepted(orderBy="name", sortOrder="asc")),
        _run("projects: expected fields", project_shape),
        _run("components: includeMetrics", components),
        _run("vulnerabilities: expected fields", vulnerabilities),
        _run("findings: analysis state", findings),
    ]


# ------------------------------------------------------------------------------------------------ Wazuh
def check_wazuh(indexer: Any, manager: Any, index: str) -> list[Result]:
    """`indexer` / `manager` may be None (not configured): their checks are then skipped."""
    from aspm.pull import get_path

    from .wazuh_monitoring import ALL_VARIANTS, MAX_WINDOW, SORT, VARIANTS

    def search(body: dict) -> dict:
        return indexer.search(index, body)

    def total_of(body: dict) -> int:
        n = ((search({"size": 0, "track_total_hits": True, **body}).get("hits") or {}).get("total") or {}).get("value")
        if not isinstance(n, int):
            raise AssertionError("response has no numeric total")
        return n

    def first_doc() -> dict:
        hits = (search({"size": 1}).get("hits") or {}).get("hits") or []
        if not hits:
            raise Skip("the indexer has no vulnerability documents to test with")
        return hits[0].get("_source") or {}

    def reachable() -> str:
        total_of({})
        return "search works and returns a total"

    def fields() -> str:
        doc = first_doc()
        missing = [f for f in ("agent.id", "agent.name", "vulnerability.id", "vulnerability.severity",
                               "vulnerability.detected_at", "package.name") if get_path(doc, f) is None]
        if missing:
            raise AssertionError("document lacks fields: " + ", ".join(missing))
        return "agent, vulnerability and package fields present"

    def severities() -> str:
        total = total_of({})
        if total == 0:
            raise Skip("the indexer has no vulnerability documents to test with")
        try:
            buckets = ((search({"size": 0, "aggs": {"sev": {"terms": {"field": "vulnerability.severity", "size": 50}}}})
                        .get("aggregations") or {}).get("sev") or {}).get("buckets")
        except UpstreamUnavailable as e:
            if e.reason == "error":
                raise AssertionError("severity cannot be aggregated (not a keyword field?)") from None
            raise
        truth = {k: 0 for k in VARIANTS}
        for b in buckets or []:
            k = str(b.get("key", "")).lower()
            if k in truth and isinstance(b.get("doc_count"), int):
                truth[k] += b["doc_count"]
        for k in VARIANTS:
            n = total_of({"query": {"bool": {"filter": [{"terms": {"vulnerability.severity": VARIANTS[k]}}]}}})
            if n != truth[k]:
                raise AssertionError("a severity filter finds fewer documents than the aggregation shows "
                                     "(severity is not a keyword field, or has other spellings)")
        rest = total_of({"query": {"bool": {"must_not": [{"terms": {"vulnerability.severity": ALL_VARIANTS}}]}}})
        if sum(truth.values()) + rest != total:
            raise AssertionError("the four severities plus 'info' do not add up to the total")
        return "each severity filter agrees with the aggregation; info is the rest"

    def agent_filters() -> str:
        doc = first_doc()
        total = total_of({})
        for field, value in (("agent.id", get_path(doc, "agent.id")), ("agent.name", get_path(doc, "agent.name"))):
            if not value:
                raise Skip("the sampled document has no agent id or name")
            n = total_of({"query": {"term": {field: value}}})
            if not 0 < n <= total:
                raise AssertionError(f"term filter on {field} does not find the agent (field not a keyword?)")
        if total_of({"query": {"term": {"agent.id": "zz-no-such-agent"}}}) != 0:
            raise AssertionError("an impossible agent id still matches")
        return "term filters on agent.id and agent.name work"

    def sorting() -> str:
        search({"size": 1, "sort": SORT})
        return "sort on detected_at, agent.id and vulnerability.id accepted"

    def window() -> str:
        search({"from": MAX_WINDOW - 1, "size": 1})
        return f"result window of {MAX_WINDOW} accepted"

    def aggregation() -> str:
        b = ((search({"size": 0, "aggs": {"sev": {"terms": {"field": "vulnerability.severity", "size": 50}}}})
              .get("aggregations") or {}).get("sev") or {}).get("buckets")
        if not isinstance(b, list):
            raise AssertionError("no severity buckets returned")
        return "severity aggregation works"

    out: list[Result] = []
    if indexer is None:
        out.append(Result("Wazuh indexer checks", SKIPPED, "indexer is not configured"))
    else:
        out += [_run("indexer: search and total", reachable), _run("indexer: expected fields", fields),
                _run("indexer: severity filters", severities), _run("indexer: agent filters", agent_filters),
                _run("indexer: sorting", sorting), _run("indexer: result window", window),
                _run("indexer: severity aggregation", aggregation)]

    def agents_page(**p: Any) -> dict:
        d = manager.get("/agents", limit=1, q="id!=000", **p)
        if not isinstance(d.get("affected_items"), list) or not isinstance(d.get("total_affected_items"), int):
            raise AssertionError("response lacks affected_items or total_affected_items")
        return d

    def login_and_list() -> str:
        agents_page()
        return "login works and /agents answers with affected_items and a total"

    def agent_shape() -> str:
        items = agents_page(select="id,name,ip,status,os.name,os.version,lastKeepAlive")["affected_items"]
        if not items:
            raise Skip("the manager has no agents (besides itself)")
        a = items[0]
        missing = [k for k in ("id", "name", "status") if k not in a]
        if missing:
            raise AssertionError("agent lacks fields: " + ", ".join(missing))
        if str(a["id"]) == "000":
            raise AssertionError("q=id!=000 did not exclude the manager")
        return "id, name and status present; the manager is excluded"

    def agent_extras() -> str:
        items = agents_page(select="id,name,ip,status,os.name,os.version,lastKeepAlive")["affected_items"]
        if not items:
            raise Skip("the manager has no agents (besides itself)")
        a = items[0]
        if "lastKeepAlive" not in a or not isinstance(a.get("os", {}), dict):
            raise AssertionError("agent lacks lastKeepAlive or an os object (select ignored or other field names)")
        return "lastKeepAlive and os present"

    def filters() -> str:
        agents_page(status="active", sort="+name")
        agents_page(status="disconnected")
        return "status filter and sort=+name accepted"

    if manager is None:
        out.append(Result("Wazuh manager API checks", SKIPPED, "manager API is not configured (agents are unavailable)"))
    else:
        out += [_run("manager API: login and agent list", login_and_list), _run("manager API: agent fields", agent_shape),
                _run("manager API: os and last keep-alive", agent_extras), _run("manager API: status filter and sort", filters)]
    return out


# ------------------------------------------------------------------------------------------------ write credential
def check_write_credential(write_client: Any, same_as_read: bool) -> list[Result]:
    """The separate asset-write credential (ASPM_DOJO_WRITE_TOKEN). Nothing is written: only a read probe."""
    def configured() -> str:
        if write_client is None:
            raise Skip("ASPM_DOJO_WRITE_TOKEN is not set (asset writes are unavailable)")
        return "set"

    def separate() -> str:
        if write_client is None:
            raise Skip("ASPM_DOJO_WRITE_TOKEN is not set")
        if same_as_read:
            raise AssertionError("the write token is the same as the read token: create a separate Maintainer token")
        return "different from the read token"

    def accepted() -> str:
        if write_client is None:
            raise Skip("ASPM_DOJO_WRITE_TOKEN is not set")
        write_client.get("/api/v2/products/", limit=1)
        return "accepted by DefectDojo (read probe)"

    def role() -> str:
        raise Skip("cannot be tested without changing data: make one asset edit from the console after installing")

    return [_run("DefectDojo write credential: configured", configured),
            _run("DefectDojo write credential: separate from the read token", separate),
            _run("DefectDojo write credential: accepted", accepted),
            _run("DefectDojo write credential: may create and edit products", role)]


# ------------------------------------------------------------------------------------------------ command line
def format_line(r: Result) -> str:
    return f"[{r.status:<8}] {r.name}" + (f" - {r.note}" if r.note else "")


def exit_code(results: list[Result]) -> int:
    if any(r.status == MISMATCH for r in results):
        return 1
    return 2 if any(r.status == ERROR for r in results) else 0


def build_clients(settings: Any, secrets: Any) -> tuple[Any, Any, tuple, tuple, list[Result]]:
    """(dojo client or None, dt client or None, (indexer or None, manager or None, index),
    (write client or None, write token equals read token), results for what could not be built)."""
    from .config import load_dojo_read_config, load_dojo_write_config, load_dt_read_config, load_wazuh_read_config
    from .dojo_client import ReadDojoClient, WriteDojoClient
    from .dt_client import ReadDTrackClient
    from .wazuh_client import ReadWazuhIndexer, ReadWazuhManagerAPI
    problems: list[Result] = []
    d, t, w = (load_dojo_read_config(settings, secrets), load_dt_read_config(settings, secrets),
               load_wazuh_read_config(settings, secrets))
    wr = load_dojo_write_config(settings, secrets)
    write = WriteDojoClient(wr.url, wr.token, wr.verify_tls, wr.timeout) if wr.token else None
    same = bool(wr.token and d.token and wr.token == d.token)
    dojo = ReadDojoClient(d.url, d.token, d.verify_tls, d.timeout) if d.token else None
    if dojo is None:
        problems.append(Result("DefectDojo checks", ERROR, f"{d.token_env} is not set"))
    dt = ReadDTrackClient(t.url, t.key, t.verify_tls, t.timeout) if t.configured else None
    if dt is None:
        problems.append(Result("Dependency-Track checks", SKIPPED if not t.url else ERROR,
                               "dtrack is not configured" if not t.url else f"{t.key_env} is not set"))
    ix = ReadWazuhIndexer(w.indexer_url, w.indexer_user, w.indexer_pass, w.verify, w.timeout) if w.indexer_configured else None
    mgr = ReadWazuhManagerAPI(w.api_url, w.api_user, w.api_pass, w.verify, w.timeout) if w.api_configured else None
    return dojo, dt, (ix, mgr, w.index), (write, same), problems


def main(argv: Optional[list[str]] = None, out: Any = None) -> int:
    out = out or sys.stdout
    ap = argparse.ArgumentParser(prog="python -m aspm_api.adapters.selfcheck", description=__doc__.split("\n\n")[0])
    ap.add_argument("--only", choices=("dojo", "dt", "wazuh"))
    ap.add_argument("--config", help="path to aspm.yml (default: the orchestrator's search order)")
    args = ap.parse_args(argv)
    from aspm.config import Secrets, default_config_path, load_settings
    try:
        settings = load_settings(args.config or default_config_path())
    except FileNotFoundError:
        print("ERROR: config/aspm.yml was not found (use --config or set ASPM_CONFIG)", file=out)
        return 2
    secrets = Secrets(settings.secrets_file)
    dojo, dt, wazuh, write, results = build_clients(settings, secrets)
    if args.only == "dojo":
        results = [r for r in results if r.name.startswith("DefectDojo")]
    elif args.only == "dt":
        results = [r for r in results if r.name.startswith("Dependency")]
    elif args.only == "wazuh":
        results = []
    if dojo is not None and args.only in (None, "dojo"):
        results += check_dojo(dojo)
    if args.only in (None, "dojo"):
        results += check_write_credential(write[0], write[1])
    if dt is not None and args.only in (None, "dt"):
        results += check_dt(dt)
    if args.only in (None, "wazuh"):
        results += check_wazuh(wazuh[0], wazuh[1], wazuh[2]) if (wazuh[0] or wazuh[1]) else [
            Result("Wazuh checks", SKIPPED, "Wazuh is not configured")]
    print("ASPM adapter self-check (read-only requests; no data and no secrets are printed)", file=out)
    for r in results:
        print(format_line(r), file=out)
    n = {s: sum(1 for r in results if r.status == s) for s in (OK, MISMATCH, SKIPPED, ERROR)}
    print(f"\n{n[OK]} OK, {n[MISMATCH]} MISMATCH, {n[SKIPPED]} SKIPPED, {n[ERROR]} ERROR", file=out)
    return exit_code(results)


if __name__ == "__main__":
    sys.exit(main())
