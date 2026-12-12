#!/usr/bin/env python3
"""
ASPM phase 6d - Wazuh indexer probe. READ-ONLY: it only performs GET and _search requests.

Shows what your Wazuh really contains, so the Wazuh -> DefectDojo pull can be written against
real field names: Wazuh version, indices, the vulnerability index, the agent names, severities
and one sample document.

Usage (on VM-1):
  export WAZUH_INDEXER_URL=https://<wazuh-vm>:9200     # the Wazuh INDEXER (not the dashboard)
  export WAZUH_USER=aspm_read                           # a read-only indexer user
  read -rs WAZUH_PASS; export WAZUH_PASS                # typed silently; never paste it anywhere
  python3 diagnostics/wazuh_probe.py --insecure [--assets data/assets.json]

--insecure : skip TLS verification (Wazuh indexers use a self-signed certificate by default).
The credentials are never printed or written to the report.
"""
import argparse, json, os, sys
from pathlib import Path

try:
    import requests
except ImportError:
    sys.exit("pip install requests")


def flatten(obj, prefix=""):
    out = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            out += flatten(v, f"{prefix}{k}.")
    else:
        out.append(prefix.rstrip("."))
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--insecure", action="store_true")
    ap.add_argument("--index", default="wazuh-states-vulnerabilities-*")
    ap.add_argument("--assets", help="data/assets.json: compare asset wazuh_agent names with Wazuh")
    ap.add_argument("--out", default=str(Path(__file__).with_name("wazuh_probe_report.json")))
    a = ap.parse_args(argv)

    url = os.environ.get("WAZUH_INDEXER_URL", "").rstrip("/")
    user, pw = os.environ.get("WAZUH_USER", ""), os.environ.get("WAZUH_PASS", "")
    if not (url and user and pw):
        print("Set WAZUH_INDEXER_URL, WAZUH_USER and WAZUH_PASS (see the header of this script).")
        return 2
    s = requests.Session()
    s.auth = (user, pw)
    s.verify = not a.insecure
    if a.insecure:
        requests.packages.urllib3.disable_warnings()
    report: dict = {}

    def call(method, path, **kw):
        try:
            r = s.request(method, url + path, timeout=60, **kw)
        except requests.RequestException as e:
            return None, f"cannot connect: {type(e).__name__}: {str(e)[:200]}"
        try:
            body = r.json()
        except ValueError:
            body = r.text[:300]
        return r.status_code, body

    # 1. who are we talking to
    st, body = call("GET", "/")
    if st == 200:
        report["version"] = (body.get("version") or {}).get("number")
        report["cluster"] = body.get("cluster_name")
        print(f"[OK] indexer reachable: version {report['version']}, cluster {report['cluster']}")
    elif st == 403:
        # A least-privilege user (index read access only) is NOT allowed to read the cluster root
        # (cluster:monitor/main). That is fine: ASPM only has to SEARCH the vulnerability index.
        report["version"] = None
        print("[WARN] this user may not read the cluster root (cluster:monitor/main): version unknown. "
              "That is fine for ASPM (least privilege); continuing with the index checks.")
    else:
        print(f"[FAIL] indexer root -> {st}: {body}")
        return 1

    # 2. indices
    st, body = call("GET", "/_cat/indices/wazuh-*", params={"format": "json", "h": "index,docs.count,store.size"})
    if st == 200:
        report["indices"] = sorted(((i["index"], i["docs.count"]) for i in body))
        vuln = [i for i in report["indices"] if "vulnerabilit" in i[0]]
        print(f"[OK] {len(report['indices'])} wazuh indices; vulnerability indices: {vuln or 'NONE'}")
    else:
        print(f"[WARN] cannot list indices ({st}): the user may lack permission; continuing")

    # 3. vulnerability documents
    st, body = call("POST", f"/{a.index}/_search", json={"size": 1, "track_total_hits": True})
    if st != 200:
        print(f"[FAIL] search on {a.index} -> {st}: {str(body)[:300]}")
        print("       Wazuh older than 4.8 keeps vulnerabilities in wazuh-alerts-*; tell Claude the result.")
        report["vulnerability_search_status"] = st
        Path(a.out).write_text(json.dumps(report, indent=2))
        return 1
    total = (body.get("hits", {}).get("total") or {}).get("value")
    report["vulnerability_documents"] = total
    if total == 0:
        print(f"[WARN] {a.index}: 0 documents. A wildcard search that matches nothing (or only indices this "
              f"user may not read) answers 'OK, 0 results', so this is NOT yet a clean bill of health. Causes:")
        print("       1. Wazuh older than 4.8: vulnerabilities live in the alerts index (checked below).")
        print("       2. Vulnerability Detection is disabled, or no agent has reported its packages yet.")
        print("       3. The index exists, but the role of this user does not cover its name.")
        print("       Next: ask a Wazuh admin to run in Dev Tools:  GET _cat/indices/wazuh-states-*?v")
        # older layout: vulnerability-detector alerts
        st2, b2 = call("POST", "/wazuh-alerts-*/_search", json={
            "size": 1, "track_total_hits": True,
            "query": {"term": {"rule.groups": "vulnerability-detector"}}})
        if st2 == 200:
            n = (b2.get("hits", {}).get("total") or {}).get("value")
            report["alerts_vulnerability_detector"] = n
            print(f"[INFO] wazuh-alerts-* documents in group vulnerability-detector: {n}")
            if n:
                print("       -> this Wazuh stores vulnerabilities as ALERTS (pre-4.8 layout). Tell Claude.")
                print(json.dumps(b2["hits"]["hits"][0]["_source"], indent=2))
        else:
            print(f"[INFO] alerts index check -> {st2} (no permission or not present)")
    else:
        print(f"[OK] {a.index}: {total} documents")
    hits = body.get("hits", {}).get("hits", [])
    if hits:
        src = hits[0]["_source"]
        report["sample_index"] = hits[0]["_index"]
        report["sample_fields"] = sorted(flatten(src))
        report["sample_document"] = src
        print("\n--- fields of one document ---")
        print("\n".join("  " + f for f in report["sample_fields"]))
        print("\n--- that document (copy this block back to Claude; it holds no credentials) ---")
        print(json.dumps(src, indent=2))

    # 4. agents and severities
    for agent_field in ("agent.name", "agent.name.keyword"):
        st, body = call("POST", f"/{a.index}/_search", json={"size": 0, "aggs": {
            "agents": {"terms": {"field": agent_field, "size": 200}},
            "severity": {"terms": {"field": "vulnerability.severity", "size": 10}}}})
        if st == 200:
            agents = {b["key"]: b["doc_count"] for b in body["aggregations"]["agents"]["buckets"]}
            sev = {b["key"]: b["doc_count"] for b in body["aggregations"]["severity"]["buckets"]}
            report["agents"], report["severity"], report["agent_field"] = agents, sev, agent_field
            print(f"\n--- agents (field {agent_field}) ---")
            for k, v in agents.items():
                print(f"  {k}: {v} vulnerability documents")
            print(f"--- severities: {sev}")
            break
    else:
        print(f"[WARN] could not aggregate agents/severities ({st}): {str(body)[:200]}")

    # 5. compare with the asset list
    if a.assets and report.get("agents") is not None:
        try:
            assets = json.loads(Path(a.assets).read_text())["assets"]
        except (OSError, ValueError, KeyError) as e:
            print(f"[WARN] cannot read {a.assets}: {e}")
        else:
            print("\n--- asset wazuh_agent names vs Wazuh ---")
            for asset in assets:
                for name in (asset.get("targets") or {}).get("wazuh_agents") or []:
                    ok = name in report["agents"]
                    print(f"  {'FOUND  ' if ok else 'MISSING'} {asset['name']}: wazuh_agent '{name}'"
                          + ("" if ok else "  (must equal an agent name above)"))

    Path(a.out).write_text(json.dumps(report, indent=2))
    print(f"\nreport written: {a.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
