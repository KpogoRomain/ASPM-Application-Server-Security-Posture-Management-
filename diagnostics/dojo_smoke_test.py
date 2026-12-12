#!/usr/bin/env python3
"""
ASPM Phase 0 - DefectDojo smoke test.

Checks, on YOUR DefectDojo version:
  T1  API reachable + token valid
  T2  Scan type (parser) names we plan to use exist
  T3  Reimport on a NON-existing test: what happens? (informs fallback logic)
  T4  Import Trivy JSON creates findings
  T5  PATCH of EPSS/KEV fields + prio tag works (field by field)
  T6  Reimport keeps patched values, creates no duplicates
  T7  Reimport with a smaller report closes the finding that disappeared
  T8  Findings expose vulnerability_ids (needed by enrichment)

Usage:
  export DOJO_URL=http://localhost:8080      # no trailing slash
  export DOJO_TOKEN=<api v2 token>           # Dojo > user menu > API v2 key
  python3 dojo_smoke_test.py [--keep] [--insecure]

Creates a throw-away product "aspm-smoke-test" and deletes it at the end
(unless --keep). Writes phase0_report.json next to the script.
"""
import argparse, io, json, os, sys, time
try:
    import requests
except ImportError:
    sys.exit("pip install requests  (or: pip3 install --user requests)")

PRODUCT = "aspm-smoke-test"
PTYPE = "aspm-smoke-type"
ENG = "trivy-prod"
TEST_TITLE = "smoke/image:1"

SCAN_TYPES_WANTED = ["Trivy Scan", "Nuclei Scan", "ZAP Scan", "Wpscan",
                     "OpenVAS Parser", "Generic Findings Import"]

def trivy_report(cves):
    vulns = []
    for cve, sev, score in cves:
        vulns.append({
            "VulnerabilityID": cve, "PkgName": "libc6",
            "InstalledVersion": "2.36-9", "FixedVersion": "2.36-9+deb12u4",
            "Severity": sev, "Title": f"{cve} smoke test",
            "Description": f"Synthetic finding for {cve}",
            "PrimaryURL": f"https://nvd.nist.gov/vuln/detail/{cve}",
            "CVSS": {"nvd": {"V3Score": score}},
            "References": [f"https://nvd.nist.gov/vuln/detail/{cve}"],
        })
    return json.dumps({
        "SchemaVersion": 2, "ArtifactName": "smoke/image:1",
        "ArtifactType": "container_image",
        "Results": [{"Target": "smoke/image:1 (debian 12.2)",
                     "Class": "os-pkgs", "Type": "debian",
                     "Vulnerabilities": vulns}]}).encode()

REPORT_A = trivy_report([("CVE-2023-4911", "HIGH", 7.8),
                         ("CVE-2023-38545", "CRITICAL", 9.8)])
REPORT_B = trivy_report([("CVE-2023-4911", "HIGH", 7.8)])   # one fixed

results, S, BASE = [], requests.Session(), ""

def rec(tid, name, ok, detail=""):
    results.append({"id": tid, "name": name, "pass": bool(ok), "detail": detail})
    print(f"[{'PASS' if ok else 'FAIL'}] {tid} {name}" + (f"\n        {detail}" if detail else ""))

def api(method, path, **kw):
    r = S.request(method, BASE + path, timeout=120, **kw)
    return r

def jget(path, **params):
    r = api("GET", path, params=params)
    r.raise_for_status()
    return r.json()

def import_scan(endpoint, report, close_old=False):
    data = {"scan_type": "Trivy Scan", "product_name": PRODUCT,
            "product_type_name": PTYPE, "engagement_name": ENG,
            "test_title": TEST_TITLE, "auto_create_context": "true",
            "active": "true", "verified": "false",
            "close_old_findings": "true" if close_old else "false",
            "close_old_findings_product_scope": "false",
            "deduplication_on_engagement": "true"}
    files = {"file": ("trivy.json", io.BytesIO(report), "application/json")}
    return api("POST", endpoint, data=data, files=files)

def findings_of(test_id):
    return jget("/api/v2/findings/", test=test_id, limit=200)["results"]

def main():
    global BASE
    ap = argparse.ArgumentParser()
    ap.add_argument("--keep", action="store_true")
    ap.add_argument("--insecure", action="store_true")
    a = ap.parse_args()
    BASE = os.environ.get("DOJO_URL", "").rstrip("/")
    tok = os.environ.get("DOJO_TOKEN", "")
    if not BASE or not tok:
        sys.exit("Set DOJO_URL and DOJO_TOKEN")
    S.headers["Authorization"] = f"Token {tok}"
    if a.insecure:
        S.verify = False
        requests.packages.urllib3.disable_warnings()

    # T1
    try:
        me = jget("/api/v2/users/", limit=1)
        rec("T1", "API reachable, token valid", True, f"users visible: {me.get('count')}")
    except Exception as e:
        rec("T1", "API reachable, token valid", False, str(e)); return finish(a)

    # T2
    try:
        names = set()
        url = "/api/v2/test_types/"
        data = jget(url, limit=500)
        names |= {t["name"] for t in data["results"]}
        missing = [n for n in SCAN_TYPES_WANTED if n not in names]
        similar = {m: [n for n in names if m.split()[0].lower() in n.lower()]
                   for m in missing}
        rec("T2", "Planned scan_type names exist", not missing,
            "missing: " + json.dumps(missing) + " | closest: " + json.dumps(similar)
            if missing else "all found")
    except Exception as e:
        rec("T2", "Planned scan_type names exist", False, str(e))

    # T3 reimport into a context that does not exist yet
    test_id = None
    try:
        r = import_scan("/api/v2/reimport-scan/", REPORT_A, close_old=True)
        if r.status_code in (200, 201):
            test_id = r.json().get("test")
            rec("T3", "Reimport on non-existing test", True,
                f"HTTP {r.status_code}: Dojo auto-created context (test {test_id}); "
                "fallback to import-scan may not be needed on this version")
        else:
            rec("T3", "Reimport on non-existing test", True,
                f"HTTP {r.status_code} (expected on some versions): {r.text[:200]} "
                "-> keep the fallback to import-scan for first run")
    except Exception as e:
        rec("T3", "Reimport on non-existing test", False, str(e))

    # T4
    try:
        if test_id is None:
            r = import_scan("/api/v2/import-scan/", REPORT_A)
            r.raise_for_status()
            test_id = r.json().get("test")
        fs = findings_of(test_id)
        rec("T4", "Import creates findings", len(fs) == 2,
            f"test={test_id}, findings={len(fs)} (expected 2)")
    except Exception as e:
        rec("T4", "Import creates findings", False, str(e)); return finish(a)

    fs = findings_of(test_id)

    # T8 (cheap, do now)
    try:
        has = [bool(f.get("vulnerability_ids")) for f in fs]
        sample = [f.get("vulnerability_ids") for f in fs][:2]
        rec("T8", "Findings expose vulnerability_ids (CVEs)", all(has), f"sample: {sample}")
    except Exception as e:
        rec("T8", "vulnerability_ids", False, str(e))

    # T5 patch field by field
    target = next((f for f in fs if any(
        (v.get("vulnerability_id") if isinstance(v, dict) else v) == "CVE-2023-4911"
        for v in (f.get("vulnerability_ids") or []))), fs[0])
    fid = target["id"]
    attempts = [
        ("epss_score", {"epss_score": 0.9}),
        ("epss_percentile", {"epss_percentile": 0.99}),
        ("known_exploited", {"known_exploited": True}),
        ("kev_date", {"kev_date": "2023-10-05"}),
        ("ransomware_used", {"ransomware_used": True}),
        ("tags", {"tags": (target.get("tags") or []) + ["prio:p1"]}),
    ]
    ok_fields, bad_fields = [], {}
    for fname, body in attempts:
        r = api("PATCH", f"/api/v2/findings/{fid}/", json=body)
        if r.status_code in (200, 201):
            ok_fields.append(fname)
        else:
            bad_fields[fname] = f"HTTP {r.status_code}: {r.text[:150]}"
    after = jget(f"/api/v2/findings/{fid}/")
    persisted = {k: after.get(k) for k in
                 ["epss_score", "epss_percentile", "known_exploited",
                  "kev_date", "ransomware_used", "tags"]}
    rec("T5", "PATCH EPSS/KEV fields + prio tag", not bad_fields and
        after.get("epss_score") == 0.9,
        f"ok={ok_fields} failed={json.dumps(bad_fields)} stored={json.dumps(persisted)}")

    # T6 reimport same report
    try:
        before_ids = {f["id"] for f in findings_of(test_id)}
        r = import_scan("/api/v2/reimport-scan/", REPORT_A, close_old=True)
        r.raise_for_status()
        after_fs = findings_of(test_id)
        same = jget(f"/api/v2/findings/{fid}/")
        dups = [f["id"] for f in after_fs if f.get("duplicate")]
        new_ids = {f["id"] for f in after_fs} - before_ids
        kept = (same.get("epss_score") == 0.9 and same.get("known_exploited") is True
                and "prio:p1" in (same.get("tags") or []))
        rec("T6", "Reimport keeps patched values, no duplicates",
            kept and not dups and not new_ids,
            f"patched values kept={kept}, duplicates={dups}, new findings={sorted(new_ids)}, "
            f"stored epss={same.get('epss_score')} kev={same.get('known_exploited')} "
            f"tags={same.get('tags')}")
    except Exception as e:
        rec("T6", "Reimport keeps patched values", False, str(e))

    # T7 reimport smaller report -> the missing finding must close
    try:
        r = import_scan("/api/v2/reimport-scan/", REPORT_B, close_old=True)
        r.raise_for_status()
        time.sleep(2)
        all_fs = findings_of(test_id)
        closed = [f for f in all_fs if not f["active"] and f.get("is_mitigated")]
        still = [f for f in all_fs if f["active"]]
        rec("T7", "close_old_findings closes disappeared findings",
            len(closed) == 1 and len(still) == 1,
            f"active={len(still)} (expect 1), mitigated={len(closed)} (expect 1)")
    except Exception as e:
        rec("T7", "close_old_findings", False, str(e))

    finish(a)

def finish(a):
    if not a.keep:
        try:
            prods = jget("/api/v2/products/", name=PRODUCT)["results"]
            for p in prods:
                api("DELETE", f"/api/v2/products/{p['id']}/")
            pts = jget("/api/v2/product_types/", name=PTYPE)["results"]
            for pt in pts:
                api("DELETE", f"/api/v2/product_types/{pt['id']}/")
            print("cleanup: test product and type removed")
        except Exception as e:
            print("cleanup failed (delete manually):", e)
    out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "phase0_report.json")
    with open(out, "w") as fh:
        json.dump(results, fh, indent=2)
    p = sum(r["pass"] for r in results)
    print(f"\n{p}/{len(results)} passed. Report: {out}")
    print("Paste the FAIL lines (and T3/T5/T6 details) back to Claude.")

if __name__ == "__main__":
    main()
