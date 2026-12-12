"""Built-in sample data so the report layout, palette and both languages can be previewed
without any real finding (`aspm report generate --sample`) and used by the tests. Deterministic."""
from __future__ import annotations

import random
from datetime import date, datetime, timedelta, timezone

TITLES = [
    "Outdated web server software", "Missing security headers", "Weak TLS configuration",
    "SQL injection in search form", "Cross-site scripting in comment field",
    "Vulnerable JavaScript library", "Exposed admin interface", "Default credentials accepted",
    "Information disclosure in error pages", "Outdated WordPress plugin",
    "Open redirect on login page", "Directory listing enabled", "Insecure cookie settings",
    "Vulnerable operating-system package", "Sensitive file reachable from the internet",
]
SEV_TAG = {"Critical": "prio:p1", "High": "prio:p2", "Medium": "prio:p3", "Low": "prio:p4",
           "Info": "prio:p5"}


def sample_inputs(as_of: date, now: datetime | None = None) -> dict:
    """Keyword arguments for report_metrics.build_report (minus as_of/now/period)."""
    now = now or datetime.combine(as_of, datetime.min.time(), tzinfo=timezone.utc)
    rnd = random.Random(42)
    assets = {"corporate-website": ("Very High", 5, "web"), "student-portal": ("High", 4, "web"),
              "api-gateway": ("High", 4, "api"), "blog": ("Low", 2, "wordpress"),
              "mail-server": ("Medium", 3, "server")}
    findings = []
    for i in range(1, 91):
        asset = rnd.choice(list(assets))
        sev = rnd.choices(["Critical", "High", "Medium", "Low", "Info"], [4, 18, 38, 28, 12])[0]
        disc = as_of - timedelta(days=rnd.randint(2, 270))
        f = {"id": i, "title": rnd.choice(TITLES), "severity": sev, "tags": [SEV_TAG[sev]],
             "date": disc.isoformat(), "active": True, "duplicate": False, "false_p": False,
             "out_of_scope": False, "is_mitigated": False, "mitigated": None,
             "known_exploited": False, "asset": asset}
        r = rnd.random()
        if r < 0.45:                                           # fixed
            fixed = disc + timedelta(days=rnd.randint(2, {"Critical": 20, "High": 45}.get(sev, 120)))
            if fixed <= as_of:
                f.update(active=False, is_mitigated=True, mitigated=f"{fixed.isoformat()}T09:00:00Z")
        elif r < 0.50:
            f["false_p"] = True
        elif r < 0.53:
            f["duplicate"] = True
        findings.append(f)
    for f in findings[:]:                                      # a few actively exploited ones
        if f["severity"] == "Critical" and f["active"] and not f["is_mitigated"]:
            f["known_exploited"] = True
            break
    info = {n: {"criticality": c, "weight": w, "kind": k} for n, (c, w, k) in assets.items()}
    tools = [("nuclei", 3), ("trivy", 7), ("zap", 14)]
    jobs = []
    for n in assets:
        for tool, every in tools:
            if tool == "zap" and n in ("mail-server", "blog"):
                continue
            age = rnd.choice([1, 2, 3, 5, 9, 30]) if (n, tool) != ("blog", "trivy") else 40
            jobs.append({"asset": n, "tool": tool, "target": f"{n}-target", "every_days": every,
                         "last_success": None if (n, tool) == ("mail-server", "trivy")
                         else now - timedelta(days=age)})
    last_scan = {n: (now - timedelta(days=rnd.randint(1, 6))).date() for n in assets}
    return dict(findings=findings, assets_info=info, jobs=jobs, last_scan=last_scan,
                failed_runs=[{"asset": "api-gateway", "tool": "zap", "n": 2,
                              "last": as_of - timedelta(days=12)}],
                dt={"projects": 9, "vulnerable_projects": 3, "components": 412,
                    "vulnerable_components": 17, "vulnerabilities": 41, "critical": 1, "high": 9,
                    "medium": 22, "low": 9,
                    "top": [{"name": "log4j-core", "version": "2.14.1", "project": "api-gateway 1.0",
                             "critical": 1, "high": 3, "medium": 1, "low": 0, "total": 5},
                            {"name": "lodash", "version": "4.17.15", "project": "student-portal 2.3",
                             "critical": 0, "high": 2, "medium": 2, "low": 0, "total": 4},
                            {"name": "openssl", "version": "3.0.2", "project": "corporate-website 1.8",
                             "critical": 0, "high": 1, "medium": 3, "low": 1, "total": 5}]},
                wazuh=None,
                freshness={"dojo": now, "enrichment": now - timedelta(hours=3),
                           "feeds": {"epss": now - timedelta(hours=9), "kev": now - timedelta(hours=9)}})
