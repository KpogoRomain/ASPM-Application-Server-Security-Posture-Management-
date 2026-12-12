Recorded samples from the owner's systems (2026-12-06/07): dojo_findings, dojo_finding_enriched, dojo_product,
dojo_engagements, dt_project_trimmed, dt_metrics, dt_vulns_trimmed (6 objects; GHSA-qwph-... appears twice, as on the
real page), wazuh_vulns.
They contain internal IPs and a host name: tests folder only, never copied to logs, docs or responses.
SYNTHETIC: the Wazuh documents other than the two real ones in wazuh_vulns.json and every Wazuh agent (the manager API
was never sampled) are built in fakes.py [VERIFY]; dojo_tests.json (no real /tests/ sample yet) [VERIFY]; Dojo findings 100-105 and engagements 3-5, the DT
components, the DT findings (analysis state), two extra DT projects and the extra DT vulnerability cases are built in
fakes.py because the owner's component sample did not arrive and the analysis endpoint was never sampled [VERIFY].

Step D: the asset-write tests use the REAL aspm-server product (dojo_product.json) plus SYNTHETIC products billing-portal,
broken-one and zap-app, and two synthetic tool manifests, all built in fakes.py. No test touches the network.
