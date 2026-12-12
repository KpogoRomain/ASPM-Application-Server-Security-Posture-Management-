// DEVELOPMENT AND TEST ONLY. Every record is invented. A test validates them against openapi.yaml.
import type { Asset, DashboardSummary, Finding, IntegrationHealth } from "../types/schemas";

const AT = "2026-12-05T08:00:00Z";

function asset(name: string, over: Partial<Asset> = {}): Asset {
  return {
    id: name, external_id: "1", name, type: "application", kind: "app", product_type: "Applications",
    criticality: "high", criticality_weight: 4, tags: ["scan:nuclei", "scan:trivy"],
    targets: { prod_url: "https://app.example.test", preprod_url: null, repo: null, repo_ref: "main", images: [], hosts: [], servers: [], wazuh_agents: [] },
    tool_options: {}, has_credential: false, status: "active", environments: ["production"],
    schedule: [{ tool: "nuclei", profile: "passive", environment: "production", target_field: "prod_url", every: "3d" }],
    authorization: null, errors: [], warnings: [], last_scan_at: AT, next_scan_at: "2026-12-08T08:00:00Z",
    source: "defectdojo", synced_at: AT, ...over,
  };
}

export const ASSETS: Asset[] = [
  asset("mock-billing", { external_id: "1", authorization: { ref: "MOCK-AUTH-1", expires: "2099-01-01" } }),
  asset("mock-intranet", { external_id: "2", criticality: "medium", criticality_weight: 3, authorization: { ref: "MOCK-AUTH-2", expires: "2020-01-01" } }),
  asset("mock-server", { external_id: "3", type: "server", kind: "server", product_type: "Servers", status: "paused", tags: ["scan:off"], next_scan_at: null, last_scan_at: null }),
  asset("mock-broken", { external_id: "4", status: "invalid", errors: ["mock: invalid target"], schedule: [], next_scan_at: null }),
];

function finding(n: number, over: Partial<Finding> = {}): Finding {
  return {
    id: `dojo-${n}`, external_id: String(n), source: "defectdojo", origin: "trivy", title: `Mock finding ${n}`,
    description: "Invented description.", severity: "high", original_severity: "medium", priority: "p2", status: "active",
    asset: { id: "mock-billing", name: "mock-billing" }, environment: "production",
    engagement: { id: "7", name: "trivy-prod" }, test_id: "31", component: "mock-lib 1.0", cve: ["CVE-2099-0001"],
    epss_score: 0.72, epss_percentile: 0.91, known_exploited: false, kev_date: null, first_seen: AT, last_seen: AT,
    remediation: null, source_url: `https://dojo.example.test/finding/${n}`, retrieved_at: AT, ...over,
  };
}

export const FINDINGS: Finding[] = [
  finding(101, { known_exploited: true, kev_date: "2026-11-01", priority: "p1", severity: "critical" }),
  finding(102, { origin: "dependency_track", engagement: { id: "8", name: "dependency-track-prod" } }),
  finding(103, { origin: "nuclei", engagement: { id: "9", name: "nuclei-prod" }, severity: "low", original_severity: null, priority: null, cve: [], component: null, epss_score: null, epss_percentile: null, environment: null, test_id: null, description: null, source_url: null }),
  finding(104, { asset: { id: "mock-intranet", name: "mock-intranet" }, status: "mitigated", severity: "medium" }),
];

export const INTEGRATIONS: IntegrationHealth[] = [
  { id: "defectdojo", status: "ok", detail: "Mock: reachable", checked_at: AT, latency_ms: 40 },
  { id: "dependency_track", status: "ok", detail: "Mock: reachable", checked_at: AT, latency_ms: 55 },
  { id: "docker", status: "unknown", detail: "Mock: no Docker access by design", checked_at: AT, latency_ms: null },
];

export const SUMMARY: DashboardSummary = {
  findings: {
    open_total: 3,
    by_priority: { p1: 1, p2: 1, p3: 0, p4: 0, p5: 0, unprioritized: 1 },
    by_severity: { critical: 1, high: 1, medium: 0, low: 1, info: 0 },
    known_exploited: 1,
  },
  assets: { total: 4, active: 2, paused: 1, invalid: 1 },
  scans_7d: { completed: 6, failed: 1, running: 0 },
  stale_coverage: 1,
  integrations: INTEGRATIONS,
};
