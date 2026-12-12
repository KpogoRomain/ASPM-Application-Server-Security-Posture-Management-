// @vitest-environment node
import { describe, expect, it } from "vitest";
import {
  ASSET_FILTERS, AUDIT_FILTERS, DEPENDENCY_FILTERS, DEPENDENCY_VULNERABILITY_FILTERS, FINDING_FILTERS,
  MONITORING_VULNERABILITY_FILTERS, SCAN_FILTERS, SCHEDULE_FILTERS, USER_FILTERS,
} from "../lib/listQuery";
import { deref, operation, validate } from "../test/openapi";
import { mockClient } from "../test/mockFetch";
import { MOCK_CODE, type MockRequest, type MockResponse } from "./mockApi";

function check(request: MockRequest, response: MockResponse): string[] {
  const where = `${request.method} ${request.path} -> ${response.status}`;
  const op = operation(request.method, request.path);
  if (!op) return [`${where}: path not in contract`];
  const errors: string[] = [];
  const body = op.requestBody?.content["application/json"].schema;
  if (request.body !== undefined) errors.push(...(body ? validate(body, request.body, "request") : ["request body not in contract"]));
  const allowed = new Set((op.parameters ?? []).map((p: any) => deref(p).name));
  for (const key of request.query?.keys() ?? []) if (!allowed.has(key)) errors.push(`query ${key} not in contract`);
  const declared = deref(op.responses[String(response.status)]);
  // Cross-cutting answers (MFA_REQUIRED, FORBIDDEN, NOT_FOUND) use the common Error schema.
  if (response.status >= 400) errors.push(...validate({ $ref: "#/components/schemas/Error" }, response.body));
  else if (!declared) errors.push("status not in contract");
  else if (response.file !== undefined) {
    if (!declared.content?.[response.file.type]) errors.push(`file type ${response.file.type} not in contract`);
  }
  else if (response.sse !== undefined) {
    for (const block of response.sse.split("\n\n").filter(Boolean)) {
      const data = block.split("\n").find((l) => l.startsWith("data: "));
      errors.push(...(data ? validate({ $ref: "#/components/schemas/JobEvent" }, JSON.parse(data.slice(6))) : ["event without data"]));
    }
  }
  else if (declared.content) errors.push(...validate(declared.content["application/json"].schema, response.body));
  else if (response.body !== null) errors.push("body where none is allowed");
  return errors.map((e) => `${where}: ${e}`);
}

describe("mock server against contracts/openapi.yaml", () => {
  it("detects an invalid value", () => {
    expect(validate({ $ref: "#/components/schemas/StateData" }, { state: "nope", extra: 1 }).length).toBe(2);
  });

  it("only uses list filters the contract declares", () => {
    for (const [path, filters] of [
      ["/assets", ASSET_FILTERS], ["/findings", FINDING_FILTERS], ["/scans", SCAN_FILTERS], ["/dependencies/projects", DEPENDENCY_FILTERS],
      ["/dependencies/projects/x/vulnerabilities", DEPENDENCY_VULNERABILITY_FILTERS], ["/schedules", SCHEDULE_FILTERS],
      ["/monitoring/vulnerabilities", MONITORING_VULNERABILITY_FILTERS], ["/users", USER_FILTERS], ["/audit", AUDIT_FILTERS],
    ] as const) {
      const names = operation("GET", path).parameters.map((p: any) => deref(p).name);
      expect(filters.filter((f) => !names.includes(f))).toEqual([]);
    }
  });

  it("answers every mocked route with a valid response", async () => {
    const problems: string[] = [];
    let seen = 0;
    const observe = (q: MockRequest, r: MockResponse) => { seen += 1; problems.push(...check(q, r)); };
    const run = async (name: string, calls: [method: "GET" | "POST" | "PUT" | "PATCH" | "DELETE", path: string, body?: object][]) => {
      const api = mockClient(observe);
      await api.post("/auth/login", { username: name, password: "x" }).catch(() => undefined);
      for (const [method, path, body] of calls) await api.request(method, path, { body }).catch(() => undefined);
    };
    await run("admin", [
      ["GET", "/auth/me"], ["GET", "/system/info"], ["GET", "/dashboard/summary"], ["GET", "/assets"],
      ...["mock-billing", "mock-intranet", "mock-server", "mock-broken", "absent"].map((id) => ["GET", `/assets/${id}`] as ["GET", string]),
      ["GET", "/assets/mock-billing/findings"], ["GET", "/findings"], ["GET", "/findings/dojo-101"],
      ["GET", "/findings/dojo-102"], ["GET", "/findings/dojo-103"], ["GET", "/findings/dojo-104"], ["GET", "/findings/dojo-0"],
      ["POST", "/auth/logout"], ["GET", "/auth/me"], ["POST", "/setup/bootstrap", { username: "a", password: "b" }],
      ["POST", "/setup/bootstrap", { username: "a", password: "b" }],
    ]);
    await run("partial", [["GET", "/dashboard/summary"]]);
    await run("upstream", [["GET", "/assets"], ["GET", "/assets/mock-billing"]]);
    await run("operator", [
      ["GET", "/scans/tools"], ["GET", "/scans"], ["GET", "/assets/mock-billing/scans"],
      ...["run-1", "run-2", "req-3", "run-4", "run-9"].flatMap((id) => [["GET", `/scans/${id}`], ["GET", `/scans/${id}/logs`], ["GET", `/jobs/${id}/events`]] as [("GET"), string][]),
      ["GET", "/scans/run-1/logs?offset=120"], ["GET", "/scans/run-1/logs?offset=9999"],
      ["POST", "/scans", { asset_id: "mock-billing", scanner: "nuclei", profile: "passive" }],
      ["POST", "/scans", { asset_id: "mock-billing", scanner: "nuclei", profile: "passive" }], // CONFLICT
      ["POST", "/scans", { asset_id: "mock-billing", scanner: "nuclei", profile: "active", target: "https://elsewhere.test" }],
      ["POST", "/scans", { asset_id: "mock-billing", scanner: "zap", profile: "baseline" }],
      ["POST", "/scans", { asset_id: "mock-intranet", scanner: "zap", profile: "baseline" }],
      ["POST", "/scans", { asset_id: "mock-server", scanner: "nuclei", profile: "passive" }],
      ["POST", "/scans", { asset_id: "mock-broken", scanner: "nuclei", profile: "passive" }],
      ["POST", "/scans", { asset_id: "mock-billing", scanner: "nope", profile: "passive" }],
      ["POST", "/scans", { asset_id: "mock-billing", scanner: "nuclei", profile: "nope" }],
      ["POST", "/scans", { asset_id: "absent", scanner: "nuclei", profile: "passive" }],
    ]);
    await run("viewer", [
      ["POST", "/scans", { asset_id: "mock-billing", scanner: "nuclei", profile: "passive" }],
      ["GET", "/users"], ["POST", "/assets", { name: "x", kind: "app", criticality: "low" }], ["PATCH", "/settings", { mfa_required: false }],
      ["GET", "/audit"], ["GET", "/commands"], ["POST", "/assets/mock-billing/pause"], ["POST", "/reports", {}],
      ["GET", "/reports"], ["GET", "/reports/report-2026-q3-en/download"], ["GET", "/dependencies/projects"], ["GET", "/schedules"], ["GET", "/monitoring/summary"],
      ["GET", "/auth/sessions"], ["DELETE", "/auth/sessions/s-own-2"], ["GET", "/auth/sessions"],
    ]);
    const DEP = "00000000-0000-4000-8000-000000000001";
    await run("admin", [
      ["GET", "/dependencies/projects"], ["GET", "/dependencies/projects?q=billing&asset=mock-billing"],
      ["GET", `/dependencies/projects/${DEP}`], ["GET", "/dependencies/projects/00000000-0000-4000-8000-000000000002"], ["GET", "/dependencies/projects/absent"],
      ["GET", `/dependencies/projects/${DEP}/components`], ["GET", "/dependencies/projects/00000000-0000-4000-8000-000000000002/components"], ["GET", "/dependencies/projects/absent/components"],
      ["GET", `/dependencies/projects/${DEP}/vulnerabilities`], ["GET", `/dependencies/projects/${DEP}/vulnerabilities?severity=unassigned`],
      ["GET", `/dependencies/projects/${DEP}/vulnerabilities?severity=bogus`], ["GET", "/dependencies/projects/absent/vulnerabilities"],
      ["GET", "/schedules"], ["GET", "/schedules?decision=run&asset=mock-billing&tool=trivy"], ["GET", "/schedules?decision=bogus"], ["GET", "/schedules/due"],
      ["PATCH", "/schedules/mock-billing/nuclei", { every: "12h" }], ["PATCH", "/schedules/mock-billing/nuclei", { every: null }],
      ["PATCH", "/schedules/mock-billing/nuclei", { every: "soon" }], ["PATCH", "/schedules/absent/nuclei", { every: "1d" }],
      ["GET", "/monitoring/summary"], ["GET", "/monitoring/agents"], ["GET", "/monitoring/vulnerabilities"],
      ["GET", "/monitoring/vulnerabilities?severity=high&agent=001"], ["GET", "/monitoring/vulnerabilities?severity=bogus"],
      ["GET", "/reports"], ["GET", "/reports/report-2026-q3-en"], ["GET", "/reports/absent"],
      ["GET", "/reports/report-2026-q3-en/download"], ["GET", "/reports/report-sample-fr/download"], ["GET", "/reports/absent/download"],
      ["POST", "/reports", { period: "month", lang: "both", as_of: "2026-12-01", sample: true, html_only: true }],
      ["POST", "/reports", {}], // CONFLICT: the first one is still open
      ["GET", "/commands/runs/cmd-1"], ["GET", "/commands/runs/cmd-1"], ["GET", "/commands/runs/cmd-1"], ["GET", "/reports"], ["GET", "/commands/runs/absent"],
            ["GET", "/commands"], ["GET", "/commands/doctor"], ["GET", "/commands/absent"],
      ["POST", "/commands/doctor/execute", {}], ["POST", "/commands/export-findings/execute", { parameters: { since_days: 7, format: "csv", dry_run: true } }],
      ["POST", "/commands/export-findings/execute", { parameters: { since_days: 7 } }], // CONFLICT: single flight
      ["POST", "/commands/export-findings/execute", { parameters: {} }], 
      ["POST", "/commands/export-findings/execute", { parameters: { since_days: 7, format: "xml" } }], ["POST", "/commands/export-findings/execute", { parameters: { x: 1 } }],
      ["POST", "/commands/absent/execute", {}], ["POST", "/commands/enrich.run/execute", {}], ["POST", "/commands/feeds.refresh/execute", {}], // 501 FEATURE_DISABLED
      ["GET", "/users"], ["GET", "/users?active=true&role=viewer&q=analyst&sort=username"], ["GET", "/users/mock-user-admin"], ["GET", "/users/absent"],
      ["POST", "/users", { username: "new1", display_name: "New One", initial_password: "a-long-initial-password", roles: ["viewer"] }],
      ["POST", "/users", { username: "new1", display_name: "New One", initial_password: "a-long-initial-password", roles: [] }], // CONFLICT
      ["POST", "/users", { username: "new2", display_name: "x", initial_password: "short", roles: [] }],
      ["POST", "/users", { username: "new3", display_name: "x", initial_password: "a-long-initial-password", roles: ["ghost"] }],
            ["PATCH", "/users/u-analyst", { display_name: "Renamed", roles: ["operator"] }], ["PATCH", "/users/u-analyst", { roles: ["ghost"] }],
      ["PATCH", "/users/absent", {}],
      ["GET", "/users/u-analyst/sessions"], ["DELETE", "/users/u-analyst/sessions/s-a1"], ["DELETE", "/users/u-analyst/sessions/s-a1"], ["GET", "/users/absent/sessions"],
      ["POST", "/users/u-analyst/mfa/reset"], ["POST", "/users/absent/mfa/reset"], ["POST", "/users/u-analyst/disable"], ["POST", "/users/absent/disable"],
      ["GET", "/roles"], ["GET", "/permissions"],
      ["POST", "/roles", { name: "auditor", description: "Reads the audit log", permissions: ["audit.read"] }],
      ["POST", "/roles", { name: "auditor", permissions: [] }], // CONFLICT
      ["POST", "/roles", { name: "bad", permissions: ["findings.triage"] }], ["POST", "/roles", { name: "bad", permissions: ["no.such"] }], 
      ["PATCH", "/roles/role-viewer", { name: "viewer", permissions: ["dashboard.read"] }], ["PATCH", "/roles/role-viewer", { name: "renamed", permissions: [] }], ["PATCH", "/roles/absent", { name: "x", permissions: [] }],
      ["GET", "/settings"], ["PATCH", "/settings", { mfa_required: false, lockout_minutes: 20, audit_retention_days: 400 }], ["PATCH", "/settings", { audit_retention_days: 90 }], ["PATCH", "/settings", { lockout_minutes: 0 }], 
      ["GET", "/audit"], ["GET", "/audit?outcome=denied&sort=occurred_at"], ["GET", "/audit?outcome=nope"], ["GET", "/audit?from=2026-12-05T07:05:00Z&to=2026-12-06T00:00:00Z&actor_id=x&action=y&resource_type=z"], ["GET", "/audit?from=yesterday"],
      ["GET", "/integrations"], ["POST", "/integrations/wazuh/check"], ["POST", "/integrations/absent/check"],
      ["GET", "/auth/sessions"], ["DELETE", "/auth/sessions/s-own-2"], ["DELETE", "/auth/sessions/s-own-1"], ["DELETE", "/auth/sessions/absent"],
      ["POST", "/assets", { name: "fresh", kind: "server", criticality: "very high", hosts: ["h1"], scans: ["trivy"], wazuh_agent: "001" }],
      ["POST", "/assets", { name: "fresh", kind: "app", criticality: "low" }], // CONFLICT
            ["POST", "/assets", { name: " ", kind: "app", criticality: "low" }],
      ["PATCH", "/assets/mock-billing", { criticality: "low", prod_url: "https://new.example.test", add_images: ["i:1"], remove_hosts: [], wazuh_agent: "002" }],
      ["PATCH", "/assets/mock-billing", { criticality: "enormous" }], ["PATCH", "/assets/mock-billing", { prod_url: "" }], ["PATCH", "/assets/absent", {}],
      ["POST", "/assets/mock-billing/pause"], ["POST", "/assets/mock-billing/resume"], ["POST", "/assets/absent/pause"], ["POST", "/assets/absent/resume"],
      ["PUT", "/assets/mock-billing/scans", { add: ["zap"], remove: ["trivy"] }], ["PUT", "/assets/mock-billing/scans", { add: ["nosuchtool"] }], ["PUT", "/assets/absent/scans", {}],
      ["POST", "/assets/sync"], ["GET", "/assets"],
    ]);
    await run("operator", [["POST", "/commands/export-findings/execute", { parameters: { since_days: 1 } }], ["POST", "/commands/doctor/execute", {}], ["GET", "/reports/report-2026-q3-en/download"]]);
    await run("partial", [["GET", "/monitoring/summary"]]);
    await run("upstream", [["GET", "/dependencies/projects"], ["GET", "/monitoring/agents"], ["GET", "/schedules"], ["GET", "/schedules/due"], ["GET", "/dependencies/projects/x"]]);
    await run("mfa", [["GET", "/auth/me"], ["GET", "/assets"], ["POST", "/auth/mfa/verify", { code: "000000" }], ["POST", "/auth/mfa/verify", { code: MOCK_CODE }]]);
    await run("mfa", [["POST", "/auth/mfa/verify", { recovery_code: "MOCK" }]]);
    await run("enroll", [["POST", "/auth/mfa/enroll/start"], ["POST", "/auth/mfa/enroll/confirm", { code: MOCK_CODE }]]);
    await run("expired", [["POST", "/auth/password/change", { current_password: "a", new_password: "b" }]]);
    await run("nobody", []);
    expect(problems).toEqual([]);
    expect(seen > 200).toBe(true);
  });
});
