// @vitest-environment node
import { describe, expect, it } from "vitest";
import { ASSETS } from "../mocks/data";
import { cadenceProblem, commandUnavailable, detailLines, diffTools, toolsOf, toSettingsUpdate, isEmpty, lines, reportDownloadPath, toAssetCreate, toAssetUpdate, toParameters, type AssetEditForm, type AssetForm } from "./forms";
import { ApiError } from "../api/errors";
import type { CommandDefinition } from "../types/schemas";

const asset = ASSETS[0]!;
const same = (over: Partial<AssetEditForm> = {}): AssetEditForm => ({
  prod_url: asset.targets.prod_url ?? "", preprod_url: "", repo: "", repo_ref: asset.targets.repo_ref, wazuh_agent: "", criticality: asset.criticality,
  add_images: "", remove_images: "", add_hosts: "", remove_hosts: "", add_servers: "", remove_servers: "", ...over,
});

describe("asset forms", () => {
  it("reads one value per line without blanks or repeats", () => {
    expect(lines(" a \r\n\r\nb\na\n")).toEqual(["a", "b"]);
  });
  it("sends only the fields that have a value when creating", () => {
    const form: AssetForm = { name: " api ", kind: "app", criticality: "low", prod_url: "", preprod_url: " https://p.test ", repo: "", repo_ref: "", images: "i1\n\ni2", hosts: "", servers: "", wazuh_agent: "", scans: "" };
    expect(toAssetCreate(form)).toEqual({ name: "api", kind: "app", criticality: "low", preprod_url: "https://p.test", images: ["i1", "i2"] });
  });
  it("sends only what changed when editing, and nothing when nothing changed", () => {
    expect(isEmpty(toAssetUpdate(asset, same()))).toBe(true);
    expect(toAssetUpdate(asset, same({ prod_url: "https://new.test", criticality: "low", add_hosts: "h1", remove_images: "i1" })))
      .toEqual({ prod_url: "https://new.test", criticality: "low", add_hosts: ["h1"], remove_images: ["i1"] });
  });
  it("never sends an empty string as a value", () => {
    expect(toAssetUpdate(asset, same({ prod_url: "  " }))).toEqual({});
  });
});

describe("cadence", () => {
  it("accepts a number and a unit and rejects anything else", () => {
    for (const ok of ["30m", "12h", "7d", " 1d "]) expect(cadenceProblem(ok) === null).toBe(true);
    for (const bad of ["", "h", "0h", "-1d", "1.5d", "12 hours", "d7"]) expect(cadenceProblem(bad) === null).toBe(false);
  });
});

describe("command parameters", () => {
  const def: CommandDefinition = {
    id: "x", description: "", permission: "commands.read", timeout_seconds: 5, single_flight: false, available: true, unavailable_reason: null,
    parameters: [
      { name: "days", type: "integer", required: true, description: "" },
      { name: "format", type: "enum", required: false, description: "", values: ["csv", "json"] },
      { name: "dry", type: "boolean", required: false, description: "" },
      { name: "note", type: "string", required: false, description: "" },
    ],
  };
  it("types the values and leaves out empty optional ones", () => {
    expect(toParameters(def, { days: "7", format: "", dry: true, note: " hi " })).toEqual({ parameters: { days: 7, dry: true, note: "hi" }, problems: {} });
    expect(toParameters(def, { days: "7", dry: false }).parameters).toEqual({ days: 7 });
  });
  it("names the problems before anything is sent", () => {
    expect(toParameters(def, { format: "xml" }).problems).toEqual({ days: "Required.", format: "Choose one of the listed values." });
    expect(toParameters(def, { days: "7.5" }).problems.days).toBe("Enter a whole number.");
  });
});

describe("settings and reports", () => {
  const current = { session_idle_minutes: 30, session_absolute_hours: 12, mfa_required: true, password_min_length: 12, lockout_threshold: 5, lockout_minutes: 15, audit_retention_days: 365 };
  const text = { session_idle_minutes: "30", session_absolute_hours: "12", password_min_length: "12", lockout_threshold: "5", lockout_minutes: "15", audit_retention_days: "365" };
  it("sends only changed settings and checks each number", () => {
    expect(toSettingsUpdate(current, text, true).body).toEqual({});
    expect(toSettingsUpdate(current, { ...text, lockout_minutes: "20" }, false).body).toEqual({ lockout_minutes: 20, mfa_required: false });
    expect(Object.keys(toSettingsUpdate(current, { ...text, lockout_minutes: "0", lockout_threshold: "x" }, true).problems)).toEqual(["lockout_threshold", "lockout_minutes"]);
    expect(toSettingsUpdate(current, { ...text, audit_retention_days: "400" }, true).body).toEqual({ audit_retention_days: 400 });
    for (const bad of ["89", "3651", "", "1e3"]) expect(toSettingsUpdate(current, { ...text, audit_retention_days: bad }, true).problems.audit_retention_days).toBe("Enter a whole number from 90 to 3650.");
  });
  it("sends tool names, never tags, when scanners change", () => {
    expect(toolsOf(["scan:nuclei", "scan:off", "other", "scan:trivy"])).toEqual(["nuclei", "trivy"]);
    expect(diffTools(["nuclei", "trivy"], ["trivy", "zap"])).toEqual({ add: ["zap"], remove: ["nuclei"] });
    expect(diffTools(["nuclei"], ["nuclei"])).toEqual({});
  });
  it("downloads a report by id only", () => {
    expect(reportDownloadPath("/api/v1", "a/b c")).toBe("/api/v1/reports/a%2Fb%20c/download");
  });
  it("shows the fields a rejected request named, and nothing for other errors", () => {
    const rejected = new ApiError({ code: "VALIDATION_ERROR", message: "m", status: 422, details: [{ field: "name", message: "required" }, { other: 1 }] });
    expect(detailLines(rejected)).toEqual(["name: required"]);
    expect(detailLines(new ApiError({ code: "CONFLICT", message: "m", status: 409, details: [{ message: "x" }] }))).toEqual([]);
  });
});

describe("commandUnavailable", () => {
  const def = { available: true, unavailable_reason: null };
  it("uses the list's reason when the command is not available", () => {
    expect(commandUnavailable({ available: false, unavailable_reason: "No credential." })).toBe("No credential.");
    expect(commandUnavailable({ available: false, unavailable_reason: null })).toMatch(/not offer/);
  });
  it("treats a 501 answer as unavailable and keeps the server's reason (fallback)", () => {
    const error = new ApiError({ code: "FEATURE_DISABLED", message: "Credential not configured.", status: 501 });
    expect(commandUnavailable(def, error)).toBe("Credential not configured.");
  });
  it("does not treat other failures as unavailable", () => {
    expect(commandUnavailable(def, new ApiError({ code: "CONFLICT", message: "Running.", status: 409 }))).toBeNull();
    expect(commandUnavailable(def, new Error("x"))).toBeNull();
    expect(commandUnavailable(def)).toBeNull();
  });
});
