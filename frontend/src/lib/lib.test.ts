import { describe, expect, it } from "vitest";
import { ASSETS } from "../mocks/data";
import { mockClient } from "../test/mockFetch";
import type { Finding } from "../types/schemas";
import { authorizationState } from "./authorization";
import { formatDateTime, safeUrl } from "./format";
import { listQuery, withParam } from "./listQuery";
import { aggregationText, unavailableSources } from "./sources";

describe("display helpers", () => {
  it("requires an authorization expiry in the future", () => {
    const now = new Date("2026-12-05T12:00:00Z");
    expect(authorizationState(null, now)).toBe("missing");
    expect(authorizationState({ ref: "r", expires: "2026-12-05" }, now)).toBe("expired");
    expect(authorizationState({ ref: "r", expires: "2026-12-06" }, now)).toBe("valid");
    expect(authorizationState(ASSETS[1]!.authorization, now)).toBe("expired");
  });
  it("sends only known list parameters and resets the page on a new filter", () => {
    const params = new URLSearchParams("page=3&q=+x+&evil=1&status=");
    expect(listQuery(params, ["q", "status"])).toEqual({ page: 3, page_size: 25, q: "x" });
    expect(listQuery(new URLSearchParams("page=-1"), [])).toEqual({ page: 1, page_size: 25 });
    expect(withParam(params, "status", "paused").get("page")).toBeNull();
    expect(withParam(params, "page", "4").get("page")).toBe("4");
  });
  it("formats times in the given zone and survives a bad one", () => {
    expect(formatDateTime(null)).toBe("—");
    expect(formatDateTime("2026-12-05T23:30:00Z", "Africa/Lome").includes("23:30")).toBe(true);
    expect(formatDateTime("2026-12-05T23:30:00Z", "Not/AZone").includes("23:30")).toBe(true);
  });
  it("follows only web links", () => {
    expect(safeUrl("javascript:alert(1)")).toBeNull();
    expect(safeUrl("https://x.test/1")).toBe("https://x.test/1");
  });
  it("describes partial data", () => {
    expect(unavailableSources({ sources: { dependency_track: { status: "unavailable" }, defectdojo: { status: "ok" } } }))
      .toEqual([{ id: "dependency_track", name: "Dependency-Track", error: null }]);
    expect(aggregationText({})).toBeNull();
  });
});

describe("findings through the client", () => {
  it("keeps one record per origin and filters on the server", async () => {
    const api = mockClient();
    await api.post("/auth/login", { username: "viewer", password: "x" });
    const all = await api.get<Finding[]>("/findings", { query: { cve: "CVE-2099-0001", asset: "mock-billing" } });
    expect(all.data.map((f) => f.origin)).toEqual(["trivy", "dependency_track"]);
    expect(all.meta.total).toBe(2);
    const kev = await api.get<Finding[]>("/findings", { query: { kev: "true" } });
    expect(kev.data.map((f) => f.id)).toEqual(["dojo-101"]);
  });
});

describe("launching through the client", () => {
  it("sends no environment and reports each policy rule", async () => {
    const { toRequest } = await import("./scans");
    expect(toRequest({ asset_id: "a", scanner: "nuclei", profile: "passive", target: "" })).toEqual({ asset_id: "a", scanner: "nuclei", profile: "passive" });
    expect(toRequest({ asset_id: "a", scanner: "nuclei", profile: "passive", target: "t" }).target).toBe("t");
    const api = mockClient();
    await api.post("/auth/login", { username: "operator", password: "x" });
    const code = async (body: object) => (await api.post("/scans", body).catch((e) => e)).details?.[0]?.code;
    expect(await code({ asset_id: "mock-intranet", scanner: "zap", profile: "baseline" })).toBe("AUTHORIZATION_EXPIRED");
    expect(await code({ asset_id: "mock-server", scanner: "nuclei", profile: "passive" })).toBe("ASSET_PAUSED");
    const ok = await api.post<{ id: string; status: string; progress: number | null }>("/scans", { asset_id: "mock-billing", scanner: "nuclei", profile: "active" });
    expect(ok.data.status).toBe("requested");
    expect(ok.data.progress).toBeNull();
    expect((await api.post("/scans", { asset_id: "mock-billing", scanner: "nuclei", profile: "active" }).catch((e) => e)).code).toBe("CONFLICT");
  });
});
