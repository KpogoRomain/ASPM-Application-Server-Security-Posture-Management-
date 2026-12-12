import { describe, expect, it } from "vitest";
import registry from "../../../contracts/permissions.json";
import { visibleNav } from "../layout/navigation";
import { MOCK_CODE } from "../mocks/mockApi";
import { mockClient } from "../test/mockFetch";
import { decodeMe, pendingMe } from "./me";
import { can, PERMISSION_IDS, RESERVED_PERMISSIONS } from "./permissions";
import { redirectFor, safeReturnPath } from "./routing";
import { bootstrapAdministrator, confirmEnrollment, fetchSession, login, logout, startEnrollment, verifyMfa, type Session } from "./session";

const as = (state: any): Session => ({ kind: "session", me: pendingMe(state) });
const caught = async (promise: Promise<unknown>): Promise<any> => promise.then(() => null, (e) => e);

describe("permissions", () => {
  it("generated constants match contracts/permissions.json", () => {
    expect([...PERMISSION_IDS]).toEqual(registry.permissions.map((p) => p.id));
    expect([...RESERVED_PERMISSIONS]).toEqual(registry.permissions.filter((p) => p.status !== "active").map((p) => p.id));
  });
  it("never offers reserved capabilities", () => {
    expect(can(["scans.cancel", "findings.triage"], "scans.cancel")).toBe(false);
    expect(can(["scans.cancel", "findings.triage"], "findings.triage")).toBe(false);
  });
  it("filters navigation by permission", () => {
    expect(visibleNav([])).toEqual([]);
    expect(visibleNav(["assets.read", "audit.read"]).map((i) => i.label)).toEqual(["Assets", "Administration"]);
  });
});

describe("GET /auth/me decoding", () => {
  const full = { ...pendingMe("authenticated"), permissions: ["assets.read"] };
  it("fails closed on an incomplete or unknown answer", () => {
    const { permissions: _omitted, ...partial } = full;
    expect(() => decodeMe(partial)).toThrow();
    expect(() => decodeMe({ ...full, state: "root" })).toThrow();
  });
  it("ignores unknown response fields", () => {
    expect(decodeMe({ ...full, extra: 1 })).toEqual(full);
  });
});

describe("route protection", () => {
  it("sends anonymous visitors to login", () => {
    expect(redirectFor({ kind: "anonymous" }, "/assets")).toBe("/login");
    expect(redirectFor({ kind: "anonymous" }, "/setup")).toBeNull();
  });
  it("pins pending sessions to their step", () => {
    expect(redirectFor(as("mfa_required"), "/assets")).toBe("/mfa");
    expect(redirectFor(as("mfa_enrollment_required"), "/mfa")).toBe("/mfa/enroll");
    expect(redirectFor(as("password_change_required"), "/password")).toBeNull();
  });
  it("returns signed-in users to a safe path", () => {
    expect(redirectFor(as("authenticated"), "/login", "/assets?page=2")).toBe("/assets?page=2");
    expect(redirectFor(as("authenticated"), "/password")).toBeNull();
    for (const bad of ["//evil.example", "/\\evil.example", "https://evil.example", "/\n/evil", "/login/", 5]) {
      expect(safeReturnPath(bad)).toBe("/");
    }
  });
});

describe("login state machine against the mock API", () => {
  it("walks MFA verification", async () => {
    const api = mockClient();
    expect(await fetchSession(api)).toEqual({ kind: "anonymous" });
    expect(await login(api, "mfa", "x")).toBe("mfa_required");
    expect((await caught(verifyMfa(api, { code: "000000" }))).code).toBe("VALIDATION_ERROR");
    await verifyMfa(api, { code: MOCK_CODE });
    expect((await fetchSession(api) as any).me.state).toBe("authenticated");
    await logout(api);
    await logout(api);
    expect((await fetchSession(api)).kind).toBe("anonymous");
  });
  it("walks MFA enrollment", async () => {
    const api = mockClient();
    expect(await login(api, "enroll", "x")).toBe("mfa_enrollment_required");
    expect((await startEnrollment(api)).secret_b32).toBeTruthy();
    expect((await confirmEnrollment(api, MOCK_CODE)).recovery_codes.length).toBe(4);
  });
  it("needs the setup token the server asks for", async () => {
    const api = mockClient();
    expect((await caught(bootstrapAdministrator(api, "a", "b"))).code).toBe("VALIDATION_ERROR");
  });
  it("closes bootstrap after the first administrator", async () => {
    const api = mockClient();
    await bootstrapAdministrator(api, "a", "b", "token");
    expect((await caught(bootstrapAdministrator(api, "a", "b", "token"))).code).toBe("NOT_FOUND");
  });
});
