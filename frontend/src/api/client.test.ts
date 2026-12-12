import { describe, expect, it } from "vitest";
import contract from "../../../contracts/errors.json";
import { createApiClient, readCookie } from "./client";
import { API_ERROR_CODES, ApiError, TransportError } from "./errors";

type Call = { url: string; init: any };
function setup(response: () => Response, cookies = "a=1; aspm_csrf=tok%3D1") {
  const calls: Call[] = [];
  const api = createApiClient({
    fetchImpl: (async (url: any, init: any) => { calls.push({ url: String(url), init }); return response(); }) as typeof fetch,
    readCookies: () => cookies, newCorrelationId: () => "corr-1",
  });
  return { api, calls };
}
const ok = () => new Response(JSON.stringify({ data: { x: 1 }, meta: { partial: true } }), { headers: { "X-Request-ID": "r-1" } });
const fail = (code: string, status: number, headers: Record<string, string> = {}) => () =>
  new Response(JSON.stringify({ error: { code, message: "m", details: [{ reason: "z" }], request_id: "r-2" } }), { status, headers });
const caught = async (promise: Promise<unknown>): Promise<any> => promise.then(() => null, (e) => e);

describe("api client", () => {
  it("matches the error codes of the contract", () => {
    expect([...API_ERROR_CODES].sort()).toEqual(contract.api_errors.map((e) => e.code).sort());
  });

  it("reads cookies by exact name", () => {
    expect(readCookie("xaspm_csrf=no; aspm_csrf=yes", "aspm_csrf")).toBe("yes");
    expect(readCookie("", "aspm_csrf")).toBeNull();
  });

  it("unwraps the envelope and keeps meta and request id", async () => {
    const { api, calls } = setup(ok);
    const result = await api.get("/assets", { query: { page: 2, q: "", sort: undefined } });
    expect(result).toEqual({ data: { x: 1 }, meta: { partial: true }, requestId: "r-1" });
    expect(calls[0]!.url).toBe("/api/v1/assets?page=2");
    expect(calls[0]!.init.credentials).toBe("same-origin");
    expect(calls[0]!.init.headers["X-Correlation-ID"]).toBe("corr-1");
    expect(calls[0]!.init.headers["X-CSRF-Token"]).toBeUndefined();
  });

  it("sends the CSRF token on every write method", async () => {
    const { api, calls } = setup(ok);
    for (const method of ["POST", "PUT", "PATCH", "DELETE"] as const) await api.request(method, "/x");
    expect(calls.map((c) => c.init.headers["X-CSRF-Token"])).toEqual(["tok=1", "tok=1", "tok=1", "tok=1"]);
  });

  it("re-reads the CSRF cookie before every unsafe request, because the server rotates it", async () => {
    let cookies = "aspm_csrf=first";
    const calls: Call[] = [];
    const api = createApiClient({
      fetchImpl: (async (url: any, init: any) => { calls.push({ url: String(url), init }); return ok(); }) as typeof fetch,
      readCookies: () => cookies, newCorrelationId: () => "corr-1",
    });
    await api.post("/auth/login", {});
    cookies = "aspm_csrf=second"; // changed by login, MFA verify, enrollment confirm and password change
    await api.post("/auth/mfa/verify", {});
    cookies = "aspm_csrf=third";
    await api.post("/auth/password/change", {});
    expect(calls.map((c) => c.init.headers["X-CSRF-Token"])).toEqual(["first", "second", "third"]);
  });

  it("normalizes contract errors, including Retry-After", async () => {
    const { api } = setup(fail("RATE_LIMITED", 429, { "Retry-After": "30" }));
    const error = await caught(api.get("/assets"));
    expect(error instanceof ApiError).toBe(true);
    expect(error).toMatchObject({ code: "RATE_LIMITED", status: 429, retryAfterSeconds: 30, requestId: "r-2" });
  });

  it("treats unknown codes and non-JSON answers as bad responses", async () => {
    for (const response of [fail("MADE_UP", 400), () => new Response("<html>", { status: 502 }), () => new Response('{"x":1}')]) {
      const error = await caught(setup(response).api.get("/assets"));
      expect(error instanceof TransportError).toBe(true);
      expect(error.kind).toBe("bad_response");
    }
  });

  it("distinguishes network failure, timeout and caller abort", async () => {
    const down = createApiClient({ fetchImpl: (async () => { throw new TypeError("x"); }) as typeof fetch });
    expect((await caught(down.get("/a"))).kind).toBe("network");
    const hang = createApiClient({
      fetchImpl: ((_: any, init: any) => new Promise((_ok, no) => {
        if (init.signal.aborted) no(new Error("a")); else init.signal.addEventListener("abort", () => no(new Error("a")));
      })) as typeof fetch,
    });
    expect((await caught(hang.get("/a", { timeoutMs: 5 }))).kind).toBe("timeout");
    const controller = new AbortController();
    controller.abort();
    expect((await caught(hang.get("/a", { signal: controller.signal }))).kind).toBe("aborted");
  });

  it("reports a lost session only for non auth-step paths", async () => {
    const { api } = setup(fail("UNAUTHENTICATED", 401));
    let lost = 0;
    const stop = api.onSessionLost(() => { lost += 1; });
    await caught(api.post("/auth/login", {}));
    await caught(api.post("/auth/mfa/verify", {}));
    expect(lost).toBe(0);
    await caught(api.get("/assets"));
    await caught(api.get("/auth/sessions"));
    expect(lost).toBe(2);
    stop();
    await caught(api.get("/assets"));
    expect(lost).toBe(2);
  });

  it("refuses absolute URLs", async () => {
    expect((await caught(setup(ok).api.get("//evil.example/x"))) instanceof Error).toBe(true);
  });
});
