import type { ListMeta } from "../types/schemas";
import { API_ERROR_CODES, ApiError, TransportError, type ApiErrorCode } from "./errors";

export const API_BASE = "/api/v1";

export type Method = "GET" | "POST" | "PUT" | "PATCH" | "DELETE";

export interface RequestOptions {
  query?: Record<string, string | number | boolean | undefined>;
  body?: unknown;
  signal?: AbortSignal;
  timeoutMs?: number;
  /** Extra request headers (for example Last-Event-ID). */
  headers?: Record<string, string>;
  /** Return the open response (an event stream) instead of reading a JSON body. */
  stream?: boolean;
}

/** List answers also carry page, page_size and total; every other field depends on the endpoint. */
export type Meta = Partial<ListMeta>;

export interface ApiResult<T> { data: T; meta: Meta; requestId: string | null }

export interface ClientConfig {
  baseUrl?: string;
  fetchImpl?: typeof fetch;
  readCookies?: () => string;
  newCorrelationId?: () => string;
  timeoutMs?: number;
}

export function readCookie(cookies: string, name: string): string | null {
  for (const part of cookies.split(";")) {
    const [key, ...rest] = part.trim().split("=");
    if (key === name) {
      try { return decodeURIComponent(rest.join("=")); } catch { return null; }
    }
  }
  return null;
}

/** 401s from these paths are about the submitted step; the page handles them itself. */
const AUTH_STEP = /^\/(auth\/(login|me|mfa\/|password\/)|setup\/)/;

export function createApiClient(config: ClientConfig = {}) {
  const baseUrl = config.baseUrl ?? API_BASE;
  const listeners = new Set<(error: ApiError) => void>();

  async function request<T>(method: Method, path: string, options: RequestOptions = {}): Promise<ApiResult<T>> {
    if (!path.startsWith("/") || path.startsWith("//")) throw new Error("API paths are relative to the base URL");
    const params = new URLSearchParams();
    for (const [key, value] of Object.entries(options.query ?? {})) {
      if (value !== undefined && value !== "") params.set(key, String(value));
    }
    const search = params.toString();
    const url = `${baseUrl}${path}${search ? `?${search}` : ""}`;

    const headers: Record<string, string> = {
      Accept: options.stream ? "text/event-stream" : "application/json",
      "X-Correlation-ID": (config.newCorrelationId ?? (() => globalThis.crypto?.randomUUID?.() ?? `web-${Date.now()}`))(),
    };
    if (method !== "GET") {
      const cookies = config.readCookies ? config.readCookies() : globalThis.document?.cookie ?? "";
      const token = readCookie(cookies, "aspm_csrf");
      if (token) headers["X-CSRF-Token"] = token;
    }
    if (options.body !== undefined) headers["Content-Type"] = "application/json";
    Object.assign(headers, options.headers);

    const controller = new AbortController();
    let timedOut = false;
    const timer = setTimeout(() => { timedOut = true; controller.abort(); }, options.timeoutMs ?? config.timeoutMs ?? 15000);
    const forwardAbort = () => controller.abort();
    if (options.signal?.aborted) controller.abort();
    options.signal?.addEventListener("abort", forwardAbort);

    let response: Response;
    let text: string;
    let keepAbortLink = false;
    try {
      const doFetch = config.fetchImpl ?? globalThis.fetch;
      response = await doFetch(url, {
        method, headers, credentials: "same-origin", cache: "no-store", signal: controller.signal,
        body: options.body === undefined ? undefined : JSON.stringify(options.body),
      });
      if (options.stream && response.ok) {
        // Only the connection attempt has a timeout; the caller's signal still ends the stream.
        keepAbortLink = true;
        return { data: response as unknown as T, meta: {}, requestId: response.headers.get("X-Request-ID") };
      }
      text = await response.text(); // inside the try: the timeout also covers the body
    } catch {
      throw new TransportError(timedOut ? "timeout" : options.signal?.aborted ? "aborted" : "network");
    } finally {
      clearTimeout(timer);
      if (!keepAbortLink) options.signal?.removeEventListener("abort", forwardAbort);
    }

    const requestId = response.headers.get("X-Request-ID");
    let payload: any = null;
    if (text) {
      try { payload = JSON.parse(text); } catch { throw new TransportError("bad_response", response.status, requestId); }
    }

    if (response.ok) {
      if (!text) return { data: null as T, meta: {}, requestId };
      if (!payload || typeof payload !== "object" || !("data" in payload)) {
        throw new TransportError("bad_response", response.status, requestId);
      }
      return { data: payload.data as T, meta: payload.meta ?? {}, requestId: requestId ?? payload.meta?.request_id ?? null };
    }

    const body = payload?.error;
    if (!body || !(API_ERROR_CODES as readonly string[]).includes(body.code)) {
      throw new TransportError("bad_response", response.status, requestId);
    }
    const retryAfter = Number(response.headers.get("Retry-After"));
    const error = new ApiError({
      code: body.code as ApiErrorCode,
      message: typeof body.message === "string" ? body.message : body.code,
      status: response.status,
      details: Array.isArray(body.details) ? body.details : [],
      requestId: requestId ?? body.request_id ?? null,
      retryAfterSeconds: Number.isFinite(retryAfter) && retryAfter > 0 ? retryAfter : null,
    });
    if ((error.code === "UNAUTHENTICATED" || error.code === "MFA_REQUIRED") && !AUTH_STEP.test(path)) {
      listeners.forEach((listener) => listener(error));
    }
    throw error;
  }

  return {
    request,
    get: <T>(path: string, options?: RequestOptions) => request<T>("GET", path, options),
    post: <T>(path: string, body?: unknown, options?: RequestOptions) => request<T>("POST", path, { ...options, body }),
    put: <T>(path: string, body?: unknown, options?: RequestOptions) => request<T>("PUT", path, { ...options, body }),
    patch: <T>(path: string, body?: unknown, options?: RequestOptions) => request<T>("PATCH", path, { ...options, body }),
    delete: <T>(path: string, options?: RequestOptions) => request<T>("DELETE", path, options),
    /** Open a Server-Sent Events stream. Errors are normalized like any other request. */
    openStream: (path: string, options: { lastEventId?: number | null; signal?: AbortSignal; timeoutMs?: number } = {}) =>
      request<Response>("GET", path, {
        stream: true, signal: options.signal, timeoutMs: options.timeoutMs,
        headers: options.lastEventId ? { "Last-Event-ID": String(options.lastEventId) } : undefined,
      }),
    /** Subscribe to "your session is no longer valid" answers. Returns an unsubscribe function. */
    onSessionLost(listener: (error: ApiError) => void) {
      listeners.add(listener);
      return () => { listeners.delete(listener); };
    },
  };
}

export type ApiClient = ReturnType<typeof createApiClient>;
