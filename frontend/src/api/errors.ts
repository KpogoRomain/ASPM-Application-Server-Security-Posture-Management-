/** Error codes of CONTRACTS-001 section 1. A test keeps this list equal to contracts/errors.json. */
export const API_ERROR_CODES = [
  "VALIDATION_ERROR", "UNAUTHENTICATED", "MFA_REQUIRED", "FORBIDDEN", "NOT_FOUND", "CONFLICT",
  "SCAN_POLICY_VIOLATION", "RATE_LIMITED", "UPSTREAM_UNAVAILABLE", "FEATURE_DISABLED", "INTERNAL_ERROR",
] as const;

export type ApiErrorCode = (typeof API_ERROR_CODES)[number];

/** The server answered with the contract error envelope. */
export class ApiError extends Error {
  readonly code: ApiErrorCode;
  readonly status: number;
  readonly details: unknown[];
  readonly requestId: string | null;
  readonly retryAfterSeconds: number | null;

  constructor(init: {
    code: ApiErrorCode; message: string; status: number; details?: unknown[];
    requestId?: string | null; retryAfterSeconds?: number | null;
  }) {
    super(init.message);
    this.name = "ApiError";
    this.code = init.code;
    this.status = init.status;
    this.details = init.details ?? [];
    this.requestId = init.requestId ?? null;
    this.retryAfterSeconds = init.retryAfterSeconds ?? null;
  }
}

/** No usable contract answer. These kinds are local to the browser, not API error codes. */
export type TransportKind = "network" | "timeout" | "aborted" | "bad_response";

export class TransportError extends Error {
  readonly kind: TransportKind;
  readonly status: number | null;
  readonly requestId: string | null;

  constructor(kind: TransportKind, status: number | null = null, requestId: string | null = null) {
    super(kind);
    this.name = "TransportError";
    this.kind = kind;
    this.status = status;
    this.requestId = requestId;
  }
}

export function isApiError(error: unknown, code?: ApiErrorCode): error is ApiError {
  return error instanceof ApiError && (code === undefined || error.code === code);
}

const TRANSPORT_TEXT: Record<TransportKind, string> = {
  network: "Cannot reach the server. Check your connection and try again.",
  timeout: "The server took too long to answer. Try again.",
  aborted: "The request was cancelled.",
  bad_response: "The server sent an unexpected response.",
};

/** Short text safe to show to a user, with the request ID for support. */
export function describeError(error: unknown): string {
  if (error instanceof ApiError) {
    const wait = error.retryAfterSeconds ? ` Try again in ${error.retryAfterSeconds} seconds.` : "";
    const ref = error.requestId ? ` (request ${error.requestId})` : "";
    return `${error.message}${wait}${ref}`;
  }
  if (error instanceof TransportError) {
    const ref = error.requestId ? ` (request ${error.requestId})` : "";
    return `${TRANSPORT_TEXT[error.kind]}${ref}`;
  }
  return "Something went wrong.";
}
