import type { Asset } from "../types/schemas";

export type AuthorizationState = "valid" | "expired" | "missing";

/**
 * CONTRACTS-001 section 6.3: ZAP and GVM manual scans need an expiry date in the future.
 * Display only: the API and the daemon decide.
 */
export function authorizationState(authorization: Asset["authorization"], now = new Date()): AuthorizationState {
  if (!authorization) return "missing";
  return authorization.expires > now.toISOString().slice(0, 10) ? "valid" : "expired";
}
