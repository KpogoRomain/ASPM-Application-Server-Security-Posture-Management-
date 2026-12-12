import type { Session } from "./session";

export const PUBLIC_PATHS = ["/login", "/setup"];

const STEP_PATH = {
  mfa_required: "/mfa",
  mfa_enrollment_required: "/mfa/enroll",
  password_change_required: "/password",
} as const;

/** Only same-application paths may be used as a return target (no open redirect). */
export function safeReturnPath(value: unknown): string {
  if (typeof value !== "string" || !/^\/(?![/\\])[^\\\u0000-\u001f]*$/.test(value)) return "/";
  const path = (value.split(/[?#]/)[0] ?? "/").replace(/(.)\/+$/, "$1").toLowerCase();
  return [...PUBLIC_PATHS, "/mfa", "/mfa/enroll"].includes(path) ? "/" : value;
}

/** Where this session must be instead of `path`, or null when it may stay. */
export function redirectFor(session: Session, path: string, returnTo?: unknown): string | null {
  const clean = path.length > 1 ? path.replace(/\/+$/, "") : path;
  if (session.kind === "anonymous") return PUBLIC_PATHS.includes(clean) ? null : "/login";
  const { state } = session.me;
  if (state !== "authenticated") return clean === STEP_PATH[state] ? null : STEP_PATH[state];
  if (PUBLIC_PATHS.includes(clean) || clean === "/mfa" || clean === "/mfa/enroll") return safeReturnPath(returnTo);
  return null;
}
