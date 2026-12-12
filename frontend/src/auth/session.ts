import type { ApiClient } from "../api/client";
import { isApiError } from "../api/errors";
import type { LoginState, MfaEnrollStart, RecoveryCodes } from "../types/schemas";
import { decodeMe, loginStateSchema, pendingMe, type Me } from "./me";

export type Session = { kind: "anonymous" } | { kind: "session"; me: Me };

export const ANONYMOUS: Session = { kind: "anonymous" };

export async function fetchSession(api: ApiClient): Promise<Session> {
  try {
    const { data } = await api.get<unknown>("/auth/me");
    return { kind: "session", me: decodeMe(data) };
  } catch (error) {
    if (isApiError(error, "UNAUTHENTICATED")) return ANONYMOUS;
    if (isApiError(error, "MFA_REQUIRED")) {
      return { kind: "session", me: pendingMe("mfa_required") };
    }
    throw error;
  }
}

export async function login(api: ApiClient, username: string, password: string): Promise<LoginState> {
  const { data } = await api.post<{ state: unknown }>("/auth/login", { username, password });
  return loginStateSchema.parse(data?.state);
}

export type MfaProof = { code: string } | { recovery_code: string };
export const verifyMfa = (api: ApiClient, proof: MfaProof) => api.post("/auth/mfa/verify", proof);

export const startEnrollment = async (api: ApiClient) =>
  (await api.post<MfaEnrollStart>("/auth/mfa/enroll/start")).data;

export const confirmEnrollment = async (api: ApiClient, code: string) =>
  (await api.post<RecoveryCodes>("/auth/mfa/enroll/confirm", { code })).data;

export const changePassword = (api: ApiClient, current_password: string, new_password: string) =>
  api.post("/auth/password/change", { current_password, new_password });

/** The setup token is sent only when given; it is never stored or logged. */
export const bootstrapAdministrator = (api: ApiClient, username: string, password: string, setupToken?: string) =>
  api.post("/setup/bootstrap", { ...(setupToken ? { setup_token: setupToken } : {}), username, password });

export async function logout(api: ApiClient): Promise<void> {
  try {
    await api.post("/auth/logout");
  } catch (error) {
    if (!isApiError(error, "UNAUTHENTICATED")) throw error; // never pretend to be signed out
  }
}
