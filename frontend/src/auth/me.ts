import { z } from "zod";
import { TransportError } from "../api/errors";
import type { LoginState, Me } from "../types/schemas";

export type { Me };

export const loginStateSchema = z.enum([
  "authenticated", "mfa_required", "mfa_enrollment_required", "password_change_required",
]);

/** The Me schema of contracts/openapi.yaml, checked at runtime. An incomplete answer fails closed. */
const meSchema: z.ZodType<Me> = z.object({
  id: z.string(),
  username: z.string(),
  display_name: z.string(),
  active: z.boolean(),
  mfa_enabled: z.boolean(),
  roles: z.array(z.string()),
  permissions: z.array(z.string()),
  state: loginStateSchema,
  session_expires_at: z.string().nullable(),
});

export function decodeMe(raw: unknown): Me {
  const parsed = meSchema.safeParse(raw);
  if (!parsed.success) throw new TransportError("bad_response");
  return parsed.data;
}

/** A session that only knows its step: it carries no identity and no permission. */
export const pendingMe = (state: LoginState): Me => ({
  id: "", username: "", display_name: "", active: true, mfa_enabled: false,
  roles: [], permissions: [], state, session_expires_at: null,
});
