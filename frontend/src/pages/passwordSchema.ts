import { z } from "zod";

// Only non-empty and matching are checked here: the password policy belongs to the server.
export const newPasswordSchema = z
  .object({ first: z.string().min(1, "Required"), password: z.string().min(1, "Required"), repeat: z.string().min(1, "Required") })
  .refine((v) => v.password === v.repeat, { path: ["repeat"], message: "Passwords do not match" });

export type NewPasswordForm = z.infer<typeof newPasswordSchema>;
