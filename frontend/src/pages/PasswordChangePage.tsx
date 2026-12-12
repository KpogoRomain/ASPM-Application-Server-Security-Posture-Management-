import { zodResolver } from "@hookform/resolvers/zod";
import { useMutation } from "@tanstack/react-query";
import { useForm } from "react-hook-form";
import { useLocation, useNavigate } from "react-router";
import { isApiError } from "../api/errors";
import { useAuth } from "../auth/AuthProvider";
import { safeReturnPath } from "../auth/routing";
import { changePassword } from "../auth/session";
import { AuthCard, FormError } from "../components/AuthCard";
import { Button } from "../components/ui/button";
import { Field } from "../components/ui/field";
import { newPasswordSchema, type NewPasswordForm } from "./passwordSchema";

export function PasswordChangePage() {
  const { api, session, refresh, signOut } = useAuth();
  const navigate = useNavigate();
  const returnTo = safeReturnPath((useLocation().state as { returnTo?: unknown } | null)?.returnTo);
  const forced = session.kind === "session" && session.me.state === "password_change_required";
  const { register, handleSubmit, reset, formState: { errors } } = useForm<NewPasswordForm>({
    resolver: zodResolver(newPasswordSchema), defaultValues: { first: "", password: "", repeat: "" },
  });
  const mutation = useMutation({
    mutationFn: (v: NewPasswordForm) => changePassword(api, v.first, v.password),
    gcTime: 0,
    onSuccess: async () => { reset(); await refresh(); navigate(returnTo === "/password" ? "/" : returnTo); },
    onError: async (error) => { if (isApiError(error, "UNAUTHENTICATED")) await refresh().catch(() => undefined); },
  });
  const cancel = useMutation({ mutationFn: signOut });
  return (
    <AuthCard title="Change password">
      {forced && <p className="text-sm">You must choose a new password before continuing.</p>}
      <form noValidate className="space-y-4" onSubmit={handleSubmit((v) => mutation.mutate(v))}>
        <FormError error={mutation.error ?? cancel.error} />
        <Field label="Current password" type="password" autoComplete="current-password" error={errors.first?.message} {...register("first")} />
        <Field label="New password" type="password" autoComplete="new-password" error={errors.password?.message} {...register("password")} />
        <Field label="Repeat new password" type="password" autoComplete="new-password" error={errors.repeat?.message} {...register("repeat")} />
        <Button type="submit" className="w-full" disabled={mutation.isPending}>Change password</Button>
      </form>
      <Button variant="ghost" onClick={() => (forced ? cancel.mutate() : navigate("/"))}>{forced ? "Sign out" : "Back"}</Button>
    </AuthCard>
  );
}
