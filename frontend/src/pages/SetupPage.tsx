import { zodResolver } from "@hookform/resolvers/zod";
import { useMutation } from "@tanstack/react-query";
import { useForm } from "react-hook-form";
import { Link } from "react-router";
import { z } from "zod";
import { isApiError } from "../api/errors";
import { useAuth } from "../auth/AuthProvider";
import { bootstrapAdministrator } from "../auth/session";
import { AuthCard, FormError } from "../components/AuthCard";
import { Button } from "../components/ui/button";
import { Field } from "../components/ui/field";
import { SETUP_TOKEN_FIELD } from "../lib/flags";

export const setupSchema = (needsToken: boolean) => z
  .object({
    setup_token: needsToken ? z.string().trim().min(1, "Required") : z.string().optional(),
    username: z.string().trim().min(1, "Required"), password: z.string().min(1, "Required"), repeat: z.string().min(1, "Required"),
  })
  .refine((v) => v.password === v.repeat, { path: ["repeat"], message: "Passwords do not match" });
type Form = z.infer<ReturnType<typeof setupSchema>>;

export function SetupPage({ withToken = SETUP_TOKEN_FIELD }: { withToken?: boolean }) {
  const { api } = useAuth();
  const { register, handleSubmit, reset, formState: { errors } } =
    useForm<Form>({ resolver: zodResolver(setupSchema(withToken)), defaultValues: { setup_token: "", username: "", password: "", repeat: "" } });
  const mutation = useMutation({
    mutationFn: (v: Form) => bootstrapAdministrator(api, v.username, v.password, withToken ? v.setup_token?.trim() : undefined),
    gcTime: 0,
    onSuccess: () => reset(),
  });
  const closed = isApiError(mutation.error, "NOT_FOUND");
  return (
    <AuthCard title="First administrator setup">
      {mutation.isSuccess ? <p role="status">Administrator created. You can now sign in.</p>
      : closed ? <p role="alert">Setup is closed: an administrator already exists.</p>
      : (
        <form noValidate className="space-y-4" onSubmit={handleSubmit((v) => mutation.mutate(v))}>
          <FormError error={mutation.error} />
          {withToken && (
            <Field label="Setup token" type="password" autoComplete="off" spellCheck={false}
                   hint="Read it from the setup token file on the server. It is used once and is not stored here."
                   error={errors.setup_token?.message} {...register("setup_token")} />
          )}
          <Field label="Username" autoComplete="username" error={errors.username?.message} {...register("username")} />
          <Field label="Password" type="password" autoComplete="new-password" error={errors.password?.message} {...register("password")} />
          <Field label="Repeat password" type="password" autoComplete="new-password" error={errors.repeat?.message} {...register("repeat")} />
          <Button type="submit" className="w-full" disabled={mutation.isPending}>Create administrator</Button>
        </form>
      )}
      <Link className="text-sm underline" to="/login">Back to sign in</Link>
    </AuthCard>
  );
}
