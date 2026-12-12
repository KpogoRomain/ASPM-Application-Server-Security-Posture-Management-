import { zodResolver } from "@hookform/resolvers/zod";
import { useMutation } from "@tanstack/react-query";
import { useForm } from "react-hook-form";
import { Link } from "react-router";
import { z } from "zod";
import { isApiError } from "../api/errors";
import { useAuth } from "../auth/AuthProvider";
import { login } from "../auth/session";
import { AuthCard, FormError } from "../components/AuthCard";
import { Button } from "../components/ui/button";
import { Field } from "../components/ui/field";

const schema = z.object({
  username: z.string().trim().min(1, "Enter your username"),
  password: z.string().min(1, "Enter your password"),
});

export function LoginPage() {
  const { api, refresh } = useAuth();
  const { register, handleSubmit, resetField, formState: { errors } } =
    useForm<z.infer<typeof schema>>({ resolver: zodResolver(schema), defaultValues: { username: "", password: "" } });
  const mutation = useMutation({
    mutationFn: (v: z.infer<typeof schema>) => login(api, v.username, v.password),
    gcTime: 0, // do not keep submitted credentials in the mutation cache
    onSuccess: refresh,
    onError: () => resetField("password"),
  });
  return (
    <AuthCard title="Sign in">
      <form noValidate className="space-y-4" onSubmit={handleSubmit((v) => mutation.mutate(v))}>
        {isApiError(mutation.error, "UNAUTHENTICATED")
          ? <p role="alert" className="text-sm text-danger">Sign-in failed. Check your username and password.</p>
          : <FormError error={mutation.error} />}
        <Field label="Username" autoComplete="username" autoFocus error={errors.username?.message} {...register("username")} />
        <Field label="Password" type="password" autoComplete="current-password" error={errors.password?.message} {...register("password")} />
        <Button type="submit" className="w-full" disabled={mutation.isPending}>Sign in</Button>
      </form>
      <p className="text-sm text-muted-foreground"><Link className="underline" to="/setup">First-time setup</Link></p>
    </AuthCard>
  );
}
