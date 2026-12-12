import { useMutation } from "@tanstack/react-query";
import { useState, type FormEvent } from "react";
import { isApiError } from "../api/errors";
import { useAuth } from "../auth/AuthProvider";
import { verifyMfa } from "../auth/session";
import { AuthCard, FormError } from "../components/AuthCard";
import { Button } from "../components/ui/button";
import { Field } from "../components/ui/field";

export function MfaChallengePage() {
  const { api, refresh, signOut } = useAuth();
  const [useRecovery, setUseRecovery] = useState(false);
  const [value, setValue] = useState("");
  const mutation = useMutation({
    mutationFn: (input: string) => verifyMfa(api, useRecovery ? { recovery_code: input } : { code: input }),
    gcTime: 0,
    onSuccess: refresh,
    // The pre-auth session may have expired: ask the server which step we are on.
    onError: async (error) => { setValue(""); if (isApiError(error, "UNAUTHENTICATED")) await refresh().catch(() => undefined); },
  });
  const cancel = useMutation({ mutationFn: signOut });
  const submit = (event: FormEvent) => { event.preventDefault(); if (value.trim()) mutation.mutate(value.trim()); };
  return (
    <AuthCard title="Two-step verification">
      <form className="space-y-4" onSubmit={submit}>
        <FormError error={mutation.error ?? cancel.error} />
        <Field
          key={useRecovery ? "recovery" : "totp"}
          label={useRecovery ? "Recovery code" : "6-digit code"}
          hint={useRecovery ? "Each recovery code works once." : "From your authenticator app."}
          inputMode={useRecovery ? "text" : "numeric"}
          autoComplete="one-time-code" autoFocus required value={value}
          onChange={(e) => setValue(e.target.value)}
        />
        <Button type="submit" className="w-full" disabled={mutation.isPending}>Verify</Button>
      </form>
      <div className="flex flex-wrap gap-2">
        <Button variant="ghost" onClick={() => { setUseRecovery(!useRecovery); setValue(""); mutation.reset(); }}>
          {useRecovery ? "Use authenticator code" : "Use a recovery code"}
        </Button>
        <Button variant="ghost" onClick={() => cancel.mutate()}>Start over</Button>
      </div>
    </AuthCard>
  );
}
