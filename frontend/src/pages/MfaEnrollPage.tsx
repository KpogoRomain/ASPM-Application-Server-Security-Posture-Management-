import { useMutation } from "@tanstack/react-query";
import { useState, type FormEvent } from "react";
import { isApiError } from "../api/errors";
import { useAuth } from "../auth/AuthProvider";
import { confirmEnrollment, startEnrollment } from "../auth/session";
import { AuthCard, FormError } from "../components/AuthCard";
import { Button } from "../components/ui/button";
import { Field } from "../components/ui/field";
import type { MfaEnrollStart } from "../types/schemas";
import { RecoveryCodes } from "./RecoveryCodes";

export function MfaEnrollPage() {
  const { api, refresh, signOut } = useAuth();
  // Secret and recovery codes live in component state only: never cached or stored.
  const [secret, setSecret] = useState<MfaEnrollStart | null>(null);
  const [codes, setCodes] = useState<string[] | null>(null);
  const [code, setCode] = useState("");
  // Started by a click, so a re-render can never request a second secret.
  const start = useMutation({ mutationFn: async () => setSecret(await startEnrollment(api)), gcTime: 0 });
  const confirm = useMutation({
    mutationFn: async (value: string) => { setCodes((await confirmEnrollment(api, value)).recovery_codes); setSecret(null); },
    gcTime: 0,
    onError: () => setCode(""),
  });
  const finish = useMutation({ mutationFn: refresh });
  const cancel = useMutation({ mutationFn: signOut });
  const submit = (event: FormEvent) => { event.preventDefault(); if (code.trim()) confirm.mutate(code.trim()); };

  if (codes) return <RecoveryCodes codes={codes} busy={finish.isPending} onDone={() => finish.mutate()} />;
  return (
    <AuthCard title="Set up two-step verification">
      {isApiError(start.error, "CONFLICT")
        ? <p role="alert" className="rounded-md border border-danger p-3 text-sm text-danger">Two-factor sign-in is already set up for this account. Ask an administrator to reset it if you lost your device.</p>
        : <FormError error={start.error ?? confirm.error ?? cancel.error} />}
      {!secret ? (
        <>
          <p className="text-sm">You need an authenticator app. The QR code and key are shown only once.</p>
          <Button className="w-full" disabled={start.isPending} onClick={() => start.mutate()}>Show QR code</Button>
        </>
      ) : (
        <form className="space-y-4" onSubmit={submit}>
          {/* Rendered as an image so that markup inside the SVG can never run. */}
          <img className="mx-auto size-48 bg-white p-2" alt="QR code for your authenticator app"
               src={`data:image/svg+xml;charset=utf-8,${encodeURIComponent(secret.qr_svg)}`} />
          <p className="text-sm">Cannot scan? Enter this key manually:</p>
          <code className="block break-all rounded-md bg-muted p-3 text-sm">{secret.secret_b32}</code>
          <Field label="6-digit code" inputMode="numeric" autoComplete="one-time-code" required value={code}
                 onChange={(e) => setCode(e.target.value)} />
          <Button type="submit" className="w-full" disabled={confirm.isPending}>Confirm</Button>
        </form>
      )}
      <Button variant="ghost" onClick={() => cancel.mutate()}>Start over</Button>
    </AuthCard>
  );
}
