import { useState } from "react";
import { useApiQuery } from "../api/queries";
import { useWrite } from "../api/mutations";
import { useAuth } from "../auth/AuthProvider";
import { Details, QueryView } from "../components/data";
import { CheckField, ErrorNote, SuccessNote } from "../components/forms";
import { Button } from "../components/ui/button";
import { Field } from "../components/ui/field";
import { SETTING_NUMBERS as NUMBERS, toSettingsUpdate } from "../lib/forms";
import type { Settings, SettingsUpdate } from "../types/schemas";

function Form({ settings }: { settings: Settings }) {
  const [text, setText] = useState(Object.fromEntries(NUMBERS.map(([k]) => [k, String(settings[k])])) as Record<(typeof NUMBERS)[number][0], string>);
  const [mfa, setMfa] = useState(settings.mfa_required);
  const [problems, setProblems] = useState<Record<string, string>>({});
  const [done, setDone] = useState(false);
  const save = useWrite<SettingsUpdate>((api, body) => api.patch("/settings", body), ["/settings"], () => setDone(true));
  return (
    <form noValidate className="grid max-w-md gap-3" onSubmit={(e) => {
      e.preventDefault();
      setDone(false);
      const result = toSettingsUpdate(settings, text, mfa);
      setProblems(result.problems);
      if (Object.keys(result.problems).length === 0 && Object.keys(result.body).length > 0) save.mutate(result.body);
    }}>
      <ErrorNote error={save.error} />
      {done && <SuccessNote>Saved.</SuccessNote>}
      {NUMBERS.map(([key, text0]) => <Field key={key} label={text0} inputMode="numeric" value={text[key]} error={problems[key]}
        hint={key === "audit_retention_days" ? "Older audit rows are removed by a maintenance command, never by this page. From 90 to 3650 days." : undefined}
        onChange={(e) => setText({ ...text, [key]: e.target.value })} />)}
      <CheckField label="Require two-factor sign-in" checked={mfa} onChange={(e) => setMfa(e.target.checked)} />
      <Button type="submit" disabled={save.isPending}>Save settings</Button>
    </form>
  );
}

export function SettingsPanel() {
  const { can } = useAuth();
  const query = useApiQuery<Settings>("/settings");
  return (
    <div className="space-y-4">
      <p className="text-sm text-muted-foreground">Security settings without secrets. Changes apply to new sessions and sign-ins.</p>
      <QueryView query={query}>
        {(s) => can("settings.manage")
          ? <Form key={JSON.stringify(s)} settings={s} />
          : <Details items={[...NUMBERS.map(([k, name]) => [name, s[k]] as [string, number]), ["Two-factor required", s.mfa_required ? "Yes" : "No"]]} />}
      </QueryView>
    </div>
  );
}
