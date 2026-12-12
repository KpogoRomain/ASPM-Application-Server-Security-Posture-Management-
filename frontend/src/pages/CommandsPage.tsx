import { useState } from "react";
import { Link, useNavigate, useParams, useSearchParams } from "react-router";
import { useApiQuery } from "../api/queries";
import { useWrite } from "../api/mutations";
import { useAuth } from "../auth/AuthProvider";
import { CommandRunView } from "../components/commandRun";
import { Badge, QueryView, Section, Table } from "../components/data";
import { CheckField, ErrorNote } from "../components/forms";
import { Button } from "../components/ui/button";
import { Field } from "../components/ui/field";
import { SelectField } from "../components/ui/select";
import { commandUnavailable, toParameters, type ParameterValues } from "../lib/forms";
import type { CommandDefinition, CommandRun } from "../types/schemas";

function RunForm({ definition }: { definition: CommandDefinition }) {
  const navigate = useNavigate();
  const [values, setValues] = useState<ParameterValues>({});
  const [problems, setProblems] = useState<Record<string, string>>({});
  const run = useWrite<Record<string, unknown>, CommandRun>(
    (api, parameters) => api.post(`/commands/${encodeURIComponent(definition.id)}/execute`, { parameters }),
    ["/commands"],
    (started) => navigate(`/commands/runs/${encodeURIComponent(started.id)}`),
  );
  const unavailable = commandUnavailable(definition, run.error);
  const set = (name: string, value: string | boolean) => setValues((v) => ({ ...v, [name]: value }));
  return (
    <Section title={`Run ${definition.id}`}>
      <p className="text-sm">{definition.description}</p>
      <p className="text-sm text-muted-foreground">
        Time limit {definition.timeout_seconds} seconds.{definition.single_flight ? " Only one run at a time." : ""}
      </p>
      <form noValidate className="grid max-w-md gap-3" onSubmit={(e) => {
        e.preventDefault();
        const result = toParameters(definition, values);
        setProblems(result.problems);
        if (Object.keys(result.problems).length === 0) run.mutate(result.parameters);
      }}>
        {unavailable ? (
          <p id="command-unavailable" role="status" className="rounded-md border border-warning p-3 text-sm text-warning">
            Not available: {unavailable}
          </p>
        ) : <ErrorNote error={run.error} />}
        {definition.parameters.map((p) => {
          const name = `${p.name}${p.required ? "" : " (optional)"}`;
          if (p.type === "boolean") return <CheckField key={p.name} label={name} hint={p.description} checked={values[p.name] === true} onChange={(e) => set(p.name, e.target.checked)} />;
          if (p.type === "enum") {
            return (
              <SelectField key={p.name} label={name} hint={p.description} error={problems[p.name]} value={String(values[p.name] ?? "")} onChange={(e) => set(p.name, e.target.value)}>
                <option value="">Choose…</option>
                {(p.values ?? []).map((v) => <option key={v} value={v}>{v}</option>)}
              </SelectField>
            );
          }
          return <Field key={p.name} label={name} hint={p.description} error={problems[p.name]} inputMode={p.type === "integer" ? "numeric" : undefined}
                        value={String(values[p.name] ?? "")} onChange={(e) => set(p.name, e.target.value)} />;
        })}
        <Button type="submit" disabled={run.isPending || unavailable !== null} title={unavailable ?? undefined} aria-describedby={unavailable ? "command-unavailable" : undefined}>Run command</Button>
      </form>
    </Section>
  );
}

export function CommandsPage() {
  const { can, session } = useAuth();
  const [params, setParams] = useSearchParams();
  const query = useApiQuery<CommandDefinition[]>("/commands");
  const selected = params.get("command");
  const granted = session.kind === "session" ? session.me.permissions : [];
  return (
    <div className="space-y-4">
      <h1 className="text-2xl font-semibold">Command Center</h1>
      <p className="text-sm text-muted-foreground">Only commands from the server's allowlist can be run. Each one needs its own permission in addition to access to this page.</p>
      <QueryView query={query}>
        {(commands) => {
          const chosen = commands.find((c) => c.id === selected);
          return (
            <>
              <Table caption="Allowlisted commands" headers={["Command", "Description", "Permission", "Time limit", "Actions"]}>
                {commands.map((c) => {
                  const allowed = granted.includes(c.permission) && can("commands.read");
                  return (
                    <tr key={c.id}>
                      <td>{c.id}</td><td>{c.description}{!c.available && <span className="block text-sm text-warning">Not available: {c.unavailable_reason ?? "the server does not offer it right now"}</span>}</td><td><Badge tone={allowed ? "good" : "neutral"}>{c.permission}</Badge></td><td>{c.timeout_seconds}s</td>
                      <td>{allowed ? <Button variant="ghost" aria-label={`Prepare ${c.id}`} onClick={() => setParams({ command: c.id })}>Prepare</Button> : <span className="text-sm text-muted-foreground">Not permitted</span>}</td>
                    </tr>
                  );
                })}
              </Table>
              {chosen && <RunForm key={chosen.id} definition={chosen} />}
            </>
          );
        }}
      </QueryView>
    </div>
  );
}

export function CommandRunPage() {
  const { runId = "" } = useParams();
  return (
    <div className="space-y-4">
      <Link className="text-sm underline" to="/commands">Command Center</Link>
      <h1 className="break-words text-2xl font-semibold">Run {runId}</h1>
      <CommandRunView id={runId} />
    </div>
  );
}
