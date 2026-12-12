import { useState } from "react";
import { Link, useSearchParams } from "react-router";
import { useApiQuery, useTimeZone } from "../api/queries";
import { useWrite } from "../api/mutations";
import { useAuth } from "../auth/AuthProvider";
import { Badge, QueryView, Section, Table } from "../components/data";
import { Filters, Pagination, type FilterDef } from "../components/Filters";
import { ErrorNote, SuccessNote, TabLinks } from "../components/forms";
import { Button } from "../components/ui/button";
import { Field } from "../components/ui/field";
import { cadenceProblem } from "../lib/forms";
import { formatDateTime } from "../lib/format";
import { listQuery, SCHEDULE_FILTERS } from "../lib/listQuery";
import type { ScheduleEntry } from "../types/schemas";

const DECISION_TONE = { run: "good", wait: "neutral", skip: "warn" } as const;
const filters: FilterDef[] = [
  { key: "asset", label: "Asset" }, { key: "tool", label: "Tool" },
  { key: "decision", label: "Decision", options: [["run", "Run"], ["wait", "Wait"], ["skip", "Skip"]] },
];

function CadenceForm({ entry, onClose }: { entry: ScheduleEntry; onClose: () => void }) {
  const [value, setValue] = useState(entry.every);
  const [problem, setProblem] = useState<string | null>(null);
  const [done, setDone] = useState<string | null>(null);
  const save = useWrite<string | null>(
    (api, every) => api.patch(`/schedules/${encodeURIComponent(entry.asset_id)}/${encodeURIComponent(entry.tool)}`, { every }),
    ["/schedules", "/assets"],
    (_, every) => setDone(every === null ? "The override was removed." : `The cadence is now ${every}.`),
  );
  return (
    <Section title={`Cadence for ${entry.asset_id} / ${entry.tool}`}>
      <form noValidate className="grid max-w-md gap-3" onSubmit={(e) => {
        e.preventDefault();
        const found = cadenceProblem(value);
        setProblem(found);
        if (!found) save.mutate(value.trim());
      }}>
        <ErrorNote error={save.error} />
        {done && <SuccessNote>{done}</SuccessNote>}
        <Field label="Run every" value={value} onChange={(e) => setValue(e.target.value)} error={problem ?? undefined}
               hint="For example 30m, 12h or 7d. This replaces the default cadence for this asset and tool." />
        <div className="flex flex-wrap gap-2">
          <Button type="submit" disabled={save.isPending}>Save cadence</Button>
          <Button variant="ghost" disabled={save.isPending} onClick={() => save.mutate(null)}>Remove override</Button>
          <Button variant="ghost" onClick={onClose}>Close</Button>
        </div>
      </form>
    </Section>
  );
}

export function SchedulesPage() {
  const [params] = useSearchParams();
  const { can } = useAuth();
  const due = params.get("view") === "due";
  const timeZone = useTimeZone();
  const [editing, setEditing] = useState<ScheduleEntry | null>(null);
  const query = useApiQuery<ScheduleEntry[]>(due ? "/schedules/due" : "/schedules", listQuery(params, due ? [] : SCHEDULE_FILTERS));
  const manage = can("schedules.manage");
  return (
    <div className="space-y-4">
      <h1 className="text-2xl font-semibold">Schedules</h1>
      <p className="text-sm text-muted-foreground">
        The schedule is worked out from asset settings; it is not a stored list. Pausing an asset, scan tags and cadence overrides are asset edits.
      </p>
      <TabLinks label="Schedule views" items={[
        { to: "/schedules", text: "All entries", current: !due },
        { to: "/schedules?view=due", text: "Due now", current: due },
      ]} />
      {!due && <Filters filters={filters} />}
      {editing && manage && <CadenceForm key={`${editing.asset_id}/${editing.tool}`} entry={editing} onClose={() => setEditing(null)} />}
      <QueryView query={query}>
        {(entries, meta) => (
          <>
            {entries.length === 0 ? <p>{due ? "Nothing is due." : "No schedule entries match."}</p> : (
              <Table caption={due ? "Entries due now" : "Schedule"}
                     headers={["Asset", "Tool", "Profile", "Environment", "Every", "Last success", "Next due", "Decision", "Reason", "Failures in a row", ...(manage ? ["Actions"] : [])]}>
                {entries.map((e) => (
                  <tr key={`${e.asset_id}/${e.tool}/${e.profile}/${e.environment}`}>
                    <td><Link className="underline" to={`/assets/${encodeURIComponent(e.asset_id)}`}>{e.asset_id}</Link></td>
                    <td>{e.tool}</td><td>{e.profile}</td><td className="capitalize">{e.environment}</td><td>{e.every}</td>
                    <td>{formatDateTime(e.last_success_at, timeZone, "Never")}</td>
                    <td>{formatDateTime(e.next_due_at, timeZone, "—")}</td>
                    <td><Badge tone={DECISION_TONE[e.decision]}>{e.decision}</Badge></td>
                    <td>{e.reason}</td><td>{e.consecutive_failures}</td>
                    {manage && <td><Button variant="ghost" onClick={() => setEditing(e)}>Change cadence</Button></td>}
                  </tr>
                ))}
              </Table>
            )}
            <Pagination meta={meta} />
          </>
        )}
      </QueryView>
    </div>
  );
}
