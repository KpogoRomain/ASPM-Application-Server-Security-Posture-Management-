import { useState } from "react";
import { useSearchParams } from "react-router";
import { useApiQuery, useTimeZone } from "../api/queries";
import { useWrite } from "../api/mutations";
import { API_BASE } from "../api/client";
import { useAuth } from "../auth/AuthProvider";
import { CommandRunView } from "../components/commandRun";
import { Badge, QueryView, Section, Table } from "../components/data";
import { Pagination } from "../components/Filters";
import { CheckField, ErrorNote } from "../components/forms";
import { Button } from "../components/ui/button";
import { Field } from "../components/ui/field";
import { SelectField } from "../components/ui/select";
import { formatDateTime } from "../lib/format";
import { reportDownloadPath } from "../lib/forms";
import { listQuery } from "../lib/listQuery";
import type { CommandRun, ReportFile, ReportGenerateRequest } from "../types/schemas";

function GenerateForm({ onStarted }: { onStarted: (runId: string) => void }) {
  const [period, setPeriod] = useState("");
  const [lang, setLang] = useState("");
  const [asOf, setAsOf] = useState("");
  const [sample, setSample] = useState(false);
  const [htmlOnly, setHtmlOnly] = useState(false);
  const [problem, setProblem] = useState<string | null>(null);
  const start = useWrite<ReportGenerateRequest, CommandRun>((api, body) => api.post("/reports", body), [], (run) => onStarted(run.id));
  return (
    <Section title="Generate a report">
      <form noValidate className="grid max-w-md gap-3" onSubmit={(e) => {
        e.preventDefault();
        if (asOf && !/^\d{4}-\d{2}-\d{2}$/.test(asOf)) { setProblem("Use the form 2026-12-31."); return; }
        setProblem(null);
        const body: ReportGenerateRequest = {};
        if (period) body.period = period as ReportGenerateRequest["period"];
        if (lang) body.lang = lang as ReportGenerateRequest["lang"];
        if (asOf) body.as_of = asOf;
        if (sample) body.sample = true;
        if (htmlOnly) body.html_only = true;
        start.mutate(body);
      }}>
        <ErrorNote error={start.error} />
        <SelectField label="Period" value={period} onChange={(e) => setPeriod(e.target.value)} hint="Left empty, the server picks its default.">
          <option value="">Default</option><option value="quarter">Quarter</option><option value="month">Month</option><option value="90d">90 days</option>
        </SelectField>
        <SelectField label="Language" value={lang} onChange={(e) => setLang(e.target.value)}>
          <option value="">Default</option><option value="en">English</option><option value="fr">French</option><option value="both">Both</option>
        </SelectField>
        <Field label="As of (date)" value={asOf} onChange={(e) => setAsOf(e.target.value)} error={problem ?? undefined} hint="Optional, like 2026-12-31." />
        <CheckField label="Sample report" hint="Marked as a sample; uses no real data." checked={sample} onChange={(e) => setSample(e.target.checked)} />
        <CheckField label="HTML only" hint="Skip the PDF." checked={htmlOnly} onChange={(e) => setHtmlOnly(e.target.checked)} />
        <Button type="submit" disabled={start.isPending}>Generate report</Button>
      </form>
    </Section>
  );
}

export function ReportsPage() {
  const [params] = useSearchParams();
  const { can } = useAuth();
  const timeZone = useTimeZone();
  const [runId, setRunId] = useState<string | null>(null);
  const query = useApiQuery<ReportFile[]>("/reports", listQuery(params, []));
  return (
    <div className="space-y-4">
      <h1 className="text-2xl font-semibold">Reports</h1>
      <p className="text-sm text-muted-foreground">Reports are files made by the server. They are sent by email only from the command line, not from this page.</p>
      {can("reports.generate") && <GenerateForm onStarted={setRunId} />}
      {runId && (
        <Section title="Report generation">
          {can("commands.read")
            ? <CommandRunView id={runId} onEnd={() => void query.refetch()} />
            : <p role="status">Generation was requested (run {runId}). Refresh the list in a minute to see the new file.</p>}
        </Section>
      )}
      <QueryView query={query}>
        {(reports, meta) => (
          <>
            {reports.length === 0 ? <p>No reports yet.</p> : (
              <Table caption="Reports" headers={["Report", "Period", "Language", "Format", "Size", "Created", ...(can("reports.download") ? ["Download"] : [])]}>
                {reports.map((r) => (
                  <tr key={r.id}>
                    <td>{r.id} {r.sample && <Badge tone="warn">sample</Badge>}</td>
                    <td>{r.period_kind}: {r.period_start} to {r.period_end}</td>
                    <td className="uppercase">{r.language}</td><td className="uppercase">{r.format}</td>
                    <td>{Math.max(1, Math.round(r.size_bytes / 1024))} KB</td>
                    <td>{formatDateTime(r.created_at, timeZone)}</td>
                    {can("reports.download") && <td><a className="underline" download href={reportDownloadPath(API_BASE, r.id)}>Download {r.id}</a></td>}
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
