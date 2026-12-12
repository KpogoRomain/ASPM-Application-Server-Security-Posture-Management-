import { useState } from "react";
import { Link, useNavigate } from "react-router";
import { useWrite } from "../api/mutations";
import { ErrorNote, TextArea } from "../components/forms";
import { ToolPicker } from "../components/ToolPicker";
import { Button } from "../components/ui/button";
import { Field } from "../components/ui/field";
import { SelectField } from "../components/ui/select";
import { CRITICALITIES, lines, toAssetCreate, type AssetForm } from "../lib/forms";
import type { Asset, AssetCreate } from "../types/schemas";

const EMPTY: AssetForm = {
  name: "", kind: "app", criticality: "medium", prod_url: "", preprod_url: "", repo: "", repo_ref: "",
  images: "", hosts: "", servers: "", wazuh_agent: "", scans: "",
};

export function AssetCreatePage() {
  const navigate = useNavigate();
  const [form, setForm] = useState<AssetForm>(EMPTY);
  const [problem, setProblem] = useState<string | null>(null);
  const create = useWrite<AssetCreate, Asset>((api, body) => api.post("/assets", body), ["/assets"], (asset) => navigate(`/assets/${encodeURIComponent(asset.id)}`));
  const text = (key: keyof AssetForm) => ({ value: form[key], onChange: (e: { target: { value: string } }) => setForm({ ...form, [key]: e.target.value }) });
  return (
    <div className="space-y-4">
      <Link className="text-sm underline" to="/assets">All assets</Link>
      <h1 className="text-2xl font-semibold">Add an asset</h1>
      <p className="text-sm text-muted-foreground">The asset is created in DefectDojo, which stays the source of truth. Scanning starts only when scan tags are set.</p>
      <form noValidate className="grid max-w-xl gap-3" onSubmit={(e) => {
        e.preventDefault();
        if (!form.name.trim()) { setProblem("Required."); return; }
        setProblem(null);
        create.mutate(toAssetCreate(form));
      }}>
        <ErrorNote error={create.error} />
        <Field label="Name" error={problem ?? undefined} {...text("name")} />
        <SelectField label="Kind" value={form.kind} onChange={(e) => setForm({ ...form, kind: e.target.value as AssetForm["kind"] })}>
          <option value="app">Application</option><option value="server">Server</option>
        </SelectField>
        <SelectField label="Criticality" value={form.criticality} onChange={(e) => setForm({ ...form, criticality: e.target.value as AssetForm["criticality"] })}>
          {CRITICALITIES.map((c) => <option key={c} value={c}>{c}</option>)}
        </SelectField>
        <Field label="Production URL" {...text("prod_url")} />
        <Field label="Pre-production URL" {...text("preprod_url")} />
        <Field label="Repository" {...text("repo")} />
        <Field label="Repository reference (branch or tag)" {...text("repo_ref")} />
        <TextArea label="Container images (one per line)" {...text("images")} />
        <TextArea label="Hosts (one per line)" {...text("hosts")} />
        <TextArea label="Servers (one per line)" {...text("servers")} />
        <Field label="Wazuh agent" {...text("wazuh_agent")} />
        <ToolPicker label="Scanners" value={lines(form.scans)} onChange={(tools) => setForm({ ...form, scans: tools.join("\n") })} />
        <Button type="submit" disabled={create.isPending}>Create asset</Button>
      </form>
    </div>
  );
}
