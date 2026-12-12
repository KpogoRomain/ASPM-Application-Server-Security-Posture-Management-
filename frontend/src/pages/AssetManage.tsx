import { useState } from "react";
import { useWrite } from "../api/mutations";
import { Section } from "../components/data";
import { ConfirmButton, ErrorNote, SuccessNote, TextArea } from "../components/forms";
import { ToolPicker } from "../components/ToolPicker";
import { Button } from "../components/ui/button";
import { Field } from "../components/ui/field";
import { SelectField } from "../components/ui/select";
import { CRITICALITIES, diffTools, isEmpty, toAssetUpdate, toolsOf, type AssetEditForm } from "../lib/forms";
import type { Asset, AssetScanTags, AssetUpdate } from "../types/schemas";

const ASSETS = ["/assets", "/schedules", "/dashboard"] as const;

function PauseResume({ asset }: { asset: Asset }) {
  const path = `/assets/${encodeURIComponent(asset.id)}`;
  const pause = useWrite<void>((api) => api.post(`${path}/pause`), ASSETS);
  const resume = useWrite<void>((api) => api.post(`${path}/resume`), ASSETS);
  return (
    <div className="space-y-2">
      <ErrorNote error={pause.error ?? resume.error} />
      {asset.status === "paused"
        ? <Button disabled={resume.isPending} onClick={() => resume.mutate()}>Resume scanning</Button>
        : <ConfirmButton label="Pause scanning" question="Stop all scans of this asset?" disabled={pause.isPending} onConfirm={() => pause.mutate()} />}
    </div>
  );
}

function EditTargets({ asset }: { asset: Asset }) {
  const empty: AssetEditForm = {
    prod_url: asset.targets.prod_url ?? "", preprod_url: asset.targets.preprod_url ?? "", repo: asset.targets.repo ?? "", repo_ref: asset.targets.repo_ref,
    wazuh_agent: "", criticality: asset.criticality, add_images: "", remove_images: "", add_hosts: "", remove_hosts: "", add_servers: "", remove_servers: "",
  };
  const [form, setForm] = useState(empty);
  const [done, setDone] = useState(false);
  const [nothing, setNothing] = useState(false);
  const save = useWrite<AssetUpdate>((api, body) => api.patch(`/assets/${encodeURIComponent(asset.id)}`, body), ASSETS, () => { setDone(true); setForm({ ...form, wazuh_agent: "", add_images: "", remove_images: "", add_hosts: "", remove_hosts: "", add_servers: "", remove_servers: "" }); });
  const text = (key: keyof AssetEditForm) => ({ value: form[key], onChange: (e: { target: { value: string } }) => setForm({ ...form, [key]: e.target.value }) });
  return (
    <Section title="Edit targets">
      <form noValidate className="grid max-w-xl gap-3" onSubmit={(e) => {
        e.preventDefault();
        setDone(false);
        const body = toAssetUpdate(asset, form);
        setNothing(isEmpty(body));
        if (!isEmpty(body)) save.mutate(body);
      }}>
        <ErrorNote error={save.error} />
        {done && <SuccessNote>Saved. The asset list refreshes from DefectDojo.</SuccessNote>}
        {nothing && <p role="status" className="text-sm">Nothing was changed.</p>}
        <Field label="Production URL" {...text("prod_url")} />
        <Field label="Pre-production URL" {...text("preprod_url")} />
        <Field label="Repository" {...text("repo")} />
        <Field label="Repository reference" {...text("repo_ref")} />
        <SelectField label="Criticality" value={form.criticality} onChange={(e) => setForm({ ...form, criticality: e.target.value })}>
          {[...new Set<string>([asset.criticality, ...CRITICALITIES])].map((c) => <option key={c} value={c}>{c}</option>)}
        </SelectField>
        <Field label="Add Wazuh agent" {...text("wazuh_agent")} />
        <TextArea label="Add images (one per line)" {...text("add_images")} />
        <TextArea label="Remove images (one per line)" {...text("remove_images")} />
        <TextArea label="Add hosts (one per line)" {...text("add_hosts")} />
        <TextArea label="Remove hosts (one per line)" {...text("remove_hosts")} />
        <TextArea label="Add servers (one per line)" {...text("add_servers")} />
        <TextArea label="Remove servers (one per line)" {...text("remove_servers")} />
        <Button type="submit" disabled={save.isPending}>Save changes</Button>
      </form>
    </Section>
  );
}

function ScanTools({ asset }: { asset: Asset }) {
  const current = toolsOf(asset.tags);
  const [wanted, setWanted] = useState(current);
  const [done, setDone] = useState(false);
  const save = useWrite<AssetScanTags>((api, body) => api.put(`/assets/${encodeURIComponent(asset.id)}/scans`, body), ASSETS, () => setDone(true));
  const change = diffTools(current, wanted);
  return (
    <Section title="Scanners">
      <p className="text-sm">Scanned with: {current.length ? current.join(", ") : "no scanner"}. The server writes the scan tags in DefectDojo.</p>
      <form noValidate className="grid max-w-xl gap-3" onSubmit={(e) => {
        e.preventDefault();
        setDone(false);
        if (!isEmpty(change)) save.mutate(change);
      }}>
        <ErrorNote error={save.error} />
        {done && <SuccessNote>Saved.</SuccessNote>}
        <ToolPicker label="Scanners" value={wanted} onChange={setWanted} />
        <Button type="submit" disabled={save.isPending || isEmpty(change)}>Update scanners</Button>
      </form>
    </Section>
  );
}

/** Asset changes are written to DefectDojo through the server; this page only sends the request. */
export function AssetManage({ asset }: { asset: Asset }) {
  return (
    <div className="space-y-6">
      <Section title="Manage"><PauseResume asset={asset} /></Section>
      <EditTargets key={`${asset.synced_at}|${asset.criticality}`} asset={asset} />
      <ScanTools key={asset.tags.join("|")} asset={asset} />
    </div>
  );
}
