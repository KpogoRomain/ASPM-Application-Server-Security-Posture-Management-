import { useApiQuery } from "../api/queries";
import { useAuth } from "../auth/AuthProvider";
import { lines } from "../lib/forms";
import type { ScanTool } from "../types/schemas";
import { CheckField, TextArea } from "./forms";

/** Choose scanners by name. Without access to the scanner list, tool names are typed one per line. */
export function ToolPicker({ label, value, onChange }: { label: string; value: string[]; onChange: (tools: string[]) => void }) {
  const { can } = useAuth();
  const tools = useApiQuery<ScanTool[]>("/scans/tools", undefined, can("scans.read"));
  const known = tools.data?.data;
  if (known) {
    return (
      <fieldset className="space-y-1">
        <legend className="text-sm font-medium">{label}</legend>
        {known.map((t) => (
          <CheckField key={t.tool} label={t.tool} checked={value.includes(t.tool)}
            onChange={(e) => onChange(e.target.checked ? [...value, t.tool] : value.filter((v) => v !== t.tool))} />
        ))}
      </fieldset>
    );
  }
  return <TextArea label={`${label} (tool names, one per line)`} value={value.join("\n")} onChange={(e) => onChange(lines(e.target.value))} />;
}
