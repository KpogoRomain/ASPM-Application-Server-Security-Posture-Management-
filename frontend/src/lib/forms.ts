import { isApiError } from "../api/errors";
import type { Asset, AssetCreate, AssetUpdate, CommandDefinition, Settings, SettingsUpdate } from "../types/schemas";

/** One value per line; blanks and repeats are dropped. */
export function lines(text: string): string[] {
  return [...new Set(text.split(/\r?\n/).map((l) => l.trim()).filter(Boolean))];
}

export interface AssetForm {
  name: string; kind: "app" | "server"; criticality: AssetCreate["criticality"];
  prod_url: string; preprod_url: string; repo: string; repo_ref: string;
  images: string; hosts: string; servers: string; wazuh_agent: string; scans: string;
}

export const CRITICALITIES = ["very high", "high", "medium", "low", "very low"] as const;

/** Only fields with a value are sent: the server rejects unknown fields and empty strings are not values. */
export function toAssetCreate(f: AssetForm): AssetCreate {
  const body: AssetCreate = { name: f.name.trim(), kind: f.kind, criticality: f.criticality };
  for (const key of ["prod_url", "preprod_url", "repo", "repo_ref", "wazuh_agent"] as const) {
    if (f[key].trim()) body[key] = f[key].trim();
  }
  for (const key of ["images", "hosts", "servers", "scans"] as const) {
    const values = lines(f[key]);
    if (values.length) body[key] = values;
  }
  return body;
}

export interface AssetEditForm {
  prod_url: string; preprod_url: string; repo: string; repo_ref: string; wazuh_agent: string; criticality: string;
  add_images: string; remove_images: string; add_hosts: string; remove_hosts: string; add_servers: string; remove_servers: string;
}

/** The change is the difference to the asset as loaded; an unchanged form sends nothing. */
export function toAssetUpdate(current: Asset, f: AssetEditForm): AssetUpdate {
  const body: AssetUpdate = {};
  const same: [keyof AssetEditForm & ("prod_url" | "preprod_url" | "repo" | "repo_ref"), string | null][] = [
    ["prod_url", current.targets.prod_url], ["preprod_url", current.targets.preprod_url],
    ["repo", current.targets.repo], ["repo_ref", current.targets.repo_ref],
  ];
  for (const [key, old] of same) {
    const value = f[key].trim();
    if (value && value !== (old ?? "")) body[key] = value;
  }
  if (f.wazuh_agent.trim() && !current.targets.wazuh_agents.includes(f.wazuh_agent.trim())) body.wazuh_agent = f.wazuh_agent.trim();
  if (f.criticality && f.criticality !== current.criticality) body.criticality = f.criticality;
  for (const key of ["add_images", "remove_images", "add_hosts", "remove_hosts", "add_servers", "remove_servers"] as const) {
    const values = lines(f[key]);
    if (values.length) body[key] = values;
  }
  return body;
}

export const isEmpty = (body: object) => Object.keys(body).length === 0;

/** A cadence is a whole number then m, h or d (30m, 12h, 7d). The check is loose on purpose: the server answers 422. */
export const cadenceProblem = (value: string): string | null =>
  /^[1-9]\d*[a-z]$/.test(value.trim()) ? null : "Use a whole number followed by m, h or d, like 30m, 12h or 7d.";

export type ParameterValues = Record<string, string | boolean>;

/** Turn what was typed into the typed parameters of a command. Optional blanks are left out. */
export function toParameters(definition: CommandDefinition, values: ParameterValues): { parameters: Record<string, unknown>; problems: Record<string, string> } {
  const parameters: Record<string, unknown> = {};
  const problems: Record<string, string> = {};
  for (const p of definition.parameters) {
    const raw = values[p.name];
    if (p.type === "boolean") { if (raw === true) parameters[p.name] = true; continue; }
    const text = typeof raw === "string" ? raw.trim() : "";
    if (!text) { if (p.required) problems[p.name] = "Required."; continue; }
    if (p.type === "integer") {
      if (!/^-?\d+$/.test(text)) problems[p.name] = "Enter a whole number.";
      else parameters[p.name] = Number(text);
    } else if (p.type === "enum") {
      if (!p.values?.includes(text)) problems[p.name] = "Choose one of the listed values.";
      else parameters[p.name] = text;
    } else parameters[p.name] = text;
  }
  return { parameters, problems };
}

/**
 * Why a command cannot be run, or null. Contract 1.2.6: the list says `available` and gives `unavailable_reason`.
 * Fallback: executing a command whose credential went away still answers 501 FEATURE_DISABLED (contract 1.2.5).
 */
export function commandUnavailable(
  definition: { available?: boolean; unavailable_reason?: string | null },
  error?: unknown,
): string | null {
  if (definition.available === false) return definition.unavailable_reason || "The server does not offer this command right now.";
  if (typeof error === "object" && error !== null && (error as { status?: unknown }).status === 501) {
    const message = (error as { message?: unknown }).message;
    return typeof message === "string" && message ? message : "The server does not offer this command right now.";
  }
  return null;
}

/** A download link for a report file: by id only, never by path. */
export const reportDownloadPath = (base: string, id: string) => `${base}/reports/${encodeURIComponent(id)}/download`;

/** key, label, smallest and largest allowed value. */
export const SETTING_NUMBERS = [
  ["session_idle_minutes", "Idle session timeout (minutes)", 1, Infinity], ["session_absolute_hours", "Longest session (hours)", 1, Infinity],
  ["password_min_length", "Minimum password length", 1, Infinity], ["lockout_threshold", "Failed sign-ins before lockout", 1, Infinity],
  ["lockout_minutes", "Lockout length (minutes)", 1, Infinity], ["audit_retention_days", "Keep audit rows for (days)", 90, 3650],
] as const;

/** Only changed settings are sent. Each must be a whole number inside its range. */
export function toSettingsUpdate(current: Settings, text: Record<(typeof SETTING_NUMBERS)[number][0], string>, mfa: boolean): { body: SettingsUpdate; problems: Record<string, string> } {
  const body: SettingsUpdate = {};
  const problems: Record<string, string> = {};
  for (const [key, , min, max] of SETTING_NUMBERS) {
    const value = text[key].trim();
    const number = Number(value);
    if (!/^\d+$/.test(value) || number < min || number > max) {
      problems[key] = max === Infinity ? `Enter a whole number of ${min} or more.` : `Enter a whole number from ${min} to ${max}.`;
    } else if (number !== current[key]) body[key] = number;
  }
  if (mfa !== current.mfa_required) body.mfa_required = mfa;
  return { body, problems };
}


/** Text of the problems the server named for a rejected request (field and message only). */
export function detailLines(error: unknown): string[] {
  if (!isApiError(error, "VALIDATION_ERROR")) return [];
  return error.details.flatMap((d) => {
    const item = d as { field?: unknown; message?: unknown };
    return typeof item.message === "string" ? [typeof item.field === "string" ? `${item.field}: ${item.message}` : item.message] : [];
  });
}

/** Tool names an asset is tagged for: the raw tags are scan:<tool>; scan:off is the pause marker, not a tool. */
export const toolsOf = (tags: string[]): string[] =>
  tags.filter((t) => t.startsWith("scan:") && t !== "scan:off").map((t) => t.slice("scan:".length));

/** What to send so that an asset ends up with exactly the wanted tools. The server writes the scan:<tool> tags. */
export function diffTools(current: string[], wanted: string[]): { add?: string[]; remove?: string[] } {
  const add = wanted.filter((t) => !current.includes(t));
  const remove = current.filter((t) => !wanted.includes(t));
  return { ...(add.length ? { add } : {}), ...(remove.length ? { remove } : {}) };
}
