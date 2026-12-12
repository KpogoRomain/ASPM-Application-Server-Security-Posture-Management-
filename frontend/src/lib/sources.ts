import type { Meta } from "../api/client";

export const SOURCE_NAMES: Record<string, string> = {
  defectdojo: "DefectDojo", dependency_track: "Dependency-Track", wazuh: "Wazuh", docker: "Docker",
  gvm: "GVM", smtp: "SMTP", feeds: "Threat feeds", state_db: "Orchestrator state",
};

export const sourceName = (id: string) => SOURCE_NAMES[id] ?? id;

export const unavailableSources = (meta: Meta | undefined) =>
  Object.entries(meta?.sources ?? {})
    .filter(([, source]) => source.status !== "ok")
    .map(([id, source]) => ({ id, name: sourceName(id), error: source.error ?? null }));

export function aggregationText(meta: Meta | undefined): string | null {
  if (meta?.aggregation === "unique_cve_per_asset") return "CVE findings are counted once per asset.";
  if (meta?.aggregation === "per_origin") return "Findings are counted separately for each origin.";
  return null;
}
