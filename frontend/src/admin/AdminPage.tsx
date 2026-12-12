import type { ReactElement } from "react";
import { Navigate, useParams } from "react-router";
import { useAuth } from "../auth/AuthProvider";
import type { PermissionId } from "../auth/permissions";
import { TabLinks } from "../components/forms";
import { NotFound } from "../pages/Placeholder";
import { AuditPanel } from "./AuditPanel";
import { IntegrationsPanel } from "./IntegrationsPanel";
import { RolesPanel } from "./RolesPanel";
import { SettingsPanel } from "./SettingsPanel";
import { UsersPanel } from "./UsersPanel";

const TABS: { key: string; text: string; permission: PermissionId; panel: () => ReactElement }[] = [
  { key: "users", text: "Users", permission: "users.read", panel: UsersPanel },
  { key: "roles", text: "Roles", permission: "roles.read", panel: RolesPanel },
  { key: "audit", text: "Audit log", permission: "audit.read", panel: AuditPanel },
  { key: "integrations", text: "Integrations", permission: "integrations.read", panel: IntegrationsPanel },
  { key: "settings", text: "Settings", permission: "settings.read", panel: SettingsPanel },
];

export function AdminPage() {
  const { tab } = useParams();
  const { can } = useAuth();
  const allowed = TABS.filter((t) => can(t.permission));
  if (!tab) return allowed[0] ? <Navigate to={`/admin/${allowed[0].key}`} replace /> : <NotFound />;
  const current = allowed.find((t) => t.key === tab);
  if (!current) return <NotFound />;
  const Panel = current.panel;
  return (
    <div className="space-y-4">
      <h1 className="text-2xl font-semibold">Administration</h1>
      <TabLinks label="Administration sections" items={allowed.map((t) => ({ to: `/admin/${t.key}`, text: t.text, current: t.key === tab }))} />
      <Panel />
    </div>
  );
}
