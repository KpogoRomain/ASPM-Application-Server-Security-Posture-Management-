import { canAny, type PermissionId } from "../auth/permissions";

export interface NavItem { path: string; label: string; anyOf: readonly PermissionId[]; step: "B" | "C" | "D" }

export const NAV_ITEMS: readonly NavItem[] = [
  { path: "/", label: "Dashboard", anyOf: ["dashboard.read"], step: "B" },
  { path: "/assets", label: "Assets", anyOf: ["assets.read"], step: "B" },
  { path: "/findings", label: "Findings", anyOf: ["findings.read"], step: "B" },
  { path: "/scans", label: "Scan Center", anyOf: ["scans.read"], step: "C" },
  { path: "/dependencies", label: "Dependencies", anyOf: ["dependencies.read"], step: "D" },
  { path: "/schedules", label: "Schedules", anyOf: ["schedules.read"], step: "D" },
  { path: "/monitoring", label: "Monitoring", anyOf: ["monitoring.read"], step: "D" },
  { path: "/reports", label: "Reports", anyOf: ["reports.read"], step: "D" },
  { path: "/commands", label: "Command Center", anyOf: ["commands.read"], step: "D" },
  { path: "/admin", label: "Administration", step: "D",
    anyOf: ["users.read", "roles.read", "audit.read", "integrations.read", "settings.read"] },
];

export const visibleNav = (granted: readonly string[]) => NAV_ITEMS.filter((item) => canAny(granted, item.anyOf));
