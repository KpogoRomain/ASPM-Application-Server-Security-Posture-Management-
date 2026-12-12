import { lazy, type ComponentType, type ReactNode } from "react";
import { Route, Routes } from "react-router";
import { RequireAny, SessionGate } from "./auth/guards";
import { ErrorBoundary, OfflineBanner } from "./components/status";
import { AppShell } from "./layout/AppShell";
import { NAV_ITEMS } from "./layout/navigation";
import { LoginPage } from "./pages/LoginPage";
import { MfaChallengePage } from "./pages/MfaChallengePage";
import { MfaEnrollPage } from "./pages/MfaEnrollPage";
import { PasswordChangePage } from "./pages/PasswordChangePage";
import { NotFound, Placeholder } from "./pages/Placeholder";
import { SetupPage } from "./pages/SetupPage";

// Route pages load on demand, which also keeps the chart library out of the first download.
const page = <K extends string>(load: () => Promise<Record<K, ComponentType>>, name: K) =>
  lazy(async () => ({ default: (await load())[name] }));
const DashboardPage = page(() => import("./pages/DashboardPage"), "DashboardPage");
const AssetsPage = page(() => import("./pages/AssetsPage"), "AssetsPage");
const AssetDetailPage = page(() => import("./pages/AssetDetailPage"), "AssetDetailPage");
const FindingsPage = page(() => import("./pages/FindingsPage"), "FindingsPage");
const FindingDetailPage = page(() => import("./pages/FindingDetailPage"), "FindingDetailPage");
const ScansPage = page(() => import("./pages/ScansPage"), "ScansPage");
const ScanDetailPage = page(() => import("./pages/ScanDetailPage"), "ScanDetailPage");
const AssetCreatePage = page(() => import("./pages/AssetCreatePage"), "AssetCreatePage");
const DependenciesPage = page(() => import("./pages/DependenciesPage"), "DependenciesPage");
const DependencyDetailPage = page(() => import("./pages/DependencyDetailPage"), "DependencyDetailPage");
const SchedulesPage = page(() => import("./pages/SchedulesPage"), "SchedulesPage");
const MonitoringPage = page(() => import("./pages/MonitoringPage"), "MonitoringPage");
const ReportsPage = page(() => import("./pages/ReportsPage"), "ReportsPage");
const CommandsPage = page(() => import("./pages/CommandsPage"), "CommandsPage");
const CommandRunPage = page(() => import("./pages/CommandsPage"), "CommandRunPage");
const AccountPage = page(() => import("./pages/AccountPage"), "AccountPage");
const AdminPage = page(() => import("./admin/AdminPage"), "AdminPage");
const UserDetailPage = page(() => import("./admin/UserDetailPage"), "UserDetailPage");

/** The page behind every navigation entry. */
const PAGES: Record<string, ReactNode> = {
  "/": <DashboardPage />, "/assets": <AssetsPage />, "/findings": <FindingsPage />, "/scans": <ScansPage />,
  "/dependencies": <DependenciesPage />, "/schedules": <SchedulesPage />, "/monitoring": <MonitoringPage />,
  "/reports": <ReportsPage />, "/commands": <CommandsPage />, "/admin": <AdminPage />,
};
const ADMIN_PERMISSIONS = ["users.read", "roles.read", "audit.read", "integrations.read", "settings.read"] as const;

export function App() {
  return (
    <ErrorBoundary>
      <OfflineBanner />
      <AppRoutes />
    </ErrorBoundary>
  );
}

function AppRoutes() {
  return (
    <Routes>
      <Route element={<SessionGate />}>
        <Route path="/login" element={<LoginPage />} />
        <Route path="/setup" element={<SetupPage />} />
        <Route path="/mfa" element={<MfaChallengePage />} />
        <Route path="/mfa/enroll" element={<MfaEnrollPage />} />
        <Route path="/password" element={<PasswordChangePage />} />
        <Route element={<AppShell />}>
          {NAV_ITEMS.map((item) => (
            <Route key={item.path} element={<RequireAny anyOf={item.anyOf} />}>
              <Route path={item.path} element={PAGES[item.path] ?? <Placeholder title={item.label} step={item.step} />} />
            </Route>
          ))}
          <Route element={<RequireAny anyOf={["assets.manage"]} />}>
            <Route path="/assets/new" element={<AssetCreatePage />} />
          </Route>
          <Route element={<RequireAny anyOf={["assets.read"]} />}>
            <Route path="/assets/:id" element={<AssetDetailPage />} />
          </Route>
          <Route element={<RequireAny anyOf={["dependencies.read"]} />}>
            <Route path="/dependencies/:uuid" element={<DependencyDetailPage />} />
          </Route>
          <Route element={<RequireAny anyOf={["commands.read"]} />}>
            <Route path="/commands/runs/:runId" element={<CommandRunPage />} />
          </Route>
          <Route element={<RequireAny anyOf={ADMIN_PERMISSIONS} />}>
            <Route path="/admin/:tab" element={<AdminPage />} />
          </Route>
          <Route element={<RequireAny anyOf={["users.read"]} />}>
            <Route path="/admin/users/:id" element={<UserDetailPage />} />
          </Route>
          <Route path="/account" element={<AccountPage />} />
          <Route element={<RequireAny anyOf={["findings.read"]} />}>
            <Route path="/findings/:id" element={<FindingDetailPage />} />
          </Route>
          <Route element={<RequireAny anyOf={["scans.read"]} />}>
            <Route path="/scans/:id" element={<ScanDetailPage />} />
          </Route>
          <Route path="*" element={<NotFound />} />
        </Route>
      </Route>
    </Routes>
  );
}
