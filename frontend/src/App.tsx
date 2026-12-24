import { BrowserRouter, Navigate, Route, Routes, useLocation } from "react-router-dom";

import { AppShell } from "./components/layout/AppShell";
import { AuthProvider, useAuth } from "./hooks/useAuth";
import { Actions } from "./pages/Actions";
import { Agents } from "./pages/Agents";
import { Approvals } from "./pages/Approvals";
import { AuditLogs } from "./pages/AuditLogs";
import { ExecutionDetails } from "./pages/ExecutionDetails";
import { Executions } from "./pages/Executions";
import { Login } from "./pages/Login";
import { Overview } from "./pages/Overview";
import { Recovery } from "./pages/Recovery";
import { Settings } from "./pages/Settings";

export function DashboardRoutes() {
  const { isAuthenticated } = useAuth();
  const location = useLocation();

  if (!isAuthenticated) {
    const requestedPath =
      location.pathname !== "/login" ? `${location.pathname}${location.search}` : "/";
    return (
      <Routes>
        <Route path="/login" element={<Login />} />
        <Route path="*" element={<Navigate to="/login" replace state={{ from: requestedPath }} />} />
      </Routes>
    );
  }

  const fromState = (location.state as { from?: unknown } | null)?.from;
  const redirectTarget =
    typeof fromState === "string" &&
    fromState.startsWith("/") &&
    !fromState.startsWith("//") &&
    fromState !== "/login"
      ? fromState
      : "/";

  return (
    <AppShell>
      <Routes>
        <Route path="/" element={<Overview />} />
        <Route path="/agents" element={<Agents />} />
        <Route path="/actions" element={<Actions />} />
        <Route path="/approvals" element={<Approvals />} />
        <Route path="/executions" element={<Executions />} />
        <Route path="/executions/:executionId" element={<ExecutionDetails />} />
        <Route path="/recovery" element={<Recovery />} />
        <Route path="/audit-logs" element={<AuditLogs />} />
        <Route path="/settings" element={<Settings />} />
        <Route path="/login" element={<Navigate to={redirectTarget} replace />} />
        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
    </AppShell>
  );
}

export default function App() {
  return (
    <AuthProvider>
      <BrowserRouter>
        <DashboardRoutes />
      </BrowserRouter>
    </AuthProvider>
  );
}
