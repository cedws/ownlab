import { useEffect, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Navigate, Route, Routes } from "react-router";
import { request, setUnauthorizedHandler } from "./lib/api";
import type { AuthState } from "./lib/types";
import { usePrefs } from "./lib/prefs";
import { EventsProvider } from "./lib/live";
import { ConfirmProvider, Spinner, ToastProvider } from "./ui/kit";
import { Shell } from "./shell/Shell";
import { AuthScreen } from "./pages/Auth";
import { Authorize, DevicePage } from "./pages/Authorize";
import { Overview } from "./pages/Overview";
import { Workloads } from "./pages/Workloads";
import { WorkloadPage } from "./pages/Workload";
import { Snapshots } from "./pages/Snapshots";
import { Buckets, Secrets, Trash, Volumes } from "./pages/Resources";
import { PolicyPage } from "./pages/Policy";
import { EventsPage, Registry, Settings, Tailnet } from "./pages/Host";
import { SystemLogPage } from "./pages/SystemLog";
import { UserSettings } from "./pages/User";
import { Apply } from "./pages/Apply";
import { Drives } from "./pages/Drives";
import { RestartProvider } from "./pages/Config";
import { DatabasePage, Databases } from "./pages/Databases";

export function App() {
  const qc = useQueryClient();
  usePrefs(); // draw everything again when one changes
  const auth = useQuery({
    queryKey: ["auth"],
    queryFn: () => request<AuthState>("GET", "/auth/state"),
    staleTime: 60_000,
  });
  const [, force] = useState(0);
  useEffect(() => {
    setUnauthorizedHandler(() => {
      qc.invalidateQueries({ queryKey: ["auth"] });
      force((n) => n + 1);
    });
  }, [qc]);

  if (auth.isPending) {
    return (
      <div className="grid h-full place-items-center">
        <Spinner />
      </div>
    );
  }
  if (auth.error || !auth.data) {
    return (
      <div className="grid h-full place-items-center px-6 text-center">
        <div>
          <div className="label mb-2">ownlab</div>
          <div className="text-fg-2">{String(auth.error?.message ?? "The console is unavailable.")}</div>
          <button className="btn-secondary mt-4" onClick={() => auth.refetch()}>
            Retry
          </button>
        </div>
      </div>
    );
  }
  if (!auth.data.signed_in) {
    return <AuthScreen state={auth.data} />;
  }

  return (
    <ToastProvider>
      <ConfirmProvider>
        <RestartProvider>
          <EventsProvider>
            <Routes>
              <Route path="authorize" element={<Authorize />} />
              <Route path="device" element={<DevicePage />} />
              <Route element={<Shell user={auth.data.user} />}>
                <Route index element={<Overview />} />
                <Route path="p/:project" element={<Navigate to="workloads" replace />} />
                <Route path="p/:project/workloads" element={<Workloads />} />
                <Route path="p/:project/workloads/:name/*" element={<WorkloadPage />} />
                <Route path="p/:project/databases" element={<Databases />} />
                <Route path="p/:project/databases/:name/*" element={<DatabasePage />} />
                <Route path="p/:project/policy" element={<PolicyPage />} />
                <Route path="p/:project/networks" element={<Navigate to="../policy" relative="path" replace />} />
                <Route path="p/:project/volumes" element={<Volumes />} />
                <Route path="p/:project/buckets" element={<Buckets />} />
                <Route path="p/:project/secrets" element={<Secrets />} />
                <Route path="p/:project/snapshots" element={<Snapshots />} />
                <Route path="p/:project/trash" element={<Trash />} />
                <Route path="p/:project/apply" element={<Apply />} />
                <Route path="drives" element={<Drives />} />
                <Route path="registry" element={<Registry />} />
                <Route path="tailnet" element={<Tailnet />} />
                <Route path="events" element={<EventsPage />} />
                <Route path="system-log" element={<SystemLogPage />} />
                <Route path="settings" element={<Settings />} />
                <Route path="user" element={<UserSettings user={auth.data.user} />} />
                <Route path="*" element={<Navigate to="/" replace />} />
              </Route>
            </Routes>
          </EventsProvider>
        </RestartProvider>
      </ConfirmProvider>
    </ToastProvider>
  );
}
