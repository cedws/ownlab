import { useQuery } from "@tanstack/react-query";
import { useLocation } from "react-router";
import { api, proj, wl } from "./api";
import type { DrivesView,
  BackupView,
  BucketView,
  ConfigView,
  DaemonInfo,
  DatabaseStats,
  DatabaseView,
  JobRun,
  PolicyView,
  RegistryStatus,
  RegistryToken,
  SecretView,
  TailscaleStatus,
  SnapshotView,
  TrashedView,
  VolumeView,
  WorkloadView,
} from "./types";

export const useInfo = () =>
  useQuery({ queryKey: ["info"], queryFn: () => api.get<DaemonInfo>("/info"), staleTime: 300_000 });

export const useConfig = () =>
  useQuery({ queryKey: ["config"], queryFn: () => api.get<ConfigView>("/config") });

export const useProjects = () =>
  useQuery({ queryKey: ["projects"], queryFn: () => api.get<string[]>("/projects") });

export const useWorkloads = (project: string) =>
  useQuery({
    queryKey: ["workloads", project],
    queryFn: () => api.get<WorkloadView[]>(`${proj(project)}/workloads`),
    // Events keep this fresh; a slow poll catches anything they miss.
    refetchInterval: 15_000,
  });

export const useWorkload = (project: string, name: string) =>
  useQuery({
    queryKey: ["workload", project, name],
    queryFn: () => api.get<WorkloadView>(wl(project, name)),
    refetchInterval: 15_000,
  });

export const useRuns = (project: string, name: string, enabled = true) =>
  useQuery({
    queryKey: ["runs", project, name],
    queryFn: () => api.get<JobRun[]>(`${wl(project, name)}/runs`),
    enabled,
  });

export const usePolicy = (project: string) =>
  useQuery({ queryKey: ["policy", project], queryFn: () => api.get<PolicyView>(`${proj(project)}/policy`) });

export const useVolumes = (project: string) =>
  useQuery({ queryKey: ["volumes", project], queryFn: () => api.get<VolumeView[]>(`${proj(project)}/volumes`) });

/** The host's drives, on ownlab OS. */
export const useDrives = (enabled = true) =>
  useQuery({ queryKey: ["drives"], queryFn: () => api.get<DrivesView>("/drives"), enabled, refetchInterval: 3000 });

export const useBuckets = (project: string) =>
  useQuery({ queryKey: ["buckets", project], queryFn: () => api.get<BucketView[]>(`${proj(project)}/buckets`) });

export const useSecrets = (project: string) =>
  useQuery({ queryKey: ["secrets", project], queryFn: () => api.get<SecretView[]>(`${proj(project)}/secrets`) });

export const useTrash = (project: string) =>
  useQuery({ queryKey: ["trash", project], queryFn: () => api.get<TrashedView[]>(`${proj(project)}/trash`) });

export const useSnapshots = (project: string) =>
  useQuery({ queryKey: ["snapshots", project], queryFn: () => api.get<SnapshotView[]>(`${proj(project)}/snapshots`) });

export const db = (project: string, name: string) =>
  `${proj(project)}/databases/${encodeURIComponent(name)}`;

export const useDatabases = (project: string) =>
  useQuery({
    queryKey: ["databases", project],
    queryFn: () => api.get<DatabaseView[]>(`${proj(project)}/databases`),
    refetchInterval: 15_000,
  });

export const useDatabase = (project: string, name: string) =>
  useQuery({
    queryKey: ["database", project, name],
    queryFn: () => api.get<DatabaseView>(db(project, name)),
    refetchInterval: 15_000,
  });

/** The server's stats, from SQL: fetched while a page shows them. */
export const useDatabaseStats = (project: string, name: string) =>
  useQuery({
    queryKey: ["database-stats", project, name],
    queryFn: () => api.get<DatabaseStats>(`${db(project, name)}/stats`),
    refetchInterval: 10_000,
  });

export const useBackups = (project: string, name?: string) =>
  useQuery({
    queryKey: ["backups", project, name ?? null],
    queryFn: () => api.get<BackupView[]>(name ? `${db(project, name)}/backups` : `${proj(project)}/backups`),
    refetchInterval: 15_000,
  });

export const useTailscale = () =>
  useQuery({
    queryKey: ["tailscale"],
    queryFn: () => api.get<TailscaleStatus>("/tailscale"),
    refetchInterval: 10_000,
  });

export const useRegistry = () =>
  useQuery({ queryKey: ["registry"], queryFn: () => api.get<RegistryStatus>("/registry") });

export const useRegistryTokens = (enabled: boolean) =>
  useQuery({
    queryKey: ["registry", "tokens"],
    queryFn: () => api.get<RegistryToken[]>("/registry/tokens"),
    enabled,
  });

/** The project in the URL, or the last one used. */
export function useCurrentProject(): string {
  const loc = useLocation();
  const m = /^\/p\/([^/]+)/.exec(loc.pathname);
  if (m) {
    const p = decodeURIComponent(m[1]);
    localStorage.setItem("ownlab.project", p);
    return p;
  }
  return localStorage.getItem("ownlab.project") || "default";
}
