// Specs as forms show them, and back.
//
// A form remembers what it started with, and only what was changed is
// written to the spec: everything else stays exactly as the daemon had it.

import type { Row } from "../ui/form";
import type { EnvValue, SettingValue, WorkloadSpec } from "./types";

/** Non-empty lines (or comma-separated items) of `s`. */
export const items = (s: string) =>
  s
    .split(/[\n,]/)
    .map((x) => x.trim())
    .filter(Boolean);

export const textLines = (s: string) =>
  s
    .split("\n")
    .map((x) => x.trim())
    .filter(Boolean);

/** Shell-style splitting: whitespace, with single and double quotes. */
export function shellSplit(s: string): string[] {
  const out: string[] = [];
  let cur = "";
  let q: string | null = null;
  let any = false;
  for (const c of s) {
    if (q) {
      if (c === q) q = null;
      else cur += c;
    } else if (c === "'" || c === '"') {
      q = c;
      any = true;
    } else if (/\s/.test(c)) {
      if (cur || any) out.push(cur);
      cur = "";
      any = false;
    } else cur += c;
  }
  if (q) throw new Error(`\`${s}\`: a ${q} is never closed`);
  if (cur || any) out.push(cur);
  return out;
}

/** What `shellSplit` turns back into `args`. */
export const shellJoin = (args: string[]) =>
  args
    .map((a) => (a && !/[\s'"]/.test(a) ? a : a.includes("'") ? `'${a.replaceAll("'", `'"'"'`)}'` : `'${a}'`))
    .join(" ");

// Environment

export const envRows = (env: Record<string, EnvValue> | undefined): Row[] =>
  Object.entries(env ?? {}).map(([name, v]) =>
    typeof v === "string" ? { name, kind: "value", value: v } : { name, kind: "secret", value: v.secret },
  );

export function rowsEnv(rows: Row[]): Record<string, EnvValue> {
  const env: Record<string, EnvValue> = {};
  for (const r of rows) {
    const name = (r.name ?? "").trim();
    if (!name && !r.value) continue;
    if (!name) throw new Error("an environment variable has no name");
    if (name in env) throw new Error(`environment variable \`${name}\` is set twice`);
    if (r.kind === "secret" && !r.value) throw new Error(`environment variable \`${name}\`: choose a secret`);
    env[name] = r.kind === "secret" ? { secret: r.value } : (r.value ?? "");
  }
  return env;
}

// Server settings

export const configRows = (c: Record<string, SettingValue> | undefined): Row[] =>
  Object.entries(c ?? {}).map(([name, v]) => ({ name, value: String(v) }));

export function rowsConfig(rows: Row[], before: Record<string, SettingValue> = {}): Record<string, SettingValue> {
  const out: Record<string, SettingValue> = {};
  for (const r of rows) {
    const name = (r.name ?? "").trim();
    if (!name && !r.value) continue;
    if (!name) throw new Error("a server setting has no name");
    // One that wasn't touched keeps its type.
    out[name] = name in before && String(before[name]) === r.value ? before[name] : (r.value ?? "").trim();
  }
  return out;
}

// Workloads

export interface WorkloadFields {
  name: string;
  image: string;
  entrypoint: string;
  command: string;
  cpus: string;
  memory: string;
  replicas: string;
  restart: string;
  env: Row[];
  secrets: string[];
  ports: Row[];
  mounts: Row[];
  scratch: string;
  diskBandwidth: string;
  diskIops: string;
  networkBandwidth: string;
  sockets: Row[];
  nested: boolean;
  schedule: string;
  timezone: string;
  concurrency: string;
  timeout: string;
  history: string;
  idle: string;
  disk: string;
  sshKeys: string;
  userData: string;
  serviceName: string;
  endpoints: Row[];
  appCaps: string;
}

export function workloadFields(s: Partial<WorkloadSpec>): WorkloadFields {
  const str = (v: unknown) => (v == null ? "" : String(v));
  return {
    name: str(s.name),
    image: str(s.image),
    entrypoint: shellJoin(s.entrypoint ?? []),
    command: shellJoin(s.command ?? []),
    cpus: str(s.cpus ?? 1),
    memory: str(s.memory ?? "512MiB"),
    replicas: str(s.replicas ?? 1),
    restart: s.restart ?? "on-failure",
    env: envRows(s.env),
    secrets: s.secrets ?? [],
    ports: (s.ports ?? []).map((p) => ({
      bind: str(p.bind),
      host: str(p.host),
      guest: str(p.guest),
      protocol: p.protocol,
    })),
    mounts: (s.mounts ?? []).map((m) => ({ volume: m.volume, path: m.path, mode: m.read_only ? "ro" : "rw" })),
    scratch: str(s.scratch?.size),
    diskBandwidth: str(s.limits?.disk_bandwidth),
    diskIops: str(s.limits?.disk_iops),
    networkBandwidth: str(s.limits?.network_bandwidth),
    sockets: (s.sockets ?? []).map((x) => ({ ...x })),
    nested: !!s.nested_containers,
    schedule: str(s.schedule),
    timezone: str(s.timezone),
    concurrency: str(s.concurrency ?? "forbid"),
    timeout: str(s.timeout),
    history: str(s.history),
    idle: str(s.idle),
    disk: str(s.disk),
    sshKeys: (s.ssh_keys ?? []).join("\n"),
    userData: str(s.user_data),
    serviceName: str(s.service?.name),
    endpoints: (s.service?.endpoints ?? []).map((e) => {
      const [mode, port, target] = e.split(":");
      return { mode, port, target: target ?? port };
    }),
    appCaps: (s.service?.app_caps ?? []).join("\n"),
  };
}

function integer(what: string, s: string, min = 0): number {
  if (!/^\d+$/.test(s.trim()) || +s < min) throw new Error(`${what}: \`${s}\` is not a whole number${min ? ` of at least ${min}` : ""}`);
  return +s;
}

/** Lines of a list with something in them. */
const filled = (rows: Row[], keys: string[]) => rows.filter((r) => keys.some((k) => r[k]?.trim()));

/** `base` with what differs between `before` and `f`. */
export function workloadSpec(base: WorkloadSpec, before: WorkloadFields, f: WorkloadFields): WorkloadSpec {
  const spec: WorkloadSpec = { ...base };
  const changed = (...keys: (keyof WorkloadFields)[]) =>
    keys.some((k) => JSON.stringify(f[k]) !== JSON.stringify(before[k]));
  /** Set a field, or remove it when there is nothing to set. */
  const put = (key: keyof WorkloadSpec, value: unknown) => {
    const nothing =
      value === undefined || value === "" || value === false || (Array.isArray(value) && value.length === 0) ||
      (typeof value === "object" && value !== null && Object.keys(value).length === 0);
    Object.assign(spec, { [key]: nothing ? undefined : value });
  };

  if (changed("name")) spec.name = f.name.trim();
  if (changed("image")) spec.image = f.image.trim();
  if (changed("entrypoint")) put("entrypoint", shellSplit(f.entrypoint));
  if (changed("command")) put("command", shellSplit(f.command));
  if (changed("cpus")) spec.cpus = integer("vCPUs", f.cpus, 1);
  if (changed("memory")) spec.memory = f.memory.trim();
  if (changed("replicas")) spec.replicas = integer("Replicas", f.replicas);
  if (changed("restart")) spec.restart = f.restart as WorkloadSpec["restart"];
  if (changed("env")) put("env", rowsEnv(f.env));
  if (changed("secrets")) put("secrets", f.secrets);
  if (changed("ports"))
    put(
      "ports",
      filled(f.ports, ["host", "guest", "bind"]).map((p) => ({
        ...(p.bind?.trim() && { bind: p.bind.trim() }),
        host: integer("Host port", p.host ?? "", 1),
        guest: integer("Guest port", p.guest ?? "", 1),
        protocol: p.protocol,
      })),
    );
  if (changed("mounts"))
    put(
      "mounts",
      filled(f.mounts, ["volume", "path"]).map((m) => {
        if (!m.volume) throw new Error(`choose the volume to mount on \`${m.path}\``);
        return { volume: m.volume, path: (m.path ?? "").trim(), read_only: m.mode === "ro" };
      }),
    );
  if (changed("scratch")) put("scratch", f.scratch.trim() ? { size: f.scratch.trim() } : undefined);
  if (changed("diskBandwidth", "diskIops", "networkBandwidth"))
    put("limits", {
      ...(f.diskBandwidth.trim() && { disk_bandwidth: f.diskBandwidth.trim() }),
      ...(f.diskIops.trim() && { disk_iops: integer("Disk operations", f.diskIops, 1) }),
      ...(f.networkBandwidth.trim() && { network_bandwidth: f.networkBandwidth.trim() }),
    });
  if (changed("sockets"))
    put("sockets", filled(f.sockets, ["name", "path"]).map((s) => ({ name: (s.name ?? "").trim(), path: (s.path ?? "").trim() })));
  if (changed("nested")) put("nested_containers", f.nested);
  if (changed("schedule")) put("schedule", f.schedule.trim());
  if (changed("timezone")) put("timezone", f.timezone.trim());
  if (changed("concurrency")) spec.concurrency = f.concurrency as WorkloadSpec["concurrency"];
  if (changed("timeout")) put("timeout", f.timeout.trim());
  if (changed("history")) put("history", f.history.trim() ? integer("Runs to keep", f.history) : undefined);
  if (changed("idle")) put("idle", f.idle.trim());
  if (changed("disk")) put("disk", f.disk.trim());
  if (changed("sshKeys")) put("ssh_keys", textLines(f.sshKeys));
  if (changed("userData")) put("user_data", f.userData);
  if (changed("serviceName", "endpoints", "appCaps")) {
    const endpoints = filled(f.endpoints, ["port", "target"]).map((e) => {
      const port = integer("Service port", e.port ?? "", 1);
      return `${e.mode}:${port}:${e.target?.trim() ? integer("Workload port", e.target, 1) : port}`;
    });
    const name = f.serviceName.trim();
    if (!name && endpoints.length) throw new Error("the Tailscale Service has no name");
    const app_caps = textLines(f.appCaps);
    put("service", name ? { name, endpoints, ...(app_caps.length && { app_caps }) } : undefined);
  }
  return spec;
}

/** What saving `after` over `before` does to running instances. */
export function effectOf(before: WorkloadSpec, after: WorkloadSpec): "none" | "live" | "resize" | "replace" {
  const live = ["replicas", "service", "history", "idle"];
  const size = ["cpus", "memory"];
  const keys = ([...new Set([...Object.keys(before), ...Object.keys(after)])] as (keyof WorkloadSpec)[]).filter(
    (k) => JSON.stringify(before[k]) !== JSON.stringify(after[k]),
  );
  if (!keys.length) return "none";
  if (keys.every((k) => live.includes(k))) return "live";
  return keys.every((k) => live.includes(k) || size.includes(k)) ? "resize" : "replace";
}
