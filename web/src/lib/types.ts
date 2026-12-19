// The daemon's API types (crates/ownlab-api), as JSON.

export type WorkloadKind = "container" | "vm";
export type InstanceState =
  | "pending"
  | "pulling"
  | "starting"
  | "running"
  | "stopping"
  | "exited"
  | "failed";
export type Origin = "cli" | "apply";
export type RestartPolicy = "never" | "on-failure" | "always";

export interface DaemonInfo {
  version: string;
  data_dir: string;
  issuer: string;
  s3_endpoint: string | null;
}

export interface PortMapping {
  bind?: string;
  host: number;
  guest: number;
  protocol: "tcp" | "udp";
}

export interface Mount {
  volume: string;
  path: string;
  read_only: boolean;
}

export type EnvValue = string | { secret: string };

export interface ServiceSpec {
  name: string;
  endpoints: string[];
  app_caps?: string[];
}

export interface WorkloadSpec {
  name: string;
  kind: WorkloadKind;
  image: string;
  entrypoint?: string[];
  command?: string[];
  cpus: number;
  memory: string;
  replicas: number;
  restart: RestartPolicy;
  env?: Record<string, EnvValue>;
  secrets?: string[];
  networks?: string[];
  ports?: PortMapping[];
  allow?: unknown[];
  egress?: string[];
  tailnet?: string[];
  service?: ServiceSpec;
  mounts?: Mount[];
  scratch?: unknown;
  limits?: unknown;
  buckets?: { bucket: string; access: string }[];
  nested_containers?: boolean;
  sockets?: { name: string; path: string }[];
  schedule?: string;
  timezone?: string;
  concurrency?: string;
  timeout?: string;
  [k: string]: unknown;
}

export interface InstanceAddress {
  network: string;
  ip: string;
}

export interface InstanceStatus {
  id: string;
  name: string;
  project: string;
  workload: string;
  kind: WorkloadKind;
  state: InstanceState;
  addresses: InstanceAddress[];
  started_at: string | null;
  exit_code?: number;
  restarts: number;
}

export interface WorkloadView {
  project: string;
  spec: WorkloadSpec;
  stopped: boolean;
  completed: boolean;
  origin: Origin;
  instances: InstanceStatus[];
  next_run: string | null;
  warnings?: string[];
}

export interface InstanceStats {
  project: string;
  workload: string;
  instance: string;
  kind: WorkloadKind;
  state: InstanceState;
  cpus: number;
  memory: number;
  cpu_seconds: number;
  rss: number;
  net_rx: number;
  net_tx: number;
  disk_read: number;
  disk_write: number;
  restarts: number;
}

export interface NetworkView {
  project: string;
  spec: { name: string; subnet?: string; policy: "isolated" | "open" };
  subnet: string;
  origin: Origin;
}

export interface VolumeView {
  project: string;
  spec: { name: string; size: string };
  attached_to: string | null;
  origin: Origin;
}

export interface BucketView {
  project: string;
  spec: { name: string; quota?: string };
  objects: number;
  bytes: number;
  /** (workload, access) pairs. */
  grants: [string, string][];
  origin: Origin;
}

export interface SecretView {
  project: string;
  name: string;
  updated_at: string;
}

export interface TrashedView {
  project: string;
  id: string;
  resource:
    | ({ kind: "volume" } & { name: string; size: string })
    | ({ kind: "bucket" } & { name: string; quota?: string });
  deleted_at: string;
  deleted_by: Origin;
  bytes: number;
}

export type RunStatus = "running" | "succeeded" | "failed" | "timed_out" | "skipped" | string;

export interface JobRun {
  id: string;
  project: string;
  workload: string;
  instance: string | null;
  trigger: "schedule" | "manual";
  status: RunStatus;
  started_at: string;
  finished_at: string | null;
  exit_code?: number | null;
  [k: string]: unknown;
}

export interface OwnlabEvent {
  time: string;
  project: string;
  kind: string;
  name: string;
  workload?: string;
  action: string;
  detail?: string;
}

export interface TailnetServiceStatus {
  name: string;
  project: string;
  workload: string;
  dns_name?: string | null;
  addresses: string[];
  endpoints: string[];
  instances?: number;
  error?: string | null;
}

export interface TailscaleStatus {
  enabled: boolean;
  state?: string | null;
  auth_url?: string | null;
  hostname?: string | null;
  dns_name?: string | null;
  addresses?: string[];
  advertised_routes?: string[];
  approved_routes?: string[];
  services?: TailnetServiceStatus[];
  error?: string | null;
  [k: string]: unknown;
}

export interface RegistryStatus {
  enabled: boolean;
  endpoints?: string[];
  anonymous_pull: boolean;
  tailnet_error?: string | null;
  bytes: number;
  repositories: { name: string; tags: [string, string][]; manifests: number }[];
}

export interface RegistryToken {
  name: string;
  push: boolean;
  repositories?: string[];
  created_at: string;
  expires_at: string | null;
}

export interface RegistryTokenCreated {
  token: RegistryToken;
  secret: string;
  endpoints: string[];
}

export interface PlannedChange {
  kind: string;
  name: string;
  action: "create" | "update" | "replace" | "delete" | "unchanged" | string;
  details?: string[];
}

export interface ApplyResponse {
  changes: PlannedChange[];
  applied: boolean;
}

export interface Passkey {
  id: string;
  label: string;
  created_at: string | null;
  last_used: string | null;
}

export interface AuthState {
  registered: boolean;
  signed_in: boolean;
  user: string | null;
}
