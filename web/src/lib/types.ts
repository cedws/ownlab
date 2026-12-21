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
  /** The host's CPU architecture: VM disk images must be built for it. */
  arch?: string;
}

/** The daemon's `config.toml`. */
export interface ConfigView {
  file: string;
  settings: Record<string, unknown>;
  restart_needed: boolean;
  /** Why the file can't be used. */
  error?: string;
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
  ports?: PortMapping[];
  service?: ServiceSpec;
  mounts?: Mount[];
  scratch?: { size: string };
  limits?: { disk_bandwidth?: string; disk_iops?: number; network_bandwidth?: string };
  nested_containers?: boolean;
  sockets?: { name: string; path: string }[];
  schedule?: string;
  timezone?: string;
  concurrency?: string;
  timeout?: string;
  history?: number;
  disk?: string;
  ssh_keys?: string[];
  user_data?: string;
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
  /** The database it serves, when a database made it. */
  database?: string | null;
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

/** A project's policy (who may talk to whom), as written. */
export interface PolicyView {
  project: string;
  source: string;
  /** The subnet the project's instances get addresses from. */
  subnet?: string;
  origin: Origin;
}

export type PolicyGroup = { kind: "all" } | { kind: "names"; names: string[] };
export type PolicySource = { kind: "tailnet" } | { kind: "group"; group: PolicyGroup };
export type PolicyTarget =
  /** `ports` like "5432/tcp"; none means any port. */
  | { kind: "group"; group: PolicyGroup; ports: string[] }
  /** `targets` like "api.stripe.com:443/tcp". */
  | { kind: "internet"; targets: string[] }
  | { kind: "bucket"; bucket: string; access: "read" | "write" | "read-write" };

export interface PolicyRule {
  line: number;
  from: PolicySource;
  to: PolicyTarget;
  both?: boolean;
}

export interface PolicyParse {
  policy: { rules: PolicyRule[] };
  errors: { line: number; message: string }[];
}

export interface VolumeView {
  project: string;
  spec: { name: string; size: string };
  attached_to: string | null;
  origin: Origin;
  database?: string | null;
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
  database?: string | null;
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

// ---------------------------------------------------------------------------
// Managed databases
// ---------------------------------------------------------------------------

export type SettingValue = string | number | boolean;

export interface BackupPolicy {
  schedule: string;
  timezone?: string;
  keep?: number;
}

export interface DatabaseSpec {
  name: string;
  engine?: "postgres" | "timescaledb";
  image?: string;
  cpus?: number;
  memory?: string;
  storage?: string;
  user?: string;
  database?: string;
  config?: Record<string, SettingValue>;
  env?: Record<string, EnvValue>;
  query_stats?: boolean;
  backup?: BackupPolicy;
}

export interface DatabaseView {
  project: string;
  spec: DatabaseSpec;
  origin: Origin;
  state: string;
  instance?: string;
  stopped: boolean;
  host: string;
  port: number;
  version?: string;
  volume_bytes: number;
  backups: number;
  backup_bytes: number;
  last_backup: string | null;
  next_backup: string | null;
  busy?: string;
  warnings?: string[];
}

export interface DatabaseCredentials {
  user: string;
  password: string;
  database: string;
  host: string;
  port: number;
  url: string;
  password_secret: string;
  url_secret: string;
}

export type BackupStatus = "running" | "succeeded" | "failed";
export type BackupTrigger = "schedule" | "manual" | "pre-restore";

export interface BackupView {
  id: string;
  project: string;
  database: string;
  status: BackupStatus;
  trigger: BackupTrigger;
  started_at: string;
  finished_at: string | null;
  bytes: number;
  databases: string[];
  server_version?: string;
  error?: string;
}

export interface RestoreReport {
  previous_data: string;
  pre_restore_backup?: string;
  warnings?: string[];
}

/** Rates per second between two samples, and gauges at the second. */
export interface DatabaseSample {
  time: string;
  commits: number;
  rollbacks: number;
  cache_hit?: number;
  rows_read: number;
  rows_written: number;
  wal_bytes: number;
  temp_bytes: number;
  deadlocks: number;
  active: number;
  idle: number;
  idle_in_transaction: number;
  waiting: number;
  max_connections: number;
  size: number;
}

export interface DbDatabase {
  name: string;
  size: number;
  connections: number;
  commits: number;
  rollbacks: number;
  cache_hit?: number;
  deadlocks: number;
  temp_bytes: number;
}

export interface DbSession {
  pid: number;
  database: string | null;
  user: string | null;
  client: string | null;
  application: string | null;
  state: string | null;
  wait: string | null;
  seconds: number | null;
  query: string | null;
}

export interface DbTable {
  database: string;
  name: string;
  size: number;
  rows: number;
  dead_rows: number;
  seq_scans: number;
  index_scans: number;
  last_vacuum: string | null;
  last_analyze: string | null;
}

export interface DbStatement {
  database: string | null;
  query: string;
  calls: number;
  total_ms: number;
  mean_ms: number;
  rows: number;
  cache_hit?: number;
}

export interface DatabaseStats {
  version?: string;
  started_at: string | null;
  history: DatabaseSample[];
  databases: DbDatabase[];
  activity: DbSession[];
  tables: DbTable[];
  statements: DbStatement[];
  statements_note?: string;
  settings: [string, string][];
  /** (requested, timed) checkpoints since the stats were reset. */
  checkpoints?: [number, number];
  xid_age?: number;
  error?: string;
}
