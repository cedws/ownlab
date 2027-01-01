// Made by scripts/types.mjs from openapi.json; don't edit.

/** Access level of a bucket grant. */
export type Access = "read" | "write" | "read-write";

/** `POST /v1/apply` */
export type ApplyRequest = {
  /** Only compute the plan. */
  dry_run?: boolean;
  manifest: ManifestInput;
  prune?: boolean;
  /** Secret values resolved on the client (`from_env` / `from_file`). */
  secrets?: Record<string, string>;
};

export type ApplyResponse = {
  applied: boolean;
  changes: PlannedChange[];
};

/** Scheduled backups of a database. */
export type BackupPolicy = {
  /**
   * Scheduled backups to keep (older ones are deleted). Backups taken by
   * hand are kept until they are deleted.
   */
  keep: number;
  /** Cron expression, e.g. `"0 3 * * *"`. */
  schedule: string;
  /** IANA time zone for `schedule`. Defaults to the host's zone. */
  timezone?: string;
};

/** Scheduled backups of a database. */
export type BackupPolicyInput = {
  /**
   * Scheduled backups to keep (older ones are deleted). Backups taken by
   * hand are kept until they are deleted.
   */
  keep?: number;
  /** Cron expression, e.g. `"0 3 * * *"`. */
  schedule: string;
  /** IANA time zone for `schedule`. Defaults to the host's zone. */
  timezone?: string | null;
};

export type BackupStatus = "running" | "succeeded" | "failed";

export type BackupTrigger = "schedule" | "manual" | "pre-restore";

/**
 * A backup of a database: a logical dump of every database in its server
 * (`pg_dump` per database, plus roles from `pg_dumpall --globals-only`),
 * taken while it runs. Backups outlive the database they were taken from
 * and can be restored into any database of the project.
 */
export type BackupView = {
  /** Bytes stored. */
  bytes: number;
  /** The database resource it was taken from. */
  database: Name;
  /** The databases in the dump. */
  databases: string[];
  error?: string;
  finished_at: Timestamp | null;
  id: string;
  project: Name;
  /** Version of the server it was taken from. */
  server_version?: string;
  started_at: Timestamp;
  status: BackupStatus;
  trigger: BackupTrigger;
};

/** An S3 bucket. */
export type BucketSpec = {
  name: Name;
  quota?: Size;
};

/** An S3 bucket. */
export type BucketSpecInput = {
  name: Name;
  quota?: Size | null;
};

export type BucketView = {
  bytes: number;
  /** Workloads holding a grant: (workload, access). */
  grants: [Name, Access][];
  objects: number;
  origin: Origin;
  project: Name;
  spec: BucketSpec;
};

export type ChangeAction = "create" | "update" | "delete" | "replace";

/** What a scheduled job does if its previous run is still going. */
export type ConcurrencyPolicy = "allow" | "forbid" | "replace";

/**
 * `GET /v1/config`: the daemon's settings, as `config.toml` has them.
 * `PATCH` takes changes by name (`{"registry.enabled": true}`; `null`
 * removes one); `POST /v1/restart` applies them.
 */
export type ConfigView = {
  /** Why the file can't be used; `settings` are then the running ones. */
  error?: string;
  file: string;
  /** The running daemon was started with other settings. */
  restart_needed: boolean;
  settings: unknown;
};

/** `GET /v1/info` */
export type DaemonInfo = {
  /**
   * The host's CPU architecture (`x86_64`, `aarch64`): VM disk images
   * must be built for it.
   */
  arch: string;
  data_dir: string;
  /**
   * Whether the host has drives to manage (`/v1/drives`): it runs ownlab
   * OS.
   */
  drives: boolean;
  /** OIDC issuer of workload identity tokens. */
  issuer: string;
  /** S3 endpoint reachable from the host, if published. */
  s3_endpoint: string | null;
  version: string;
};

/** `GET /v1/projects/{p}/databases/{name}/credentials` */
export type DatabaseCredentials = {
  database: string;
  host: string;
  password: string;
  /** The secrets workloads can reference for them. */
  password_secret: Name;
  port: number;
  /** `postgres://user:password@host:port/database`, as workloads see it. */
  url: string;
  url_secret: Name;
  user: string;
};

/** The database server a managed database runs. */
export type DatabaseEngine = "postgres" | "timescaledb";

/**
 * A point of a database's time series (rates are per second over the
 * interval before `time`).
 */
export type DatabaseSample = {
  /** Client connections by state, and the limit. */
  active: number;
  /** Share of block reads served from shared buffers, 0..1. */
  cache_hit?: number;
  /** Committed and rolled back transactions per second. */
  commits: number;
  deadlocks: number;
  idle: number;
  idle_in_transaction: number;
  max_connections: number;
  rollbacks: number;
  /**
   * Rows read (returned) and written (inserted + updated + deleted) per
   * second.
   */
  rows_read: number;
  rows_written: number;
  /** Bytes of all databases. */
  size: number;
  /** Temporary-file bytes per second (queries spilling to disk). */
  temp_bytes: number;
  time: Timestamp;
  /** Sessions waiting on a lock. */
  waiting: number;
  /** WAL bytes written per second. */
  wal_bytes: number;
};

/**
 * A managed database: a database server in a microVM, with its data on a
 * volume, credentials in secrets, stats, and backups. Workloads of the
 * project that the policy lets reach it can connect to it.
 */
export type DatabaseSpec = {
  backup?: BackupPolicy;
  /** Server settings, passed as `-c name=value`. */
  config?: Record<string, SettingValue>;
  cpus: number;
  /**
   * The database created at first start (`POSTGRES_DB`), by default named
   * like the resource with `-` turned into `_`. Fixed when the database is
   * created.
   */
  database?: string;
  /**
   * The drive its data is stored on, on a host that runs ownlab OS; the
   * host's own disk by default. Fixed when the database is created.
   */
  drive?: Name;
  engine?: DatabaseEngine;
  /** Extra environment variables of the server. */
  env?: Record<string, EnvValue>;
  /**
   * Image to run instead of the engine's default
   * (`DatabaseEngine::default_image`). It must behave like the
   * official image (its entrypoint and `POSTGRES_*` variables).
   */
  image?: string;
  memory: Size;
  name: Name;
  /**
   * Load `pg_stat_statements` so the console can show the slowest and
   * most frequent queries.
   */
  query_stats?: boolean;
  /** Size of the data volume. It can grow, not shrink. */
  storage: Size;
  /** The superuser (`POSTGRES_USER`). Fixed when the database is created. */
  user?: string;
};

/**
 * A managed database: a database server in a microVM, with its data on a
 * volume, credentials in secrets, stats, and backups. Workloads of the
 * project that the policy lets reach it can connect to it.
 */
export type DatabaseSpecInput = {
  backup?: BackupPolicyInput | null;
  /** Server settings, passed as `-c name=value`. */
  config?: Record<string, SettingValue>;
  cpus?: number;
  /**
   * The database created at first start (`POSTGRES_DB`), by default named
   * like the resource with `-` turned into `_`. Fixed when the database is
   * created.
   */
  database?: string | null;
  /**
   * The drive its data is stored on, on a host that runs ownlab OS; the
   * host's own disk by default. Fixed when the database is created.
   */
  drive?: Name | null;
  engine?: DatabaseEngine;
  /** Extra environment variables of the server. */
  env?: Record<string, EnvValue>;
  /**
   * Image to run instead of the engine's default
   * (`DatabaseEngine::default_image`). It must behave like the
   * official image (its entrypoint and `POSTGRES_*` variables).
   */
  image?: string | null;
  memory?: Size;
  name: Name;
  /**
   * Load `pg_stat_statements` so the console can show the slowest and
   * most frequent queries.
   */
  query_stats?: boolean;
  /** Size of the data volume. It can grow, not shrink. */
  storage?: Size;
  /** The superuser (`POSTGRES_USER`). Fixed when the database is created. */
  user?: string | null;
};

/** `GET /v1/projects/{p}/databases/{name}/stats` */
export type DatabaseStats = {
  /** Sessions not idle, longest running first. */
  activity: DbSession[];
  /** Checkpoints since the stats were reset: timed, requested. */
  checkpoints?: [number, number];
  databases: DbDatabase[];
  /** Why there are no live stats (not running, can't connect, ...). */
  error?: string;
  /** Newest last, about one per 10 seconds for the last hour. */
  history: DatabaseSample[];
  /** Settings worth knowing (`shared_buffers`, `max_connections`, ...). */
  settings: [string, string][];
  started_at: Timestamp | null;
  /** From `pg_stat_statements`, when it is loaded: by total time. */
  statements: DbStatement[];
  /** Why `statements` is empty, if it is. */
  statements_note?: string;
  /** The largest tables of each database. */
  tables: DbTable[];
  version?: string;
  /** Age of the oldest transaction ID (wraparound at about 2 billion). */
  xid_age?: number;
};

/** A managed database with its server's state. */
export type DatabaseView = {
  backup_bytes: number;
  /** Backups kept for it, and their bytes. */
  backups: number;
  /** A backup or restore in progress: `backup` or `restore`. */
  busy?: string;
  /** Where to connect, from the project and the tailnet: `<name>.<project>.ownlab.internal`. */
  host: string;
  /** The server's instance, while it has one. */
  instance?: string;
  /** The newest successful backup. */
  last_backup: Timestamp | null;
  /** Next scheduled backup. */
  next_backup: Timestamp | null;
  origin: Origin;
  port: number;
  project: Name;
  spec: DatabaseSpec;
  /**
   * `running`, `starting`, `stopped`, `failed`, ... (of its instance), or
   * `restoring` while a backup is being restored.
   */
  state: string;
  /** Stopped by `ownlab stop`. */
  stopped: boolean;
  /** Server version, once the daemon has connected to it. */
  version?: string;
  /** Bytes the data volume takes on the host. */
  volume_bytes: number;
  warnings?: string[];
};

export type DbDatabase = {
  cache_hit?: number;
  commits: number;
  connections: number;
  deadlocks: number;
  name: string;
  rollbacks: number;
  size: number;
  temp_bytes: number;
};

export type DbSession = {
  application: string | null;
  client: string | null;
  database: string | null;
  pid: number;
  query: string | null;
  /**
   * Seconds since the current query (or transaction, when idle in one)
   * started.
   */
  seconds: number | null;
  state: string | null;
  user: string | null;
  /** e.g. `Lock: transactionid`. */
  wait: string | null;
};

export type DbStatement = {
  cache_hit?: number;
  calls: number;
  database: string | null;
  mean_ms: number;
  query: string;
  rows: number;
  /** Milliseconds. */
  total_ms: number;
};

export type DbTable = {
  database: string;
  dead_rows: number;
  index_scans: number;
  last_analyze: Timestamp | null;
  last_vacuum: Timestamp | null;
  /** `schema.table`. */
  name: string;
  rows: number;
  seq_scans: number;
  /** Bytes with indexes and TOAST. */
  size: number;
};

/** `POST /v1/drives/{id}/setup` */
export type DriveSetup = {
  /** What volumes call it: up to 20 characters. */
  name: Name;
};

export type DriveState = "failed" | "blank" | "used" | "setting-up" | "ready" | "locked" | "missing";

export type DriveView = {
  /** What is on a drive that is used for something else. */
  contents: string;
  /**
   * How often, since the host started, it returned something else than
   * was written to it.
   */
  corrupted: number;
  /** The kernel's name for it, e.g. `sdb`. */
  device: string;
  encrypted: boolean;
  error: string;
  /** Bytes left on a drive that is ready. */
  free: number;
  /** The drive's until it is unplugged; empty if it is missing. */
  id: string;
  model: string;
  /** What it was called when it was set up; empty if it wasn't. */
  name: string;
  serial: string;
  size: number;
  state: DriveState;
};

/**
 * `GET /v1/drives`: the disks of a host that runs ownlab OS, besides the
 * one the OS is on.
 */
export type DrivesView = {
  drives: DriveView[];
  /** What to do at the machine for the drive being set up. */
  prompt?: string;
};

/** A human-friendly duration such as `"90s"`, `"30m"`, `"1h30m"`, or `"2d"`. */
export type Duration = string;

/**
 * An allowed outbound destination: `"api.stripe.com:443"`,
 * `"10.0.0.0/8:5432/tcp"`, `"[2001:db8::/32]:443"`, `"*:53/udp"`.
 */
export type EgressRule = string;

/** An environment variable value: a literal string or a secret reference. */
export type EnvValue = string | {
  secret: Name;
};

/** Error body returned with every non-2xx response. */
export type ErrorBody = {
  error: string;
};

/** Something that happened, for `ownlab events`. */
export type Event = {
  /** What happened, e.g. `created`, `running`, `exited`, `updated`. */
  action: string;
  detail?: string;
  /** `instance`, `workload`, `network`, `volume`, `bucket`, `secret`, or `job`. */
  kind: string;
  name: string;
  project: Name;
  time: Timestamp;
  /** The workload an instance or job run belongs to. */
  workload?: Name;
};

/**
 * `POST /v1/projects/{p}/workloads/{name}/fork` and
 * `POST /v1/projects/{p}/snapshots/{name}/fork`
 */
export type ForkRequest = {
  /**
   * Which instance to fork, if the workload has several. (A snapshot is
   * of one already.)
   */
  instance?: string | null;
  /** The new workload's name. */
  name: Name;
};

/** A client that was given access. */
export type GrantView = {
  /** What it called itself, e.g. `ownlab on laptop`. */
  client: string;
  created_at: Timestamp;
  /** When it has to sign in again unless it is used before. */
  expires_at: Timestamp;
  id: string;
  /**
   * When it last renewed its access, which it does about hourly while it
   * is used.
   */
  last_used: Timestamp;
  level: Level;
  /** It can only use the MCP server. */
  mcp: boolean;
  /**
   * Only these projects, and nothing that belongs to the host; every
   * project if empty.
   */
  projects?: Name[];
};

/** A set of the project's workloads and databases. */
export type Group = {
  kind: "all";
} | {
  kind: "names";
  names: Name[];
};

/** An instance's address on one network. */
export type InstanceAddress = {
  ip: string;
  network: Name;
};

/** Lifecycle state of a single instance of a workload. */
export type InstanceState = "pending" | "pulling" | "starting" | "running" | "stopping" | "exited" | "failed";

/**
 * Resource usage of one running instance (cumulative counters; clients
 * compute rates from two samples).
 */
export type InstanceStats = {
  /** Host CPU time used by the VMM process (all vCPUs), seconds. */
  cpu_seconds: number;
  cpus: number;
  disk_read: number;
  disk_write: number;
  instance: string;
  kind: WorkloadKind;
  /** Configured guest memory, bytes. */
  memory: number;
  /** Bytes received by the guest. */
  net_rx: number;
  /** Bytes sent by the guest. */
  net_tx: number;
  project: Name;
  /** Times this instance's replica slot has been restarted. */
  restarts: number;
  /** Resident memory of the VMM process: guest memory actually touched. */
  rss: number;
  state: InstanceState;
  workload: Name;
};

/** One running (or recently exited) instance. */
export type InstanceStatus = {
  addresses: InstanceAddress[];
  exit_code?: number;
  id: string;
  kind: WorkloadKind;
  /** Short name, e.g. `api-7f3k2`. Used in DNS and identity tokens. */
  name: string;
  project: Name;
  /** Number of times this replica slot has been restarted. */
  restarts: number;
  started_at: Timestamp | null;
  state: InstanceState;
  workload: Name;
};

export type JobRun = {
  exit_code: number | null;
  finished_at: Timestamp | null;
  id: string;
  instance: string | null;
  project: Name;
  started_at: Timestamp;
  status: RunStatus;
  trigger: RunTrigger;
  workload: Name;
};

/** How much a client may do. Each level includes the ones before it. */
export type Level = "read" | "write" | "admin";

/** I/O limits of each instance. Rates are per second. */
export type Limits = {
  /** Throughput across all of the instance's disks, e.g. `"50MiB"`. */
  disk_bandwidth?: Size;
  /** I/O operations across all of the instance's disks. */
  disk_iops?: number;
  /** Throughput of each network interface, in each direction. */
  network_bandwidth?: Size;
};

/** I/O limits of each instance. Rates are per second. */
export type LimitsInput = {
  /** Throughput across all of the instance's disks, e.g. `"50MiB"`. */
  disk_bandwidth?: Size | null;
  /** I/O operations across all of the instance's disks. */
  disk_iops?: number | null;
  /** Throughput of each network interface, in each direction. */
  network_bandwidth?: Size | null;
};

/** How much a record of ownlab's own log matters. */
export type LogLevel = "error" | "warn" | "info" | "debug" | "trace";

/** Something ownlab itself logged, for `ownlab system-log`. */
export type LogRecord = {
  /** What else was said about it, by name. */
  fields?: Record<string, string>;
  level: LogLevel;
  message: string;
  /** The part of ownlab it comes from, e.g. `ownlab_daemon::instance`. */
  target: string;
  time: Timestamp;
};

/**
 * A parsed `ownlab.toml`.
 *
 * Field names are singular so that TOML arrays of tables read naturally:
 * `[[workload]]`, `[[bucket]]`.
 */
export type Manifest = {
  bucket?: BucketSpec[];
  database?: DatabaseSpec[];
  /** Who may talk to whom (`crate::policy`). Empty: nothing may. */
  policy?: string;
  project: Name;
  secret?: SecretSpec[];
  volume?: VolumeSpec[];
  workload?: WorkloadSpec[];
};

/**
 * A parsed `ownlab.toml`.
 *
 * Field names are singular so that TOML arrays of tables read naturally:
 * `[[workload]]`, `[[bucket]]`.
 */
export type ManifestInput = {
  bucket?: BucketSpecInput[];
  database?: DatabaseSpecInput[];
  /** Who may talk to whom (`crate::policy`). Empty: nothing may. */
  policy?: string;
  project?: Name;
  secret?: SecretSpecInput[];
  volume?: VolumeSpecInput[];
  workload?: WorkloadSpecInput[];
};

/** A persistent volume attached to a workload. */
export type Mount = {
  path: string;
  read_only: boolean;
  volume: Name;
};

/** A persistent volume attached to a workload. */
export type MountInput = {
  path: string;
  read_only?: boolean;
  volume: Name;
};

/** A validated resource name. */
export type Name = string;

/** Who last wrote a resource. */
export type Origin = "cli" | "apply";

/** One planned change from `ownlab diff` / `ownlab apply`. */
export type PlannedChange = {
  action: ChangeAction;
  /** Human-readable field-level details, e.g. `replicas: 1 -> 2`. */
  details?: string[];
  kind: ResourceKind;
  name: Name;
};

/** A parsed policy. */
export type Policy = {
  rules: Rule[];
};

/** A problem on one line of a policy. */
export type PolicyError = {
  line: number;
  message: string;
};

/**
 * What a policy text means, for editors: the rules that parse, and the
 * problems with the rest (syntax, and names the project doesn't have).
 */
export type PolicyParse = {
  errors: PolicyError[];
  policy: Policy;
};

/** Body of `PUT .../policy` and `POST .../policy/parse`. */
export type PolicySource = {
  source: string;
};

/** A project's policy (see `crate::policy`). */
export type PolicyView = {
  origin: Origin;
  project: Name;
  source: string;
  /**
   * The IPv6 /64 the project's instances get addresses from (out of
   * the host's prefix, which the tailnet routes), once it has any.
   */
  subnet?: string;
};

/** A port published from the host into a workload. */
export type PortMapping = {
  /**
   * Host address to bind; defaults to loopback, so exposing to the LAN
   * is an explicit decision.
   */
  bind?: string;
  /** Port inside the workload. */
  guest: number;
  /** Port on the host side. */
  host: number;
  protocol: Protocol;
};

/** A port published from the host into a workload. */
export type PortMappingInput = {
  /**
   * Host address to bind; defaults to loopback, so exposing to the LAN
   * is an explicit decision.
   */
  bind?: string | null;
  /** Port inside the workload. */
  guest: number;
  /** Port on the host side. */
  host: number;
  protocol?: Protocol;
};

/** A port, optionally with a protocol: `"5432"`, `"5432/tcp"`, `"53/udp"`. */
export type PortSpec = string;

/** Transport protocol. */
export type Protocol = "tcp" | "udp";

/** `POST /v1/registry/gc` */
export type RegistryGcReport = {
  blobs: number;
  bytes: number;
};

/** `GET /v1/registry` */
export type RegistryStatus = {
  /** Pulls without a token are allowed. */
  anonymous_pull: boolean;
  /** Bytes of all stored blobs. */
  bytes: number;
  /** `[registry] enabled` in `config.toml`. */
  enabled: boolean;
  /**
   * Where clients reach it, e.g. `localhost:5000` and the tailnet name.
   * Image references may start with any of these, or with
   * `registry.ownlab.internal`.
   */
  endpoints?: string[];
  repositories: RepositoryView[];
  /** Why it isn't served on the tailnet, if it should be. */
  tailnet_error?: string;
};

/** A new token: the secret is shown this once, never stored. */
export type RegistryTokenCreated = {
  endpoints: string[];
  secret: string;
  token: RegistryTokenView;
};

/** `POST /v1/registry/tokens` */
export type RegistryTokenSpec = {
  /** Stops working after this long. */
  expires?: Duration | null;
  name: Name;
  /** May push (and delete) as well as pull. */
  push?: boolean;
  /** Repositories it covers: names, `prefix/*`, or `*`. Empty means all. */
  repositories?: string[];
};

export type RegistryTokenView = {
  created_at: Timestamp;
  expires_at: Timestamp | null;
  name: Name;
  push: boolean;
  repositories?: string[];
};

export type RepositoryView = {
  /** Manifests stored, tagged or not. */
  manifests: number;
  name: string;
  /** Tag and manifest digest. */
  tags: [string, string][];
};

/** Kinds of top-level resources. */
export type ResourceKind = "network" | "volume" | "bucket" | "secret" | "workload" | "database" | "policy";

/** What to do when an instance exits. */
export type RestartPolicy = "never" | "on-failure" | "always";

/** `POST /v1/projects/{p}/databases/{name}/restore` */
export type RestoreBackupRequest = {
  /**
   * The backup to restore; any backup of the project, of this database
   * or another one.
   */
  backup: string;
};

/** What a restore did. */
export type RestoreReport = {
  /** A backup of the data it had before, if it was running. */
  pre_restore_backup?: string;
  /**
   * The trash entry holding the data the database had before (`ownlab
   * volume restore` brings it back).
   */
  previous_data: string;
  /** Problems `pg_restore` and `psql` reported (the restore went on). */
  warnings?: string[];
};

/** `POST /v1/projects/{p}/trash/{id}/restore` */
export type RestoreRequest = {
  /** Restore under this name instead of the original one. */
  name?: Name | null;
};

/** One rule: a line of the policy. */
export type Rule = {
  /** `<->`: the rule also holds from `to` to `from` (workloads only). */
  both?: boolean;
  from: Group;
  /** Line number in the source, from 1. */
  line: number;
  to: Target;
};

export type RunStatus = "running" | "succeeded" | "failed" | "timed-out" | "skipped" | "cancelled";

export type RunTrigger = "schedule" | "manual";

/** S3 credentials (admin or workload-scoped). */
export type S3Credentials = {
  AccessKeyId: string;
  Endpoint: string;
  Expiration?: Timestamp;
  Region: string;
  SecretAccessKey: string;
  Token?: string;
};

/** Ephemeral per-instance disk. */
export type ScratchSpec = {
  size: Size;
};

/**
 * A secret. Manifests never contain secret values: they name a source
 * that `ownlab apply` reads on the client side.
 */
export type SecretSpec = {
  /** Read the value from this environment variable of `ownlab apply`. */
  from_env?: string;
  /** Read the value from this file. */
  from_file?: string;
  name: Name;
};

/**
 * A secret. Manifests never contain secret values: they name a source
 * that `ownlab apply` reads on the client side.
 */
export type SecretSpecInput = {
  /** Read the value from this environment variable of `ownlab apply`. */
  from_env?: string | null;
  /** Read the value from this file. */
  from_file?: string | null;
  name: Name;
};

/** `PUT /v1/projects/{p}/secrets/{name}` */
export type SecretValue = {
  value: string;
};

export type SecretView = {
  /** The database that owns it. */
  database?: Name;
  name: Name;
  project: Name;
  updated_at: Timestamp;
};

/**
 * An endpoint of a Tailscale Service: `"https:443:3000"` serves HTTPS on
 * the Service's port 443 and proxies to the workload's port 3000; without
 * the last part (`"tcp:22"`) the workload's port is the same.
 */
export type ServiceEndpoint = string;

/**
 * A Tailscale Service (`svc:<name>`) a workload is served as: tailscaled
 * answers on the Service's tailnet address and proxies to the workload's
 * instances. The Service must be defined in the tailnet.
 */
export type ServiceSpec = {
  /**
   * App capabilities (from the tailnet policy's grants) to pass to HTTP
   * and HTTPS endpoints, in the `Tailscale-App-Capabilities` header.
   */
  app_caps?: string[];
  endpoints: ServiceEndpoint[];
  /** The Service's name, without `svc:`. */
  name: Name;
};

/**
 * A server setting (`postgresql.conf` parameter): TOML strings, integers,
 * and booleans are accepted as they are.
 */
export type SettingValue = boolean | number | string;

/** A size, as the schema of the fields written like this. */
export type Size = string;

/** A saved instance: its disks, its volumes, and its memory. */
export type SnapshotView = {
  /** Bytes it takes on the host. */
  bytes: number;
  created_at: Timestamp;
  /** The instance it was taken of. */
  instance: string;
  kind: WorkloadKind;
  name: Name;
  project: Name;
  /** The volumes saved with it. */
  volumes: Name[];
  workload: Name;
};

/**
 * A Unix socket in the guest, forwarded to
 * `$XDG_RUNTIME_DIR/ownlab/sockets/<project>/<workload>/<name>.sock`.
 */
export type SocketSpec = {
  name: Name;
  /** Absolute path of the socket in the guest. */
  path: string;
};

/** A workload served as a Tailscale Service. */
export type TailnetServiceStatus = {
  /**
   * Its tailnet addresses. Empty until the tailnet has approved this
   * node as a host of the Service (which must be defined there first).
   */
  addresses?: string[];
  /** Its DNS name on the tailnet, e.g. `grafana.tail1234.ts.net`. */
  dns_name?: string;
  /** `https:443:3000`, ... */
  endpoints: string[];
  error?: string;
  /** Running instances connections go to. */
  instances: number;
  /** `svc:<name>`. */
  name: string;
  project: string;
  workload: string;
};

/** The daemon's Tailscale node. */
export type TailscaleStatus = {
  addresses?: string[];
  advertised_routes?: string[];
  /** Advertised routes the tailnet admin has approved. */
  approved_routes?: string[];
  /** Open this to add the node to a tailnet. */
  auth_url?: string;
  dns_name?: string;
  enabled: boolean;
  error?: string;
  hostname?: string;
  /** Workloads served as Tailscale Services. */
  services?: TailnetServiceStatus[];
  /** tailscaled's backend state: `NeedsLogin`, `Running`, ... */
  state?: string;
};

/** `POST /v1/projects/{p}/snapshots` */
export type TakeSnapshot = {
  /** Which instance, if the workload has several. */
  instance?: string | null;
  /** What to call it; the workload's name and a random suffix by default. */
  name?: Name | null;
  workload: Name;
};

/** Where connections go. */
export type Target = {
  group: Group;
  kind: "group";
  ports: PortSpec[];
} | {
  kind: "internet";
  targets: EgressRule[];
} | {
  access: Access;
  bucket: Name;
  kind: "bucket";
};

/** An RFC 3339 time, as the schema of the fields written like this. */
export type Timestamp = string;

/**
 * A volume or bucket that was deleted: its data is kept until it is
 * purged, and it can be restored.
 */
export type TrashedResource = {
  /**
   * The drive it is stored on, on a host that runs ownlab OS; the host's
   * own disk by default. Fixed when the volume is created.
   */
  drive?: Name;
  kind: "volume";
  name: Name;
  size: Size;
} | {
  kind: "bucket";
  name: Name;
  quota?: Size;
};

/** An entry of a project's trash. */
export type TrashedView = {
  /** Bytes the kept data takes on the host. */
  bytes: number;
  deleted_at: Timestamp;
  /** Deleted by a CLI/API call or by `ownlab apply --prune`. */
  deleted_by: Origin;
  /** Identifies this entry (a name can be deleted more than once). */
  id: string;
  project: Name;
  resource: TrashedResource;
};

/** A persistent block volume. */
export type VolumeSpec = {
  /**
   * The drive it is stored on, on a host that runs ownlab OS; the host's
   * own disk by default. Fixed when the volume is created.
   */
  drive?: Name;
  name: Name;
  size: Size;
};

/** A persistent block volume. */
export type VolumeSpecInput = {
  /**
   * The drive it is stored on, on a host that runs ownlab OS; the host's
   * own disk by default. Fixed when the volume is created.
   */
  drive?: Name | null;
  name: Name;
  size: Size;
};

export type VolumeView = {
  attached_to: string | null;
  /** The database whose data it holds. */
  database?: Name;
  origin: Origin;
  project: Name;
  spec: VolumeSpec;
};

/** `GET /v1/whoami`: what the caller may do. */
export type WhoAmI = {
  /**
   * The signed-in client's name; none on the daemon's socket and in the
   * web console.
   */
  client?: string;
  level: Level;
  /**
   * Only these projects, and nothing that belongs to the host; every
   * project if empty.
   */
  projects?: Name[];
};

/** How a workload is run. */
export type WorkloadKind = "container" | "vm";

/** A workload: a container or VM, long-running or scheduled. */
export type WorkloadSpec = {
  /** Overrides the image command (containers only). */
  command?: string[];
  concurrency: ConcurrencyPolicy;
  cpus: number;
  /** Root disk size (VMs only). The base image is grown to this size. */
  disk?: Size;
  /** Overrides the image entrypoint (containers only). */
  entrypoint?: string[];
  env?: Record<string, EnvValue>;
  /** Number of past runs to keep. */
  history?: number;
  /**
   * Stop it after this long without connections, e.g. `"10m"`, and start it
   * again for the next one, which waits until it is up. Needs something
   * that wakes it: a published port or a Tailscale Service.
   */
  idle?: Duration;
  /**
   * OCI reference for containers; URL or local path of a disk image for
   * VMs.
   */
  image: string;
  kind: WorkloadKind;
  /** Disk and network throughput limits. */
  limits?: Limits;
  memory: Size;
  mounts?: Mount[];
  name: Name;
  /**
   * Prepare the guest for running containers itself (Docker, Podman,
   * ...): load the bridge, veth, and netfilter kernel modules they need.
   */
  nested_containers?: boolean;
  ports?: PortMapping[];
  replicas: number;
  restart: RestartPolicy;
  /** Cron expression. If set, the workload is a job that runs to completion. */
  schedule?: string;
  scratch?: ScratchSpec;
  /**
   * Secrets made available through the metadata service (in addition to
   * any referenced from `env`).
   */
  secrets?: Name[];
  /**
   * Serve the workload on the tailnet as a Tailscale Service, so the
   * tailnet policy can grant access to it by name.
   */
  service?: ServiceSpec;
  /**
   * Unix sockets inside the guest made available on the host, e.g. a
   * Docker daemon's API socket.
   */
  sockets?: SocketSpec[];
  /** SSH public keys injected through cloud-init (VMs only). */
  ssh_keys?: string[];
  /** Kill a run after this long, e.g. `"30m"`. */
  timeout?: Duration;
  /** IANA time zone for `schedule`. Defaults to the host's zone. */
  timezone?: string;
  /**
   * User data. Every workload can read it from the metadata service at
   * `/v1/user-data`. VMs also get it as cloud-init user-data (combined
   * with `ssh_keys` when both are set).
   */
  user_data?: string;
};

/** A workload: a container or VM, long-running or scheduled. */
export type WorkloadSpecInput = {
  /** Overrides the image command (containers only). */
  command?: string[] | null;
  concurrency?: ConcurrencyPolicy;
  cpus?: number;
  /** Root disk size (VMs only). The base image is grown to this size. */
  disk?: Size | null;
  /** Overrides the image entrypoint (containers only). */
  entrypoint?: string[] | null;
  env?: Record<string, EnvValue>;
  /** Number of past runs to keep. */
  history?: number | null;
  /**
   * Stop it after this long without connections, e.g. `"10m"`, and start it
   * again for the next one, which waits until it is up. Needs something
   * that wakes it: a published port or a Tailscale Service.
   */
  idle?: Duration | null;
  /**
   * OCI reference for containers; URL or local path of a disk image for
   * VMs.
   */
  image: string;
  kind: WorkloadKind;
  /** Disk and network throughput limits. */
  limits?: LimitsInput;
  memory?: Size;
  mounts?: MountInput[];
  name: Name;
  /**
   * Prepare the guest for running containers itself (Docker, Podman,
   * ...): load the bridge, veth, and netfilter kernel modules they need.
   */
  nested_containers?: boolean;
  ports?: PortMappingInput[];
  replicas?: number;
  restart?: RestartPolicy;
  /** Cron expression. If set, the workload is a job that runs to completion. */
  schedule?: string | null;
  scratch?: ScratchSpec | null;
  /**
   * Secrets made available through the metadata service (in addition to
   * any referenced from `env`).
   */
  secrets?: Name[];
  /**
   * Serve the workload on the tailnet as a Tailscale Service, so the
   * tailnet policy can grant access to it by name.
   */
  service?: ServiceSpec | null;
  /**
   * Unix sockets inside the guest made available on the host, e.g. a
   * Docker daemon's API socket.
   */
  sockets?: SocketSpec[];
  /** SSH public keys injected through cloud-init (VMs only). */
  ssh_keys?: string[];
  /** Kill a run after this long, e.g. `"30m"`. */
  timeout?: Duration | null;
  /** IANA time zone for `schedule`. Defaults to the host's zone. */
  timezone?: string | null;
  /**
   * User data. Every workload can read it from the metadata service at
   * `/v1/user-data`. VMs also get it as cloud-init user-data (combined
   * with `ssh_keys` when both are set).
   */
  user_data?: string | null;
};

/** A workload with its observed instances. */
export type WorkloadView = {
  /**
   * Nobody uses it, so its instances are stopped until the next
   * connection (`idle` in its spec).
   */
  asleep: boolean;
  /**
   * Ran to completion (its restart policy doesn't restart it); it is not
   * started again until it changes or is started.
   */
  completed: boolean;
  /** The database this workload runs, if it is one's server. */
  database?: Name;
  instances: InstanceStatus[];
  /** Next scheduled run, for jobs. */
  next_run: Timestamp | null;
  origin: Origin;
  project: Name;
  spec: WorkloadSpec;
  /** Stopped by `ownlab stop`: desired replicas are ignored until `start`. */
  stopped: boolean;
  /**
   * Problems that don't stop the workload, e.g. a published port the
   * host couldn't bind.
   */
  warnings?: string[];
};
