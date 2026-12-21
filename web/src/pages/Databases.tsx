import { useState, type ReactNode } from "react";
import { Link, Navigate, Route, Routes, useNavigate, useParams, useSearchParams } from "react-router";
import { useQueryClient } from "@tanstack/react-query";
import { api, proj } from "../lib/api";
import { age, bytes, dateTime, nameError, parseSize, pct, rate, until } from "../lib/format";
import { useNow } from "../lib/live";
import { db, useBackups, useDatabase, useDatabaseStats, useDatabases, usePolicy, useSecrets } from "../lib/queries";
import { addRules } from "../lib/policy";
import { configRows, envRows, rowsConfig, rowsEnv } from "../lib/spec";
import type {
  BackupView,
  DatabaseCredentials,
  DatabaseSample,
  DatabaseSpec,
  DatabaseStats,
  DatabaseView,
  RestoreReport,
} from "../lib/types";
import { Check, Rows } from "../ui/form";
import { Icon } from "../ui/icons";
import {
  Badge,
  CopyButton,
  Empty,
  ErrorNote,
  Field,
  Loading,
  Menu,
  Modal,
  Note,
  Page,
  PageHeader,
  Properties,
  Section,
  Sparkline,
  StateBadge,
  Tabs,
  cx,
  useAction,
  useConfirm,
  useToast,
  Ticks,
} from "../ui/kit";
import { Console, LogView } from "../ui/term";
import { useWorkloadActions } from "./Workloads";

type Engine = "postgres" | "timescaledb";

const ENGINES: Record<Engine, { label: string; image: string; about: string; imageHint: string }> = {
  postgres: {
    label: "PostgreSQL",
    image: "cgr.dev/chainguard/postgres:latest",
    about: "The latest Postgres, from Chainguard's minimal image.",
    imageHint: "Any image built like the official `postgres` one.",
  },
  timescaledb: {
    label: "TimescaleDB",
    image: "docker.io/timescale/timescaledb:latest-pg18",
    about: "Postgres 18 with hypertables, compression, and continuous aggregates.",
    imageHint: "Any `timescale/timescaledb` image; the tag picks the Postgres version.",
  },
};

const engineOf = (s: DatabaseSpec): Engine => s.engine ?? "postgres";
const imageOf = (s: DatabaseSpec) => s.image ?? ENGINES[engineOf(s)].image;

const dbUser = (s: DatabaseSpec) => s.user ?? "postgres";
const dbName = (s: DatabaseSpec) => s.database ?? s.name.replaceAll("-", "_");

function useDatabaseActions(project: string) {
  const qc = useQueryClient();
  const act = useAction();
  const confirm = useConfirm();
  const refresh = () => {
    for (const k of ["databases", "database", "backups", "volumes", "secrets", "trash", "workloads"]) {
      qc.invalidateQueries({ queryKey: [k, project] });
    }
  };
  return {
    refresh,
    backup: (name: string) =>
      act(async () => {
        await api.post(`${db(project, name)}/backups`);
        refresh();
      }, `Backing up ${name}`),
    remove: async (name: string, then?: () => void) => {
      const ok = await confirm({
        title: `Delete database ${name}?`,
        body: (
          <>
            Its server stops and its data volume moves to the trash, where it is kept until purged. Its backups are
            kept. Workloads using its secrets must stop using them first.
          </>
        ),
        confirm: "Delete database",
        danger: true,
        typed: name,
      });
      if (!ok) return;
      if (
        await act(async () => {
          await api.del(db(project, name));
          refresh();
        }, `Deleted ${name}; its data is in the trash`)
      ) {
        then?.();
      }
    },
  };
}

function DbStateBadge({ v }: { v: DatabaseView }) {
  return (
    <span className="flex items-center gap-2">
      {v.busy === "restore" ? (
        <Badge tone="yellow" dot="pulse">
          restoring
        </Badge>
      ) : (
        <StateBadge state={v.state} />
      )}
      {v.busy === "backup" && (
        <Badge tone="blue" dot="pulse">
          backing up
        </Badge>
      )}
    </span>
  );
}

// ---------------------------------------------------------------------------
// The list
// ---------------------------------------------------------------------------

export function Databases() {
  const { project = "default" } = useParams();
  const q = useDatabases(project);
  const actions = useDatabaseActions(project);
  const nav = useNavigate();
  const now = useNow(10_000);
  const [creating, setCreating] = useState(false);
  const [editing, setEditing] = useState<DatabaseView | null>(null);
  const icon = <Icon.Database size={18} />;
  return (
    <>
      <PageHeader
        icon={icon}
        kicker={`Project · ${project}`}
        title="Databases"
        actions={
          <button className="btn-primary" onClick={() => setCreating(true)}>
            <Icon.Plus size={13} /> New database
          </button>
        }
      />
      <Page>
        {q.isPending ? (
          <Loading what="databases" />
        ) : q.error ? (
          <ErrorNote error={q.error} />
        ) : !q.data?.length ? (
          <Empty
            icon={icon}
            title="No databases"
            body="Managed Postgres: its own microVM and volume, a generated password, stats, and backups you can restore. Workloads of the project connect to it by name."
            action={
              <button className="btn-secondary" onClick={() => setCreating(true)}>
                <Icon.Plus size={13} /> New database
              </button>
            }
          />
        ) : (
          <div className="card overflow-hidden">
            <table className="table">
              <thead>
                <tr>
                  <th className="w-44">Name</th>
                  <th className="w-28">State</th>
                  <th className="w-28">Version</th>
                  <th>Connect to</th>
                  <th className="w-44">Data</th>
                  <th className="w-32">Backups</th>
                  <th className="w-32">Last backup</th>
                  <th className="w-14" />
                </tr>
              </thead>
              <tbody>
                {[...q.data]
                  .sort((a, b) => a.spec.name.localeCompare(b.spec.name))
                  .map((v) => (
                    <tr
                      key={v.spec.name}
                      className="cursor-pointer"
                      onClick={() => nav(`/p/${project}/databases/${v.spec.name}`)}
                    >
                      <td>
                        <Link
                          to={`/p/${project}/databases/${v.spec.name}`}
                          className="flex items-center gap-2 font-mono text-[12.5px] hover:underline"
                          onClick={(e) => e.stopPropagation()}
                        >
                          {v.spec.name}
                          {v.origin === "apply" && (
                            <Badge tone="purple" className="h-4 px-1 text-[9px]">
                              manifest
                            </Badge>
                          )}
                        </Link>
                      </td>
                      <td>
                        <DbStateBadge v={v} />
                      </td>
                      <td className="font-mono text-[12px] text-fg-2">
                        {engineOf(v.spec) === "timescaledb" && <span className="text-fg-4">ts · </span>}
                        {v.version ?? "—"}
                      </td>
                      <td className="font-mono text-[11.5px] text-fg-3" onClick={(e) => e.stopPropagation()}>
                        <span className="flex items-center gap-1">
                          {v.host}:{v.port}
                          <CopyButton text={`${v.host}:${v.port}`} className="size-5" />
                        </span>
                      </td>
                      <td className="font-mono text-[12px] text-fg-2">
                        {bytes(v.volume_bytes)} <span className="text-fg-4">/ {v.spec.storage ?? "10GiB"}</span>
                      </td>
                      <td className="font-mono text-[12px] text-fg-2">
                        {v.backups} <span className="text-fg-4">· {bytes(v.backup_bytes)}</span>
                      </td>
                      <td className="font-mono text-[11.5px] text-fg-3" title={dateTime(v.last_backup)}>
                        {v.last_backup ? `${age(v.last_backup, now)} ago` : "never"}
                        {v.next_backup && <div className="text-fg-4">next {until(v.next_backup, now)}</div>}
                      </td>
                      <td onClick={(e) => e.stopPropagation()}>
                        <Menu
                          items={[
                            { label: "Back up now", onClick: () => actions.backup(v.spec.name), disabled: v.state !== "running" || !!v.busy },
                            { label: "Edit", onClick: () => setEditing(v), disabled: !!v.busy },
                            { label: "Delete", danger: true, onClick: () => actions.remove(v.spec.name) },
                          ]}
                        />
                      </td>
                    </tr>
                  ))}
              </tbody>
            </table>
          </div>
        )}
      </Page>
      {creating && <DatabaseForm project={project} close={() => setCreating(false)} />}
      {editing && <DatabaseForm project={project} edit={editing} close={() => setEditing(null)} />}
    </>
  );
}

function databaseFields(s: DatabaseSpec) {
  return {
    name: s.name,
    engine: engineOf(s),
    image: s.image ?? "",
    cpus: String(s.cpus ?? 1),
    memory: s.memory ?? "1GiB",
    storage: s.storage ?? "10GiB",
    user: s.user ?? "",
    database: s.database ?? "",
    config: configRows(s.config),
    env: envRows(s.env),
    queryStats: s.query_stats !== false,
    backups: !!s.backup,
    schedule: s.backup?.schedule ?? "0 3 * * *",
    timezone: s.backup?.timezone ?? "",
    keep: String(s.backup?.keep ?? 7),
  };
}
type DatabaseFields = ReturnType<typeof databaseFields>;

/** `base` with what differs between `before` and `f`. */
function databaseSpec(base: DatabaseSpec, before: DatabaseFields, f: DatabaseFields): DatabaseSpec {
  const spec: DatabaseSpec = { ...base, name: f.name };
  const changed = (...keys: (keyof DatabaseFields)[]) =>
    keys.some((k) => JSON.stringify(f[k]) !== JSON.stringify(before[k]));
  const whole = (what: string, s: string) => {
    if (!/^[1-9]\d*$/.test(s.trim())) throw new Error(`${what}: \`${s}\` is not a whole number of at least 1`);
    return +s;
  };
  if (changed("engine")) spec.engine = f.engine;
  if (changed("image")) spec.image = f.image.trim() || undefined;
  if (changed("cpus")) spec.cpus = whole("vCPUs", f.cpus);
  if (changed("memory")) spec.memory = f.memory.trim();
  if (changed("storage")) spec.storage = f.storage.trim();
  if (changed("user")) spec.user = f.user.trim() || undefined;
  if (changed("database")) spec.database = f.database.trim() || undefined;
  if (changed("config")) spec.config = rowsConfig(f.config, base.config);
  if (changed("env")) spec.env = rowsEnv(f.env);
  if (changed("queryStats")) spec.query_stats = f.queryStats;
  if (changed("backups", "schedule", "timezone", "keep"))
    spec.backup = f.backups
      ? { schedule: f.schedule.trim(), timezone: f.timezone.trim() || undefined, keep: whole("Backups to keep", f.keep) }
      : undefined;
  return spec;
}

/** What a new database starts from: backed up every night. */
const NEW_DATABASE: DatabaseSpec = {
  name: "",
  cpus: 1,
  memory: "1GiB",
  storage: "10GiB",
  backup: { schedule: "0 3 * * *", keep: 7 },
};

function DatabaseForm({ project, edit, close }: { project: string; edit?: DatabaseView; close: () => void }) {
  const actions = useDatabaseActions(project);
  const secrets = useSecrets(project);
  const nav = useNavigate();
  const toast = useToast();
  const [base] = useState<DatabaseSpec>(() => edit?.spec ?? NEW_DATABASE);
  const [before] = useState(() => databaseFields(base));
  const [f, setF] = useState(before);
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  const set = (k: keyof typeof f) => (e: { target: { value: string } }) => setF({ ...f, [k]: e.target.value });
  const sizeError = (s: string) => (parseSize(s) == null ? "a size, like 1GiB" : undefined);
  const untouched = !!edit && JSON.stringify(f) === JSON.stringify(before);
  const onlyBackups =
    JSON.stringify({ ...f, backups: 0, schedule: 0, timezone: 0, keep: 0 }) ===
    JSON.stringify({ ...before, backups: 0, schedule: 0, timezone: 0, keep: 0 });
  const invalid = busy || untouched || !f.name || !!nameError(f.name) || !!sizeError(f.memory) || !!sizeError(f.storage);

  const go = async () => {
    if (invalid) return;
    setBusy(true);
    setError(null);
    try {
      const spec = databaseSpec(base, before, f);
      if (edit) {
        await api.put(db(project, spec.name), spec);
        toast("ok", `Saved ${spec.name}`);
      } else {
        await api.post(`${proj(project)}/databases`, spec);
      }
      actions.refresh();
      close();
      if (!edit) nav(`/p/${project}/databases/${f.name}`);
    } catch (e) {
      setError(e);
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal
      open
      wide
      onClose={close}
      title={edit ? `Edit ${edit.spec.name}` : "New database"}
      footer={
        <>
          {edit && !untouched && (
            <span className="mr-auto text-[12px] text-fg-3">
              {onlyBackups ? "The server keeps running." : "The server restarts, which cuts its connections."}
            </span>
          )}
          <button className="btn-secondary" onClick={close}>
            Cancel
          </button>
          <button
            className="btn-primary"
            disabled={invalid}
            onClick={go}
          >
            {edit ? "Save" : "Create"}
          </button>
        </>
      }
    >
      <form
        onSubmit={(e) => {
          e.preventDefault();
          go();
        }}
      >
        {edit?.origin === "apply" && (
          <div className="mb-4">
            <Note tone="blue">
              This database came from a manifest file. The file isn't changed: applying it again undoes what you save
              here, unless you copy the project's current manifest from its Manifest page first.
            </Note>
          </div>
        )}
        {!edit && (
          <div className="mb-5 grid grid-cols-2 gap-2">
            {(Object.keys(ENGINES) as Engine[]).map((k) => (
              <button
                key={k}
                type="button"
                className={cx(
                  "flex items-start gap-3 rounded-[4px] border p-3 text-left transition-colors",
                  f.engine === k ? "border-accent-line bg-accent-bg" : "border-line-strong hover:border-fg-4",
                )}
                onClick={() => setF({ ...f, engine: k })}
              >
                <span className={f.engine === k ? "text-accent" : "text-fg-3"}>
                  <Icon.Database size={18} />
                </span>
                <span>
                  <span className="block font-medium">{ENGINES[k].label}</span>
                  <span className="block text-[12px] text-fg-3">{ENGINES[k].about}</span>
                </span>
              </button>
            ))}
          </div>
        )}
        <div className="grid grid-cols-2 gap-x-4">
          {!edit && (
            <Field label="Name" error={nameError(f.name)} hint={f.name && `Workloads connect to ${f.name}.<network>.ownlab.internal:5432`}>
              {(id) => <input id={id} className="input-mono" autoFocus value={f.name} onChange={(e) => setF({ ...f, name: e.target.value.toLowerCase() })} placeholder="app-db" />}
            </Field>
          )}
          <Field label="Image" hint={ENGINES[f.engine].imageHint}>
            {(id) => <input id={id} className="input-mono" value={f.image} onChange={set("image")} placeholder={ENGINES[f.engine].image} />}
          </Field>
          <Field label="vCPUs">{(id) => <input id={id} className="input-mono" value={f.cpus} onChange={set("cpus")} />}</Field>
          <Field label="Memory" error={sizeError(f.memory)}>
            {(id) => <input id={id} className="input-mono" value={f.memory} onChange={set("memory")} />}
          </Field>
          <Field label="Storage" hint="The data volume's size. It can grow later, not shrink." error={sizeError(f.storage)}>
            {(id) => <input id={id} className="input-mono" value={f.storage} onChange={set("storage")} />}
          </Field>
        </div>
        <Check label="Back up on a schedule" checked={f.backups} onChange={(backups) => setF({ ...f, backups })} />
        {f.backups && (
          <div className="grid grid-cols-3 gap-x-4">
            <Field label="Schedule" hint="Cron">
              {(id) => <input id={id} className="input-mono" value={f.schedule} onChange={set("schedule")} />}
            </Field>
            <Field label="Time zone" hint="Defaults to the host's">
              {(id) => <input id={id} className="input-mono" value={f.timezone} onChange={set("timezone")} placeholder="Europe/London" />}
            </Field>
            <Field label="Keep" hint="Older scheduled backups are deleted">
              {(id) => <input id={id} type="number" min={1} className="input-mono" value={f.keep} onChange={set("keep")} />}
            </Field>
          </div>
        )}
        <Rows
          label="Server settings"
          hint="Passed to postgres as `-c` options."
          add="Add setting"
          columns={[
            { key: "name", placeholder: "max_connections", width: "w-64" },
            { key: "value", placeholder: "200" },
          ]}
          rows={f.config}
          onChange={(config) => setF({ ...f, config })}
        />
        <Rows
          label="Environment"
          add="Add variable"
          fresh={{ kind: "value" }}
          columns={(r) => [
            { key: "name", placeholder: "NAME", width: "w-52" },
            { key: "kind", width: "w-24", options: [{ value: "value", label: "value" }, { value: "secret", label: "secret" }] },
            r.kind === "secret"
              ? { key: "value", options: (secrets.data ?? []).map((s) => ({ value: s.name, label: s.name })), placeholder: "choose a secret" }
              : { key: "value", multiline: true },
          ]}
          rows={f.env}
          onChange={(env) => setF({ ...f, env })}
        />
        <Check
          label="Query stats (load pg_stat_statements)"
          checked={f.queryStats}
          onChange={(queryStats) => setF({ ...f, queryStats })}
        />
        {!edit && (
          <div className="grid grid-cols-2 gap-x-4">
            <Field label="User" hint="The superuser. Fixed once created.">
              {(id) => <input id={id} className="input-mono" value={f.user} onChange={set("user")} placeholder="postgres" />}
            </Field>
            <Field label="Database" hint="Made at first start. Fixed once created.">
              {(id) => <input id={id} className="input-mono" value={f.database} onChange={set("database")} placeholder={f.name.replaceAll("-", "_") || "(the name)"} />}
            </Field>
          </div>
        )}
        <button type="submit" hidden />
      </form>
      {error != null && <ErrorNote error={error} />}
    </Modal>
  );
}

// ---------------------------------------------------------------------------
// One database
// ---------------------------------------------------------------------------

export function DatabasePage() {
  const { project = "default", name = "" } = useParams();
  const q = useDatabase(project, name);
  const actions = useDatabaseActions(project);
  const server = useWorkloadActions(project);
  const nav = useNavigate();
  const base = `/p/${encodeURIComponent(project)}/databases/${encodeURIComponent(name)}`;

  // `?edit` opens the form, from any tab.
  const [params, setParams] = useSearchParams();
  const setEdit = (on: boolean) =>
    setParams(
      (p) => {
        if (on) p.set("edit", "");
        else p.delete("edit");
        return p;
      },
      { replace: true },
    );

  if (q.isPending) return <Page><Loading what={name} /></Page>;
  if (q.error || !q.data) {
    return (
      <Page>
        <ErrorNote error={q.error ?? new Error("not found")} />
      </Page>
    );
  }
  const v = q.data;
  const running = v.state === "running" && !v.busy;

  return (
    <>
      <PageHeader
        icon={<Icon.Database size={18} />}
        kicker={`${engineOf(v.spec) === "timescaledb" ? "TimescaleDB · " : ""}Postgres${v.version ? ` ${v.version}` : ""} · ${project}`}
        title={
          <span className="flex items-center gap-3">
            <span className="font-mono">{v.spec.name}</span>
            <DbStateBadge v={v} />
          </span>
        }
        actions={
          <>
            <button className="btn-secondary" disabled={!running} onClick={() => actions.backup(name)}>
              <Icon.Download size={12} /> Back up now
            </button>
            {v.stopped ? (
              <button className="btn-secondary" disabled={!!v.busy} onClick={() => server.start(name)}>
                <Icon.Play size={12} /> Start
              </button>
            ) : (
              <button className="btn-secondary" disabled={!!v.busy} onClick={() => server.stop(name)}>
                <Icon.Stop size={12} /> Stop
              </button>
            )}
            <button className="btn-secondary" disabled={!!v.busy} onClick={() => setEdit(true)}>
              Edit
            </button>
            <button className="btn-danger" onClick={() => actions.remove(name, () => nav(`/p/${project}/databases`))}>
              Delete
            </button>
          </>
        }
      >
        <Tabs
          tabs={[
            { to: base, label: "Overview", end: true },
            { to: `${base}/queries`, label: "Queries" },
            { to: `${base}/tables`, label: "Tables" },
            { to: `${base}/activity`, label: "Activity" },
            { to: `${base}/backups`, label: "Backups", count: v.backups },
            { to: `${base}/settings`, label: "Settings" },
            { to: `${base}/logs`, label: "Logs" },
            { to: `${base}/psql`, label: "psql" },
          ]}
        />
      </PageHeader>
      <Routes>
        <Route index element={<OverviewTab v={v} />} />
        <Route path="queries" element={<QueriesTab v={v} />} />
        <Route path="tables" element={<TablesTab v={v} />} />
        <Route path="activity" element={<ActivityTab v={v} />} />
        <Route path="backups" element={<BackupsTab v={v} />} />
        <Route path="settings" element={<SettingsTab v={v} />} />
        <Route
          path="logs"
          element={
            <Page>
              <LogView project={project} workload={name} />
            </Page>
          }
        />
        <Route path="psql" element={<PsqlTab v={v} />} />
        <Route path="*" element={<Navigate to={base} replace />} />
      </Routes>
      {params.has("edit") && <DatabaseForm key={name} project={project} edit={v} close={() => setEdit(false)} />}
    </>
  );
}

/** Stats for a tab, with the reason when there are none. */
function useStatsFor(v: DatabaseView) {
  const q = useDatabaseStats(v.project, v.spec.name);
  const note = q.data?.error ? (
    <div className="mb-6">
      <Note tone="blue">{q.data.error}</Note>
    </div>
  ) : null;
  return { q, s: q.data, note };
}

function Metric({
  label,
  value,
  sub,
  values,
  max,
}: {
  label: string;
  value: ReactNode;
  sub?: ReactNode;
  values: number[];
  max?: number;
}) {
  return (
    <div className="card px-4 py-3">
      <div className="flex items-center justify-between gap-2">
        <span className="label">{label}</span>
        <span className="truncate font-mono text-[11px] text-fg-4">{sub}</span>
      </div>
      <div className="mt-2 font-mono text-[18px] leading-none">{value}</div>
      <Sparkline values={values} max={max} width={260} height={36} className="mt-3 w-full" />
    </div>
  );
}

const num = (n: number | null | undefined, digits = 1) =>
  n == null || !isFinite(n) ? "—" : n >= 1000 ? Math.round(n).toLocaleString() : n.toFixed(n < 10 ? digits : 0);

function Metrics({ h, s }: { h: DatabaseSample[]; s?: DatabaseStats }) {
  const last = h[h.length - 1];
  const conns = (x: DatabaseSample) => x.active + x.idle + x.idle_in_transaction;
  return (
    <div className="mb-8 grid grid-cols-2 gap-3 xl:grid-cols-4">
      <Metric
        label="Connections"
        value={last ? `${conns(last)}` : "—"}
        sub={last ? `${last.active} active · max ${last.max_connections}` : ""}
        values={h.map(conns)}
        max={last?.max_connections}
      />
      <Metric
        label="Transactions"
        value={last ? `${num(last.commits + last.rollbacks)}/s` : "—"}
        sub={last && last.rollbacks > 0 ? `${num(last.rollbacks)}/s rolled back` : ""}
        values={h.map((x) => x.commits + x.rollbacks)}
      />
      <Metric
        label="Cache hit"
        value={last?.cache_hit != null ? pct(last.cache_hit * 100) : "—"}
        sub="of block reads"
        values={h.map((x) => (x.cache_hit ?? 1) * 100)}
        max={100}
      />
      <Metric
        label="Rows"
        value={last ? `${num(last.rows_read + last.rows_written)}/s` : "—"}
        sub={last ? `r ${num(last.rows_read)} · w ${num(last.rows_written)}` : ""}
        values={h.map((x) => x.rows_read + x.rows_written)}
      />
      <Metric label="WAL" value={last ? rate(last.wal_bytes) : "—"} sub="written" values={h.map((x) => x.wal_bytes)} />
      <Metric
        label="Temp files"
        value={last ? rate(last.temp_bytes) : "—"}
        sub="queries spilling to disk"
        values={h.map((x) => x.temp_bytes)}
      />
      <Metric
        label="Lock waits"
        value={last ? `${last.waiting}` : "—"}
        sub={last && last.deadlocks > 0 ? `${num(last.deadlocks, 2)} deadlocks/s` : "sessions waiting"}
        values={h.map((x) => x.waiting)}
      />
      <Metric
        label="Size"
        value={last ? bytes(last.size) : "—"}
        sub={s?.xid_age != null ? `xid age ${(s.xid_age / 1e6).toFixed(1)}M` : "all databases"}
        values={h.map((x) => x.size)}
      />
    </div>
  );
}

function OverviewTab({ v }: { v: DatabaseView }) {
  const { s, note } = useStatsFor(v);
  const now = useNow(10_000);
  const spec = v.spec;
  const h = s?.history ?? [];
  return (
    <Page>
      {(v.warnings?.length ?? 0) > 0 && (
        <div className="mb-6 space-y-2">
          {v.warnings!.map((x) => (
            <Note key={x}>{x}</Note>
          ))}
        </div>
      )}
      {note}
      <Metrics h={h} s={s} />

      <ConnectSection v={v} />

      {s && s.databases.length > 0 && (
        <Section title={`Databases · ${s.databases.length}`}>
          <div className="card overflow-hidden">
            <table className="table">
              <thead>
                <tr>
                  <th>Database</th>
                  <th className="w-28">Size</th>
                  <th className="w-28">Connections</th>
                  <th className="w-28">Commits</th>
                  <th className="w-28">Rollbacks</th>
                  <th className="w-24">Cache hit</th>
                  <th className="w-24">Deadlocks</th>
                  <th className="w-28">Temp files</th>
                </tr>
              </thead>
              <tbody>
                {s.databases.map((d) => (
                  <tr key={d.name}>
                    <td className="font-mono text-[12.5px]">{d.name}</td>
                    <td className="font-mono text-[12px] text-fg-2">{bytes(d.size)}</td>
                    <td className="font-mono text-[12px] text-fg-2">{d.connections}</td>
                    <td className="font-mono text-[12px] text-fg-3">{d.commits.toLocaleString()}</td>
                    <td className={cx("font-mono text-[12px]", d.rollbacks > 0 ? "text-warn" : "text-fg-3")}>
                      {d.rollbacks.toLocaleString()}
                    </td>
                    <td className="font-mono text-[12px] text-fg-3">{d.cache_hit != null ? pct(d.cache_hit * 100) : "—"}</td>
                    <td className={cx("font-mono text-[12px]", d.deadlocks > 0 ? "text-err" : "text-fg-3")}>{d.deadlocks}</td>
                    <td className="font-mono text-[12px] text-fg-3">{bytes(d.temp_bytes)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Section>
      )}

      <Section title="Server">
        <Properties
          rows={[
            ["Image", <span className="font-mono text-[12px]">{imageOf(spec)}</span>],
            ["Version", v.version ?? null],
            ["Size", `${spec.cpus ?? 1} vCPU · ${spec.memory ?? "1GiB"}`],
            ["Storage", `${bytes(v.volume_bytes)} used of ${spec.storage ?? "10GiB"}`],
            ["Up since", s?.started_at ? <span title={dateTime(s.started_at)}>{age(s.started_at, now)}</span> : null],
            ["Instance", v.instance ? (
              <Link className="font-mono text-[12px] hover:underline" to={`/p/${v.project}/workloads/${spec.name}`}>
                {v.instance}
              </Link>
            ) : null],
            [
              "Backups",
              spec.backup
                ? `${spec.backup.schedule}${spec.backup.timezone ? ` (${spec.backup.timezone})` : " UTC"} · keep ${spec.backup.keep ?? 7} · next ${until(v.next_backup, now)}`
                : "by hand only",
            ],
            ["Checkpoints", s?.checkpoints ? `${s.checkpoints[1]} timed · ${s.checkpoints[0]} requested` : null],
            ["Query stats", spec.query_stats === false ? "off" : "pg_stat_statements"],
            ["Managed by", v.origin === "apply" ? "manifest (ownlab apply)" : "CLI / console"],
          ]}
        />
      </Section>
    </Page>
  );
}

function ConnectSection({ v }: { v: DatabaseView }) {
  const [creds, setCreds] = useState<DatabaseCredentials | null>(null);
  const act = useAction();
  const reveal = () =>
    act(async () => setCreds(await api.get<DatabaseCredentials>(`${db(v.project, v.spec.name)}/credentials`)));
  const spec = v.spec;
  const urlSecret = `${spec.name}-url`;
  const masked = `postgres://${dbUser(spec)}:••••••••@${v.host}:${v.port}/${dbName(spec)}`;
  const policy = usePolicy(v.project);
  const qc = useQueryClient();
  const tailnetRule = `tailnet -> ${spec.name}:${v.port}`;
  const onTailnet = policy.data?.source.split("\n").some((l) => l.trim() === tailnetRule);
  const tailnetHost = `${spec.name}.${v.project}.ownlab.internal:${v.port}`;
  return (
    <Section
      title="Connect"
      actions={
        creds ? (
          <button className="btn-ghost btn-sm" onClick={() => setCreds(null)}>
            Hide password
          </button>
        ) : (
          <button className="btn-ghost btn-sm" onClick={reveal}>
            <Icon.Key size={12} /> Show password
          </button>
        )
      }
    >
      <Properties
        rows={[
          [
            "URL",
            <span className="flex items-center gap-1 font-mono text-[12px]">
              <span className="truncate">{creds ? creds.url : masked}</span>
              {creds && <CopyButton text={creds.url} className="size-5" />}
            </span>,
          ],
          [
            "Host",
            <span className="flex items-center gap-1 font-mono text-[12px]">
              {v.host}:{v.port}
              <CopyButton text={v.host} className="size-5" />
            </span>,
          ],
          ["User", <span className="font-mono text-[12px]">{dbUser(spec)}</span>],
          ["Database", <span className="font-mono text-[12px]">{dbName(spec)}</span>],
          [
            "Secrets",
            <span className="font-mono text-[12px]">
              {spec.name}-password · {urlSecret}
            </span>,
          ],
          [
            "Tailnet",
            onTailnet ? (
              <span className="flex items-center gap-1 font-mono text-[12px]">
                {tailnetHost}
                <CopyButton text={tailnetHost} className="size-5" />
              </span>
            ) : (
              <span className="flex items-center gap-2 text-fg-3">
                not reachable
                <button
                  className="btn-ghost btn-sm"
                  onClick={() =>
                    act(async () => {
                      await addRules(v.project, [tailnetRule]);
                      qc.invalidateQueries({ queryKey: ["policy", v.project] });
                    }, `Allowed ${tailnetRule}`)
                  }
                >
                  Allow from the tailnet
                </button>
              </span>
            ),
          ],
        ]}
      />
      <div className="mt-3 flex items-center gap-2 text-[12px] text-fg-3">
        <span>
          Workloads the{" "}
          <Link to={`/p/${encodeURIComponent(v.project)}/policy?focus=${encodeURIComponent(spec.name)}`} className="text-accent hover:underline">
            policy
          </Link>{" "}
          lets in (<code className="font-mono">app -&gt; {spec.name}:{v.port}</code>) can connect; pass them the URL as a secret:
        </span>
        <code className="rounded-[3px] bg-panel px-1.5 py-0.5 font-mono text-[11.5px] text-fg-2">
          -e DATABASE_URL@secret={urlSecret}
        </code>
        <CopyButton text={`-e DATABASE_URL@secret=${urlSecret}`} className="size-5" />
      </div>
    </Section>
  );
}

function StatsTab({
  v,
  children,
}: {
  v: DatabaseView;
  children: (s: DatabaseStats) => ReactNode;
}) {
  const { q, s, note } = useStatsFor(v);
  return (
    <Page>
      {q.isPending ? <Loading what="stats" /> : q.error ? <ErrorNote error={q.error} /> : (
        <>
          {note}
          {s && children(s)}
        </>
      )}
    </Page>
  );
}

function QueriesTab({ v }: { v: DatabaseView }) {
  const [sort, setSort] = useState<"total_ms" | "mean_ms" | "calls">("total_ms");
  return (
    <StatsTab v={v}>
      {(s) =>
        s.statements.length === 0 ? (
          <Empty
            icon={<Icon.Search />}
            title="No query stats"
            body={s.statements_note ?? "Statements show up here once clients run some."}
          />
        ) : (
          <>
            <div className="mb-3 flex items-center justify-between">
              <p className="text-fg-3">
                The costliest statements since the stats were reset, from pg_stat_statements (normalized: constants
                are <span className="font-mono">$1</span>, <span className="font-mono">$2</span>, …).
              </p>
              <div className="flex rounded-[3px] border border-line-strong p-0.5">
                {(
                  [
                    ["total_ms", "Total time"],
                    ["mean_ms", "Mean time"],
                    ["calls", "Calls"],
                  ] as const
                ).map(([k, label]) => (
                  <button
                    key={k}
                    className={cx(
                      "h-7 rounded-[2px] px-3 font-mono text-[10.5px] uppercase tracking-[0.06em]",
                      sort === k ? "bg-hover text-fg" : "text-fg-3 hover:text-fg-2",
                    )}
                    onClick={() => setSort(k)}
                  >
                    {label}
                  </button>
                ))}
              </div>
            </div>
            <div className="card overflow-hidden">
              <table className="table">
                <thead>
                  <tr>
                    <th>Query</th>
                    <th className="w-32">Database</th>
                    <th className="w-24 text-right">Calls</th>
                    <th className="w-24 text-right">Total</th>
                    <th className="w-24 text-right">Mean</th>
                    <th className="w-24 text-right">Rows</th>
                    <th className="w-24 text-right">Cache hit</th>
                  </tr>
                </thead>
                <tbody>
                  {[...s.statements]
                    .sort((a, b) => b[sort] - a[sort])
                    .map((q, i) => (
                      <tr key={i}>
                        <td className="max-w-[560px]">
                          <div className="truncate font-mono text-[11.5px] text-fg-2" title={q.query}>
                            {q.query.replace(/\s+/g, " ")}
                          </div>
                        </td>
                        <td className="font-mono text-[11.5px] text-fg-3">{q.database ?? "—"}</td>
                        <td className="text-right font-mono text-[12px] text-fg-2">{q.calls.toLocaleString()}</td>
                        <td className="text-right font-mono text-[12px] text-fg-2">{ms(q.total_ms)}</td>
                        <td className="text-right font-mono text-[12px] text-fg-2">{ms(q.mean_ms)}</td>
                        <td className="text-right font-mono text-[12px] text-fg-3">{q.rows.toLocaleString()}</td>
                        <td className="text-right font-mono text-[12px] text-fg-3">
                          {q.cache_hit != null ? pct(q.cache_hit * 100) : "—"}
                        </td>
                      </tr>
                    ))}
                </tbody>
              </table>
            </div>
          </>
        )
      }
    </StatsTab>
  );
}

function ms(n: number): string {
  if (n >= 60_000) return `${(n / 60_000).toFixed(1)}m`;
  if (n >= 1000) return `${(n / 1000).toFixed(2)}s`;
  if (n >= 10) return `${n.toFixed(0)}ms`;
  return `${n.toFixed(2)}ms`;
}

function TablesTab({ v }: { v: DatabaseView }) {
  const now = useNow(30_000);
  return (
    <StatsTab v={v}>
      {(s) =>
        s.tables.length === 0 ? (
          <Empty icon={<Icon.Database />} title="No tables yet" />
        ) : (
          <>
            <p className="mb-3 text-fg-3">
              The largest tables, with indexes and TOAST. Many dead rows mean autovacuum is behind; many sequential
              scans on a big table can mean a missing index.
            </p>
            <div className="card overflow-hidden">
              <table className="table">
                <thead>
                  <tr>
                    <th>Table</th>
                    <th className="w-32">Database</th>
                    <th className="w-24 text-right">Size</th>
                    <th className="w-28 text-right">Rows</th>
                    <th className="w-24 text-right">Dead</th>
                    <th className="w-28 text-right">Seq scans</th>
                    <th className="w-28 text-right">Index scans</th>
                    <th className="w-28">Vacuumed</th>
                    <th className="w-28">Analyzed</th>
                  </tr>
                </thead>
                <tbody>
                  {s.tables.map((t) => {
                    const deadShare = t.rows + t.dead_rows > 0 ? t.dead_rows / (t.rows + t.dead_rows) : 0;
                    return (
                      <tr key={`${t.database}.${t.name}`}>
                        <td className="font-mono text-[12px]">{t.name}</td>
                        <td className="font-mono text-[11.5px] text-fg-3">{t.database}</td>
                        <td className="text-right font-mono text-[12px] text-fg-2">{bytes(t.size)}</td>
                        <td className="text-right font-mono text-[12px] text-fg-2">{t.rows.toLocaleString()}</td>
                        <td className={cx("text-right font-mono text-[12px]", deadShare > 0.2 ? "text-warn" : "text-fg-3")}>
                          {t.dead_rows.toLocaleString()}
                        </td>
                        <td className="text-right font-mono text-[12px] text-fg-3">{t.seq_scans.toLocaleString()}</td>
                        <td className="text-right font-mono text-[12px] text-fg-3">{t.index_scans.toLocaleString()}</td>
                        <td className="font-mono text-[11.5px] text-fg-3" title={dateTime(t.last_vacuum)}>
                          {t.last_vacuum ? `${age(t.last_vacuum, now)} ago` : "never"}
                        </td>
                        <td className="font-mono text-[11.5px] text-fg-3" title={dateTime(t.last_analyze)}>
                          {t.last_analyze ? `${age(t.last_analyze, now)} ago` : "never"}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </>
        )
      }
    </StatsTab>
  );
}

function ActivityTab({ v }: { v: DatabaseView }) {
  return (
    <StatsTab v={v}>
      {(s) =>
        s.activity.length === 0 ? (
          <Empty icon={<Icon.Events />} title="No client sessions" body="Connected clients and what they run show up here." />
        ) : (
          <div className="card overflow-hidden">
            <table className="table">
              <thead>
                <tr>
                  <th className="w-20">PID</th>
                  <th className="w-28">Database</th>
                  <th className="w-28">User</th>
                  <th className="w-40">Client</th>
                  <th className="w-36">State</th>
                  <th className="w-20 text-right">For</th>
                  <th className="w-32">Waiting on</th>
                  <th>Query</th>
                </tr>
              </thead>
              <tbody>
                {s.activity.map((a) => (
                  <tr key={a.pid}>
                    <td className="font-mono text-[12px] text-fg-3">{a.pid}</td>
                    <td className="font-mono text-[12px]">{a.database ?? "—"}</td>
                    <td className="font-mono text-[12px] text-fg-2">{a.user ?? "—"}</td>
                    <td className="font-mono text-[11.5px] text-fg-3">
                      {a.client ?? "local"}
                      {a.application && <div className="text-fg-4">{a.application}</div>}
                    </td>
                    <td>
                      <Badge tone={a.state === "active" ? "green" : a.state?.startsWith("idle in") ? "yellow" : "neutral"}>
                        {a.state ?? "—"}
                      </Badge>
                    </td>
                    <td className="text-right font-mono text-[12px] text-fg-2">
                      {a.seconds != null ? `${a.seconds.toFixed(1)}s` : "—"}
                    </td>
                    <td className="font-mono text-[11.5px] text-warn">{a.wait ?? ""}</td>
                    <td className="max-w-[420px]">
                      <div className="truncate font-mono text-[11.5px] text-fg-2" title={a.query ?? ""}>
                        {a.query?.replace(/\s+/g, " ") ?? ""}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )
      }
    </StatsTab>
  );
}

function BackupsTab({ v }: { v: DatabaseView }) {
  const [all, setAll] = useState(false);
  const q = useBackups(v.project, all ? undefined : v.spec.name);
  const actions = useDatabaseActions(v.project);
  const act = useAction();
  const confirm = useConfirm();
  const now = useNow(10_000);
  const [report, setReport] = useState<RestoreReport | null>(null);
  const [restoring, setRestoring] = useState<string | null>(null);

  const restore = async (b: BackupView) => {
    const ok = await confirm({
      title: `Restore ${b.id} into ${v.spec.name}?`,
      body: (
        <>
          This replaces all the data of <span className="font-mono">{v.spec.name}</span> with the backup of{" "}
          <span className="font-mono">{b.database}</span> from {dateTime(b.started_at)}. Clients are cut off until it is
          done. The current data is backed up first, and its volume is kept in the trash.
        </>
      ),
      confirm: "Restore",
      danger: true,
      typed: v.spec.name,
    });
    if (!ok) return;
    setRestoring(b.id);
    await act(async () => {
      try {
        const r = await api.post<RestoreReport>(`${db(v.project, v.spec.name)}/restore`, { backup: b.id });
        setReport(r);
      } finally {
        setRestoring(null);
        actions.refresh();
      }
    }, `Restored ${b.id} into ${v.spec.name}`);
  };

  const remove = async (b: BackupView) => {
    if (
      await confirm({
        title: `Delete backup ${b.id}?`,
        body: "Its files are deleted for good.",
        confirm: "Delete",
        danger: true,
      })
    ) {
      await act(async () => {
        await api.del(`${proj(v.project)}/backups/${b.id}`);
        actions.refresh();
      }, `Deleted ${b.id}`);
    }
  };

  return (
    <Page>
      <div className="mb-4 flex items-center justify-between">
        <p className="text-fg-3">
          Logical backups (pg_dump of every database, plus roles), taken while the server runs. Restore one into this
          database, from any database of the project.
        </p>
        <div className="flex items-center gap-2">
          <label className="flex items-center gap-2 text-[12px] text-fg-3">
            <input type="checkbox" checked={all} onChange={(e) => setAll(e.target.checked)} />
            All databases
          </label>
          <button className="btn-secondary" disabled={v.state !== "running" || !!v.busy} onClick={() => actions.backup(v.spec.name)}>
            <Icon.Plus size={12} /> Back up now
          </button>
        </div>
      </div>
      {report && (
        <div className="mb-4">
          <Note tone="blue">
            Restored. {report.pre_restore_backup && <>The data it replaced is in backup {report.pre_restore_backup}. </>}
            Its old volume is in the trash as <span className="font-mono">{report.previous_data}</span>.
            {report.warnings?.length ? (
              <ul className="mt-2 list-disc pl-5 text-[12px]">
                {report.warnings.map((w) => (
                  <li key={w}>
                    <Ticks text={w} />
                  </li>
                ))}
              </ul>
            ) : null}
          </Note>
        </div>
      )}
      {q.isPending ? (
        <Loading what="backups" />
      ) : q.error ? (
        <ErrorNote error={q.error} />
      ) : !q.data?.length ? (
        <Empty
          icon={<Icon.Download />}
          title="No backups yet"
          body={v.spec.backup ? `The next one is ${until(v.next_backup, now)}.` : "Back it up now, or on a schedule."}
          action={
            !v.spec.backup && (
              <Link className="btn-secondary" to="?edit">
                Set a schedule
              </Link>
            )
          }
        />
      ) : (
        <div className="card overflow-hidden">
          <table className="table">
            <thead>
              <tr>
                <th className="w-52">Backup</th>
                {all && <th className="w-28">Database</th>}
                <th className="w-32">Status</th>
                <th className="w-28">Trigger</th>
                <th className="w-24">Taken</th>
                <th className="w-20">Took</th>
                <th className="w-24">Size</th>
                <th>Contents</th>
                <th className="w-64" />
              </tr>
            </thead>
            <tbody>
              {q.data.map((b) => (
                <tr key={b.id}>
                  <td className="font-mono text-[12px]">{b.id}</td>
                  {all && <td className="font-mono text-[12px] text-fg-2">{b.database}</td>}
                  <td>
                    <StateBadge state={b.status === "running" ? "starting" : b.status} />
                  </td>
                  <td className="text-fg-3">{b.trigger.replace("-", " ")}</td>
                  <td className="font-mono text-[11.5px] text-fg-3" title={dateTime(b.started_at)}>
                    {age(b.started_at, now)} ago
                  </td>
                  <td className="font-mono text-[11.5px] text-fg-3">
                    {b.finished_at ? `${((Date.parse(b.finished_at) - Date.parse(b.started_at)) / 1000).toFixed(1)}s` : "…"}
                  </td>
                  <td className="font-mono text-[12px] text-fg-2">{b.status === "succeeded" ? bytes(b.bytes) : "—"}</td>
                  <td className="max-w-[320px] text-[12px]">
                    {b.error ? (
                      <span className="block truncate text-err" title={b.error}>
                        {b.error}
                      </span>
                    ) : (
                      <span className="block truncate font-mono text-fg-3" title={b.databases.join(", ")}>
                        {b.server_version && <span className="text-fg-4">pg {b.server_version} · </span>}
                        {b.databases.join(", ")}
                      </span>
                    )}
                  </td>
                  <td>
                    <div className="flex items-center justify-end gap-1">
                      {b.status === "succeeded" && (
                        <>
                          <a
                            className="btn-ghost btn-sm"
                            href={`/api/v1${proj(v.project)}/backups/${b.id}/download`}
                            download={`${b.database}-${b.id}.tar`}
                          >
                            <Icon.Download size={12} /> Download
                          </a>
                          <button
                            className="btn-ghost btn-sm"
                            disabled={!!v.busy || restoring != null}
                            onClick={() => restore(b)}
                          >
                            {restoring === b.id ? "Restoring…" : "Restore"}
                          </button>
                        </>
                      )}
                      <Menu items={[{ label: "Delete", danger: true, onClick: () => remove(b), disabled: b.status === "running" }]} />
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Page>
  );
}

function SettingsTab({ v }: { v: DatabaseView }) {
  const [filter, setFilter] = useState("");
  const spec = v.spec;
  const { s, note } = useStatsFor(v);
  const configured = Object.entries(spec.config ?? {});
  const env = Object.entries(spec.env ?? {});
  return (
    <Page>
      {note}
      <Section
        title="Configured"
        actions={
          <Link className="btn-secondary btn-sm" to="?edit">
            Edit
          </Link>
        }
      >
        {configured.length === 0 && env.length === 0 ? (
          <div className="card px-4 py-3 text-fg-3">The image's defaults.</div>
        ) : (
          <div className="card divide-y divide-line font-mono text-[12px]">
            {configured.map(([k, val]) => (
              <div key={k} className="flex gap-4 px-4 py-2">
                <span className="w-56 shrink-0 truncate text-fg-2">{k}</span>
                <span className="text-fg-3">{String(val)}</span>
                <span className="ml-auto text-fg-4">setting</span>
              </div>
            ))}
            {env.map(([k, val]) => (
              <div key={k} className="flex gap-4 px-4 py-2">
                <span className="w-56 shrink-0 truncate text-fg-2">{k}</span>
                <span className="text-fg-3">
                  {typeof val === "string" ? val : <Badge tone="purple">secret · {val.secret}</Badge>}
                </span>
                <span className="ml-auto text-fg-4">env</span>
              </div>
            ))}
          </div>
        )}
      </Section>
      {s && s.settings.length > 0 && (
        <Section
          title="In effect"
          actions={
            <input
              className="input-mono h-7 w-56"
              placeholder="filter"
              value={filter}
              onChange={(e) => setFilter(e.target.value)}
            />
          }
        >
          <div className="card divide-y divide-line font-mono text-[12px]">
            {s.settings
              .filter(([k]) => !filter || k.includes(filter))
              .map(([k, val]) => (
                <div key={k} className="flex gap-4 px-4 py-1.5">
                  <span className="w-72 shrink-0 truncate text-fg-2">{k}</span>
                  <span className="truncate text-fg-3">{val}</span>
                </div>
              ))}
          </div>
        </Section>
      )}
    </Page>
  );
}

function PsqlTab({ v }: { v: DatabaseView }) {
  if (v.state !== "running") {
    return (
      <Page>
        <Empty icon={<Icon.Terminal />} title="Not running" body="psql opens once the server runs." />
      </Page>
    );
  }
  return (
    <Page>
      <p className="mb-3 text-fg-3">
        psql in the server's microVM, as <span className="font-mono">{dbUser(v.spec)}</span> on{" "}
        <span className="font-mono">{dbName(v.spec)}</span>. <span className="font-mono">\l</span> lists databases,{" "}
        <span className="font-mono">\c name</span> switches.
      </p>
      <Console
        project={v.project}
        workload={v.spec.name}
        kind="container"
        argv={["psql", "-U", dbUser(v.spec), "-d", dbName(v.spec)]}
      />
    </Page>
  );
}
