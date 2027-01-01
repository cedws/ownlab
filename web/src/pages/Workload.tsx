import { useState } from "react";
import { Link, Navigate, Route, Routes, useNavigate, useParams, useSearchParams } from "react-router";
import { age, bytes, dateTime, pct, rate, until } from "../lib/format";
import { useNow, useStats } from "../lib/live";
import { useRuns, useWorkload } from "../lib/queries";
import type { InstanceStatus, WorkloadView } from "../lib/types";
import { kindIcon, workloadState } from "../shell/Shell";
import { Icon } from "../ui/icons";
import {
  Badge,
  CopyButton,
  Empty,
  ErrorNote,
  Loading,
  Meter,
  Note,
  Page,
  PageHeader,
  Properties,
  Section,
  Sparkline,
  StateBadge,
  Tabs,
  cx,
} from "../ui/kit";
import { Console, LogView } from "../ui/term";
import { useWorkloadActions } from "./Workloads";
import { WorkloadForm } from "./WorkloadForm";
import { RulesFor } from "./Policy";

export function WorkloadPage() {
  const { project = "default", name = "" } = useParams();
  const w = useWorkload(project, name);
  const actions = useWorkloadActions(project);
  const nav = useNavigate();
  const base = `/p/${encodeURIComponent(project)}/workloads/${encodeURIComponent(name)}`;
  // `?edit` opens the form (`?edit=service` at that part), from any tab.
  const [params, setParams] = useSearchParams();
  const editing = params.get("edit");
  const setEdit = (part: string | null) =>
    setParams(
      (p) => {
        if (part === null) p.delete("edit");
        else p.set("edit", part);
        return p;
      },
      { replace: true },
    );

  if (w.isPending) return <Page><Loading what={name} /></Page>;
  if (w.error || !w.data) {
    return (
      <Page>
        <ErrorNote error={w.error ?? new Error("not found")} />
      </Page>
    );
  }
  const v = w.data;
  const st = workloadState(v);
  const live = v.instances.some((i) => !["exited", "failed"].includes(i.state));
  const isJob = !!v.spec.schedule;

  return (
    <>
      <PageHeader
        icon={kindIcon(v, 18)}
        kicker={`${v.spec.kind === "vm" ? "Virtual machine" : isJob ? "Job" : "Container"} · ${project}`}
        title={
          <span className="flex items-center gap-3">
            <span className="font-mono">{v.spec.name}</span>
            {st === "scheduled" ? <Badge tone="blue" dot>scheduled</Badge> : <StateBadge state={st} />}
          </span>
        }
        actions={
          <>
            {isJob && (
              <button className="btn-secondary" onClick={() => actions.trigger(name)}>
                <Icon.Play size={12} /> Run now
              </button>
            )}
            {v.stopped || !live ? (
              <button className="btn-secondary" onClick={() => actions.start(name)}>
                <Icon.Play size={12} /> Start
              </button>
            ) : (
              <button className="btn-secondary" onClick={() => actions.stop(name)}>
                <Icon.Stop size={12} /> Stop
              </button>
            )}
            <button className="btn-secondary" onClick={() => actions.restart(name)} disabled={v.stopped}>
              <Icon.Restart size={12} /> Restart
            </button>
            {!v.database && !isJob && st === "running" && (
              <button className="btn-secondary" onClick={() => actions.snapshot(name)}>
                <Icon.Copy size={12} /> Snapshot
              </button>
            )}
            {!v.database && (
              <button className="btn-secondary" onClick={() => setEdit("")}>
                Edit
              </button>
            )}
            <button className="btn-danger" onClick={() => actions.remove(name, () => nav(`/p/${project}/workloads`))}>
              Delete
            </button>
          </>
        }
      >
        <Tabs
          tabs={[
            { to: base, label: "Overview", end: true },
            { to: `${base}/logs`, label: "Logs" },
            { to: `${base}/terminal`, label: v.spec.kind === "vm" ? "Console" : "Shell" },
            ...(isJob ? [{ to: `${base}/runs`, label: "Runs" }] : []),
            { to: `${base}/access`, label: "Access" },
            { to: `${base}/spec`, label: "Spec" },
          ]}
        />
      </PageHeader>
      <Routes>
        <Route index element={<OverviewTab v={v} />} />
        <Route path="logs" element={<LogsTab v={v} />} />
        <Route path="terminal" element={<TerminalTab v={v} />} />
        <Route path="runs" element={<RunsTab v={v} />} />
        <Route path="access" element={<AccessTab v={v} />} />
        <Route path="spec" element={<SpecTab v={v} />} />
        <Route path="*" element={<Navigate to={base} replace />} />
      </Routes>
      {editing !== null && !v.database && (
        <WorkloadForm
          key={name}
          project={project}
          edit={v}
          focus={editing === "service" ? "service" : undefined}
          onClose={() => setEdit(null)}
        />
      )}
    </>
  );
}

function Metric({ label, value, sub, values, max }: { label: string; value: string; sub?: string; values: number[]; max?: number }) {
  return (
    <div className="card px-4 py-3">
      <div className="flex items-center justify-between">
        <span className="label">{label}</span>
        <span className="font-mono text-[11px] text-fg-4">{sub}</span>
      </div>
      <div className="mt-2 font-mono text-[18px] leading-none">{value}</div>
      <Sparkline values={values} max={max} width={260} height={36} className="mt-3 w-full" />
    </div>
  );
}

function OverviewTab({ v }: { v: WorkloadView }) {
  const stats = useStats();
  const now = useNow(5000);
  const s = v.spec;
  const running = v.instances.filter((i) => i.state === "running");
  const focus = running[0];
  const h = focus ? stats.history.get(focus.name) ?? [] : [];
  const last = h[h.length - 1];
  const r = last?.rates;

  return (
    <Page>
      {v.database && (
        <div className="mb-6">
          <Note tone="blue">
            The server of database{" "}
            <Link className="font-mono underline" to={`/p/${v.project}/databases/${v.database}`}>
              {v.database}
            </Link>
            : it changes with the database, which has its stats, backups, and settings.
          </Note>
        </div>
      )}
      {(v.warnings?.length ?? 0) > 0 && (
        <div className="mb-6 space-y-2">
          {v.warnings!.map((x) => (
            <Note key={x}>{x}</Note>
          ))}
        </div>
      )}
      {focus && (
        <div className="mb-8 grid grid-cols-2 gap-3 xl:grid-cols-4">
          <Metric
            label="CPU"
            value={r ? pct(r.cpuOfAlloc) : "—"}
            sub={`${s.cpus} vCPU`}
            values={h.map((x) => x.rates?.cpuOfAlloc ?? 0)}
            max={100}
          />
          <Metric
            label="Memory"
            value={last ? bytes(last.stats.rss) : "—"}
            sub={`of ${s.memory}`}
            values={h.map((x) => x.stats.rss)}
            max={last?.stats.memory}
          />
          <Metric
            label="Network"
            value={r ? rate(r.netRx + r.netTx) : "—"}
            sub={r ? `↓${rate(r.netRx)} ↑${rate(r.netTx)}` : ""}
            values={h.map((x) => (x.rates ? x.rates.netRx + x.rates.netTx : 0))}
          />
          <Metric
            label="Disk"
            value={r ? rate(r.diskRead + r.diskWrite) : "—"}
            sub={r ? `r ${rate(r.diskRead)} w ${rate(r.diskWrite)}` : ""}
            values={h.map((x) => (x.rates ? x.rates.diskRead + x.rates.diskWrite : 0))}
          />
        </div>
      )}

      <Section title={`Instances · ${running.length}/${v.stopped || v.asleep ? 0 : s.replicas} running`}>
        {v.instances.length === 0 ? (
          <Empty
            title={v.stopped ? "Stopped" : v.asleep ? "Asleep" : s.schedule ? `Next run ${until(v.next_run, now)}` : "No instances yet"}
            body={v.stopped ? "Start it to run its replicas again." : v.asleep ? "The next connection starts it." : undefined}
          />
        ) : (
          <div className="card overflow-hidden">
            <table className="table">
              <thead>
                <tr>
                  <th>Instance</th>
                  <th className="w-36">State</th>
                  <th className="w-56">Addresses</th>
                  <th className="w-40">Memory</th>
                  <th className="w-20">CPU</th>
                  <th className="w-24">Restarts</th>
                  <th className="w-24">Started</th>
                  <th className="w-44" />
                </tr>
              </thead>
              <tbody>
                {v.instances.map((i) => (
                  <InstanceRow key={i.id} i={i} v={v} now={now} />
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Section>

      <Section
        title="Configuration"
        actions={
          !v.database && (
            <Link className="btn-secondary btn-sm" to="?edit">
              Edit
            </Link>
          )
        }
      >
        <Properties
          rows={[
            ["Image", <span className="font-mono text-[12px]">{s.image}</span>],
            ["Size", `${s.cpus} vCPU · ${s.memory}`],
            ["Command", s.command ? <span className="font-mono text-[12px]">{s.command.join(" ")}</span> : null],
            ["Entrypoint", s.entrypoint ? <span className="font-mono text-[12px]">{s.entrypoint.join(" ")}</span> : null],
            ["Restart", s.restart],
            ["Replicas", s.replicas],
            ["Sleeps", s.idle ? `after ${s.idle} without connections` : null],
            [
              "Ports",
              (s.ports ?? []).map((p) => `${p.bind ? p.bind + ":" : ""}${p.host}→${p.guest}/${p.protocol}`).join(", ") || null,
            ],
            ["Volumes", (s.mounts ?? []).map((m) => `${m.volume}:${m.path}${m.read_only ? ":ro" : ""}`).join(", ") || null],
            [
              "Network",
              <Link to={`/p/${encodeURIComponent(v.project)}/policy?focus=${encodeURIComponent(s.name)}`} className="text-accent hover:underline">
                See the project's policy
              </Link>,
            ],
            ["Service", s.service ? `svc:${s.service.name} (${s.service.endpoints.join(", ")})` : null],
            ["Schedule", s.schedule ? `${s.schedule}${s.timezone ? ` (${s.timezone})` : ""} · next ${until(v.next_run, now)}` : null],
            ["Disk", s.disk ?? s.scratch?.size ?? null],
            [
              "Limits",
              [
                s.limits?.disk_bandwidth && `disk ${s.limits.disk_bandwidth}/s`,
                s.limits?.disk_iops && `${s.limits.disk_iops} IOPS`,
                s.limits?.network_bandwidth && `network ${s.limits.network_bandwidth}/s`,
              ]
                .filter(Boolean)
                .join(" · ") || null,
            ],
            ["Sockets", (s.sockets ?? []).map((x) => `${x.name}=${x.path}`).join(", ") || null],
            ["Managed by", v.origin === "apply" ? "manifest (ownlab apply)" : "CLI / console"],
          ]}
        />
      </Section>

      {s.env && Object.keys(s.env).length > 0 && (
        <Section title="Environment">
          <div className="card divide-y divide-line font-mono text-[12px]">
            {Object.entries(s.env).map(([k, val]) => (
              <div key={k} className="flex gap-4 px-4 py-2">
                <span className="w-56 shrink-0 truncate text-fg-2">{k}</span>
                <span className="min-w-0 flex-1 truncate text-fg-3">
                  {typeof val === "string" ? val : <Badge tone="purple">secret · {val.secret}</Badge>}
                </span>
              </div>
            ))}
          </div>
        </Section>
      )}
    </Page>
  );
}

function InstanceRow({ i, v, now }: { i: InstanceStatus; v: WorkloadView; now: number }) {
  const stats = useStats();
  const h = stats.history.get(i.name) ?? [];
  const last = h[h.length - 1];
  const base = `/p/${v.project}/workloads/${v.spec.name}`;
  return (
    <tr>
      <td className="font-mono text-[12.5px]">{i.name}</td>
      <td>
        <div className="flex items-center gap-2">
          <StateBadge state={i.state} />
          {i.exit_code != null && <span className="font-mono text-[11px] text-fg-3">exit {i.exit_code}</span>}
        </div>
      </td>
      <td className="font-mono text-[11.5px] text-fg-3">
        {i.addresses.map((a) => (
          <div key={a.ip} className="flex items-center gap-1">
            <span className="text-fg-4">{a.network}</span> {a.ip}
            <CopyButton text={a.ip} className="size-5" />
          </div>
        ))}
      </td>
      <td>
        {last ? (
          <div className="w-32">
            <div className="mb-1 font-mono text-[11px] text-fg-2">{bytes(last.stats.rss)}</div>
            <Meter value={last.stats.rss / last.stats.memory} />
          </div>
        ) : (
          <span className="text-fg-4">—</span>
        )}
      </td>
      <td className="font-mono text-[11.5px] text-fg-3">{last?.rates ? pct(last.rates.cpuOfAlloc) : "—"}</td>
      <td className={cx("font-mono text-[12px]", i.restarts > 0 ? "text-warn" : "text-fg-3")}>{i.restarts}</td>
      <td className="font-mono text-[11.5px] text-fg-3" title={dateTime(i.started_at)}>
        {age(i.started_at, now)}
      </td>
      <td>
        <div className="flex justify-end gap-1">
          <Link className="btn-ghost btn-sm" to={`${base}/logs?instance=${i.name}`}>
            <Icon.Logs size={12} /> Logs
          </Link>
          {i.state === "running" && (
            <Link className="btn-ghost btn-sm" to={`${base}/terminal?instance=${i.name}`}>
              <Icon.Terminal size={12} /> {v.spec.kind === "vm" ? "Console" : "Shell"}
            </Link>
          )}
        </div>
      </td>
    </tr>
  );
}

function useInstanceParam(v: WorkloadView) {
  const q = new URLSearchParams(location.search).get("instance");
  const [instance, setInstance] = useState<string | undefined>(q ?? undefined);
  const picker = v.instances.length > 1 && (
    <select className="input-mono h-8 w-56" value={instance ?? ""} onChange={(e) => setInstance(e.target.value || undefined)}>
      <option value="">newest instance</option>
      {v.instances.map((i) => (
        <option key={i.name} value={i.name}>
          {i.name} · {i.state}
        </option>
      ))}
    </select>
  );
  return { instance, picker };
}

function LogsTab({ v }: { v: WorkloadView }) {
  const { instance, picker } = useInstanceParam(v);
  const [source, setSource] = useState<"app" | "serial" | "previous">("app");
  return (
    <Page>
      <div className="mb-3 flex items-center gap-2">
        <div className="flex rounded-[3px] border border-line-strong p-0.5">
          {(
            [
              ["app", "Output"],
              ["serial", "Serial / boot"],
              ["previous", "Previous instance"],
            ] as const
          ).map(([k, label]) => (
            <button
              key={k}
              className={cx(
                "h-7 rounded-[2px] px-3 font-mono text-[10.5px] uppercase tracking-[0.06em]",
                source === k ? "bg-hover text-fg" : "text-fg-3 hover:text-fg-2",
              )}
              onClick={() => setSource(k)}
            >
              {label}
            </button>
          ))}
        </div>
        {source !== "previous" && picker}
      </div>
      <LogView
        project={v.project}
        workload={v.spec.name}
        instance={source === "previous" ? undefined : instance}
        serial={source === "serial"}
        previous={source === "previous"}
      />
    </Page>
  );
}

function TerminalTab({ v }: { v: WorkloadView }) {
  const { instance, picker } = useInstanceParam(v);
  const running = v.instances.filter((i) => i.state === "running");
  if (!running.length) {
    return (
      <Page>
        <Empty icon={<Icon.Terminal />} title="Not running" body={`Start ${v.spec.name} to open a ${v.spec.kind === "vm" ? "console" : "shell"}.`} />
      </Page>
    );
  }
  return (
    <Page>
      {(picker || v.spec.kind === "vm") && (
        <div className="mb-3 flex items-center gap-3">
          {v.spec.kind === "container" && picker}
          {v.spec.kind === "vm" && (
            <span className="text-[12px] text-fg-3">
              The VM's serial console: everyone attached shares it. Press Enter for a login prompt.
            </span>
          )}
        </div>
      )}
      <Console project={v.project} workload={v.spec.name} kind={v.spec.kind} instance={v.spec.kind === "container" ? instance : undefined} />
    </Page>
  );
}

function RunsTab({ v }: { v: WorkloadView }) {
  const runs = useRuns(v.project, v.spec.name);
  const now = useNow(5000);
  const nav = useNavigate();
  return (
    <Page>
      {runs.isPending ? (
        <Loading what="runs" />
      ) : runs.error ? (
        <ErrorNote error={runs.error} />
      ) : !runs.data?.length ? (
        <Empty icon={<Icon.Job />} title="No runs yet" body={`Next run ${until(v.next_run, now)}.`} />
      ) : (
        <div className="card overflow-hidden">
          <table className="table">
            <thead>
              <tr>
                <th>Run</th>
                <th className="w-32">Status</th>
                <th className="w-28">Trigger</th>
                <th className="w-28">Started</th>
                <th className="w-24">Duration</th>
                <th>Instance</th>
              </tr>
            </thead>
            <tbody>
              {[...runs.data].reverse().map((r) => (
                <tr
                  key={r.id}
                  className={r.instance ? "cursor-pointer" : undefined}
                  onClick={() => r.instance && nav(`/p/${v.project}/workloads/${v.spec.name}/logs?instance=${r.instance}`)}
                >
                  <td className="font-mono text-[12px]">{r.id}</td>
                  <td>
                    <StateBadge state={r.status} />
                  </td>
                  <td className="text-fg-3">{r.trigger}</td>
                  <td className="font-mono text-[11.5px] text-fg-3" title={dateTime(r.started_at)}>
                    {age(r.started_at, now)} ago
                  </td>
                  <td className="font-mono text-[11.5px] text-fg-3">
                    {r.finished_at ? `${Math.round((Date.parse(r.finished_at) - Date.parse(r.started_at)) / 1000)}s` : "running"}
                  </td>
                  <td className="font-mono text-[11.5px] text-fg-3">{r.instance ?? "—"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Page>
  );
}

function AccessTab({ v }: { v: WorkloadView }) {
  return (
    <Page>
      <Section
        title="Policy rules"
        actions={
          <Link to={`/p/${encodeURIComponent(v.project)}/policy?focus=${encodeURIComponent(v.spec.name)}`} className="btn-secondary btn-sm">
            Edit policy
          </Link>
        }
      >
        <p className="mb-3 text-fg-3">
          What it may reach and what may reach it, from the project's policy. Changes apply to running instances.
        </p>
        <RulesFor project={v.project} name={v.spec.name} />
      </Section>
      <Section
        title="Tailscale Service"
        actions={
          v.spec.service &&
          !v.database && (
            <Link className="btn-secondary btn-sm" to="?edit=service">
              Edit
            </Link>
          )
        }
      >
        {v.spec.service ? (
          <Properties
            cols={1}
            rows={[
              ["Name", <span className="font-mono">svc:{v.spec.service.name}</span>],
              ["Endpoints", v.spec.service.endpoints.join(", ")],
              ["App caps", v.spec.service.app_caps?.join(", ") || null],
            ]}
          />
        ) : (
          <div className="card flex items-center justify-between gap-4 px-4 py-3 text-fg-3">
            Not served under a name of its own on the tailnet.
            {!v.database && (
              <Link className="btn-secondary btn-sm" to="?edit=service">
                Serve it
              </Link>
            )}
          </div>
        )}
      </Section>
    </Page>
  );
}

function SpecTab({ v }: { v: WorkloadView }) {
  const json = JSON.stringify(v.spec, null, 2);
  return (
    <Page>
      <div className="mb-3 flex items-center justify-between">
        <p className="text-fg-3">The workload as the daemon stores it, and as the project's manifest has it.</p>
        <div className="flex items-center gap-2">
          {!v.database && (
            <Link className="btn-secondary btn-sm" to="?edit">
              Edit
            </Link>
          )}
          <CopyButton text={json} />
        </div>
      </div>
      <pre className="card overflow-x-auto p-4 font-mono text-[12px] leading-relaxed text-fg-2">{json}</pre>
    </Page>
  );
}
