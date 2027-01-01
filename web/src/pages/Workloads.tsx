import { useState } from "react";
import { Link, useNavigate, useParams } from "react-router";
import { useQueryClient } from "@tanstack/react-query";
import { api, proj, wl } from "../lib/api";
import { age, pct, until } from "../lib/format";
import { useNow, useStats } from "../lib/live";
import { useWorkloads } from "../lib/queries";
import type { WorkloadView } from "../lib/types";
import { kindIcon, workloadState } from "../shell/Shell";
import { Icon } from "../ui/icons";
import {
  Badge,
  Empty,
  ErrorNote,
  Loading,
  Menu,
  Page,
  PageHeader,
  Sparkline,
  StateBadge,
  useAction,
  useConfirm,
} from "../ui/kit";
import { WorkloadForm } from "./WorkloadForm";

export function useWorkloadActions(project: string) {
  const qc = useQueryClient();
  const act = useAction();
  const confirm = useConfirm();
  const refresh = () => {
    qc.invalidateQueries({ queryKey: ["workloads", project] });
    qc.invalidateQueries({ queryKey: ["workload", project] });
  };
  return {
    start: (n: string) => act(() => api.post(`${wl(project, n)}/start`).then(refresh), `Starting ${n}`),
    stop: (n: string) => act(() => api.post(`${wl(project, n)}/stop`).then(refresh), `Stopping ${n}`),
    restart: (n: string) =>
      act(async () => {
        await api.post(`${wl(project, n)}/stop`);
        await api.post(`${wl(project, n)}/start`);
        refresh();
      }, `Restarting ${n}`),
    snapshot: (n: string) =>
      act(async () => {
        await api.post(`${proj(project)}/snapshots`, { workload: n });
        qc.invalidateQueries({ queryKey: ["snapshots", project] });
      }, `Saved a snapshot of ${n}`),
    trigger: (n: string) => act(() => api.post(`${wl(project, n)}/runs`).then(refresh), `Started a run of ${n}`),
    remove: async (n: string, after?: () => void) => {
      const ok = await confirm({
        title: `Delete ${n}?`,
        body: "Its instances are stopped and the workload is removed. Volumes it uses are kept.",
        confirm: "Delete",
        danger: true,
        typed: n,
      });
      if (ok && (await act(() => api.del(wl(project, n)).then(refresh), `Deleted ${n}`))) after?.();
    },
  };
}

export function Workloads() {
  const { project = "default" } = useParams();
  const workloads = useWorkloads(project);
  const stats = useStats();
  const now = useNow(5000);
  const actions = useWorkloadActions(project);
  const nav = useNavigate();
  const [creating, setCreating] = useState(false);
  const [editing, setEditing] = useState<WorkloadView | null>(null);
  const [filter, setFilter] = useState("");

  const list = [...(workloads.data ?? [])]
    .filter((w) => !filter || w.spec.name.includes(filter) || w.spec.image.includes(filter))
    .sort((a, b) => a.spec.name.localeCompare(b.spec.name));

  return (
    <>
      <PageHeader
        icon={<Icon.Container size={18} />}
        kicker={`Project · ${project}`}
        title="Workloads"
        actions={
          <>
            <div className="relative">
              <Icon.Search size={13} className="absolute left-2.5 top-1/2 -translate-y-1/2 text-fg-4" />
              <input
                className="input w-56 pl-8"
                placeholder="Filter"
                value={filter}
                onChange={(e) => setFilter(e.target.value)}
              />
            </div>
            <button className="btn-primary" onClick={() => setCreating(true)}>
              <Icon.Plus size={13} /> New workload
            </button>
          </>
        }
      />
      <Page>
        {workloads.isPending ? (
          <Loading what="workloads" />
        ) : workloads.error ? (
          <ErrorNote error={workloads.error} />
        ) : list.length === 0 ? (
          <Empty
            icon={<Icon.Container />}
            title={filter ? "No matches" : "No workloads"}
            body={filter ? undefined : "Run a container or a VM, or apply a manifest to this project."}
            action={
              !filter && (
                <button className="btn-primary" onClick={() => setCreating(true)}>
                  <Icon.Plus size={13} /> New workload
                </button>
              )
            }
          />
        ) : (
          <div className="card overflow-hidden">
            <table className="table">
              <thead>
                <tr>
                  <th>Name</th>
                  <th className="w-32">State</th>
                  <th>Image</th>
                  <th className="w-24">Instances</th>
                  <th className="w-36">Size</th>
                  <th className="w-36">CPU</th>
                  <th className="w-40">Ports</th>
                  <th className="w-20">Age</th>
                  <th className="w-14" />
                </tr>
              </thead>
              <tbody>
                {list.map((w) => {
                  const st = workloadState(w);
                  const live = w.instances.filter((i) => i.state === "running");
                  const first = w.instances.find((i) => i.state === "running") ?? w.instances[0];
                  const h = first ? stats.history.get(first.name) ?? [] : [];
                  const r = h[h.length - 1]?.rates;
                  return (
                    <tr
                      key={w.spec.name}
                      className="cursor-pointer"
                      onClick={() => nav(`/p/${project}/workloads/${w.spec.name}`)}
                    >
                      <td>
                        <div className="flex items-center gap-2.5">
                          <span className="text-fg-3">{kindIcon(w)}</span>
                          <Link
                            to={`/p/${project}/workloads/${w.spec.name}`}
                            className="font-mono text-[12.5px] text-fg hover:text-accent"
                            onClick={(e) => e.stopPropagation()}
                          >
                            {w.spec.name}
                          </Link>
                          {w.origin === "apply" && (
                            <Badge tone="purple" className="h-4 px-1 text-[9px]">
                              manifest
                            </Badge>
                          )}
                          {w.database && (
                            <Link
                              to={`/p/${project}/databases/${w.database}`}
                              onClick={(e) => e.stopPropagation()}
                              title={`The server of database ${w.database}`}
                            >
                              <Badge tone="blue" className="h-4 px-1 text-[9px]">
                                database
                              </Badge>
                            </Link>
                          )}
                          {(w.warnings?.length ?? 0) > 0 && (
                            <span title={w.warnings!.join("\n")}>
                              <Icon.Warning size={13} className="text-warn" />
                            </span>
                          )}
                        </div>
                      </td>
                      <td>
                        {st === "scheduled" ? (
                          <Badge tone="blue" dot>
                            {until(w.next_run, now)}
                          </Badge>
                        ) : (
                          <StateBadge state={st} />
                        )}
                      </td>
                      <td className="max-w-[260px] truncate font-mono text-[11.5px] text-fg-3" title={w.spec.image}>
                        {w.spec.image}
                      </td>
                      <td className="font-mono text-[12px]">
                        <span className={live.length ? "text-fg" : "text-fg-4"}>{live.length}</span>
                        <span className="text-fg-4">/{w.stopped || w.asleep ? 0 : w.spec.replicas}</span>
                      </td>
                      <td className="font-mono text-[11.5px] text-fg-3">
                        {w.spec.cpus} vCPU · {w.spec.memory.replace(" ", "")}
                      </td>
                      <td>
                        {r ? (
                          <div className="flex items-center gap-2">
                            <Sparkline values={h.map((x) => x.rates?.cpuOfAlloc ?? 0)} max={100} width={52} height={16} />
                            <span className="font-mono text-[11px] text-fg-3">{pct(r.cpuOfAlloc)}</span>
                          </div>
                        ) : (
                          <span className="text-fg-4">—</span>
                        )}
                      </td>
                      <td className="font-mono text-[11.5px] text-fg-3">
                        {(w.spec.ports ?? []).map((p) => `${p.host}→${p.guest}`).join(", ") || <span className="text-fg-4">—</span>}
                      </td>
                      <td className="font-mono text-[11.5px] text-fg-3">{age(first?.started_at, now)}</td>
                      <td onClick={(e) => e.stopPropagation()}>
                        <Menu
                          items={[
                            w.stopped || !live.length
                              ? { label: "Start", onClick: () => actions.start(w.spec.name) }
                              : { label: "Stop", onClick: () => actions.stop(w.spec.name) },
                            { label: "Restart", onClick: () => actions.restart(w.spec.name), disabled: w.stopped },
                            w.spec.schedule ? { label: "Run now", onClick: () => actions.trigger(w.spec.name) } : null,
                            { label: "Logs", onClick: () => nav(`/p/${project}/workloads/${w.spec.name}/logs`) },
                            {
                              label: w.spec.kind === "vm" ? "Console" : "Shell",
                              onClick: () => nav(`/p/${project}/workloads/${w.spec.name}/terminal`),
                            },
                            // A database's server changes with the database.
                            w.database ? null : { label: "Edit", onClick: () => setEditing(w) },
                            { label: "Delete", danger: true, onClick: () => actions.remove(w.spec.name) },
                          ]}
                        />
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
        <div className="mt-3 font-mono text-[11px] text-fg-4">
          {list.length} workload{list.length === 1 ? "" : "s"} ·{" "}
          {list.reduce((a, w) => a + w.instances.filter((i) => i.state === "running").length, 0)} running instances
        </div>
      </Page>
      {creating && <WorkloadForm project={project} onClose={() => setCreating(false)} />}
      {editing && <WorkloadForm project={project} edit={editing} onClose={() => setEditing(null)} />}
    </>
  );
}
