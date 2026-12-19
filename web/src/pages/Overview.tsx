import { useQueries } from "@tanstack/react-query";
import { Link } from "react-router";
import { api, proj } from "../lib/api";
import { bytes, pct, rate } from "../lib/format";
import { useEvents, useNow, useStats } from "../lib/live";
import { useInfo, useProjects, useTailscale } from "../lib/queries";
import type { WorkloadView } from "../lib/types";
import { actionClass, kindIcon, workloadState } from "../shell/Shell";
import { Icon } from "../ui/icons";
import { Badge, Empty, Meter, Page, PageHeader, Section, Sparkline, StateBadge, cx, Ticks } from "../ui/kit";
import { age, time } from "../lib/format";

function Stat({
  label,
  value,
  sub,
  spark,
}: {
  label: string;
  value: React.ReactNode;
  sub?: React.ReactNode;
  spark?: number[];
}) {
  return (
    <div className="card flex flex-col justify-between px-4 py-3.5">
      <div className="label">{label}</div>
      <div className="mt-2 flex items-end justify-between gap-3">
        <div>
          <div className="font-mono text-[22px] leading-none tracking-[-0.02em] text-fg">{value}</div>
          {sub && <div className="mt-1.5 font-mono text-[11px] text-fg-3">{sub}</div>}
        </div>
        {spark && <Sparkline values={spark} width={88} height={28} />}
      </div>
    </div>
  );
}

export function Overview() {
  const projects = useProjects();
  const info = useInfo();
  const ts = useTailscale();
  const stats = useStats();
  const { events } = useEvents();
  const now = useNow(5000);

  const all = useQueries({
    queries: (projects.data ?? []).map((p) => ({
      queryKey: ["workloads", p],
      queryFn: () => api.get<WorkloadView[]>(`${proj(p)}/workloads`),
      refetchInterval: 15_000,
    })),
  });
  const workloads = all.flatMap((q) => q.data ?? []);
  const running = stats.latest.filter((s) => s.state === "running");

  // Totals, and their history for the sparklines.
  const series = (f: (r: NonNullable<ReturnType<typeof sumAt>>) => number) => {
    const len = Math.max(0, ...[...stats.history.values()].map((h) => h.length));
    const out: number[] = [];
    for (let i = 0; i < len; i++) {
      const s = sumAt(stats, len - 1 - i);
      out.push(s ? f(s) : 0);
    }
    return out;
  };
  const cur = sumAt(stats, 0);
  const vcpus = running.reduce((a, s) => a + s.cpus, 0);
  const mem = running.reduce((a, s) => a + s.memory, 0);
  const rss = running.reduce((a, s) => a + s.rss, 0);

  const failing = workloads.filter((w) => workloadState(w) === "failed" || (w.warnings?.length ?? 0) > 0);

  return (
    <>
      <PageHeader icon={<Icon.Overview size={18} />} kicker="Host" title={ts.data?.dns_name ?? ts.data?.hostname ?? "Overview"} />
      <Page>
        <div className="mb-8 grid grid-cols-2 gap-3 xl:grid-cols-4">
          <Stat
            label="Instances"
            value={running.length}
            sub={`${workloads.length} workloads · ${projects.data?.length ?? 0} projects`}
          />
          <Stat
            label="CPU"
            value={cur ? pct(cur.cpu) : "—"}
            sub={`of one vCPU · ${vcpus} vCPUs allocated`}
            spark={series((s) => s.cpu)}
          />
          <Stat label="Memory" value={bytes(rss)} sub={`touched of ${bytes(mem)} allocated`} spark={series((s) => s.rss)} />
          <Stat
            label="Network"
            value={cur ? rate(cur.netRx + cur.netTx) : "—"}
            sub={cur ? `↓ ${rate(cur.netRx)} · ↑ ${rate(cur.netTx)}` : "—"}
            spark={series((s) => s.netRx + s.netTx)}
          />
        </div>

        {failing.length > 0 && (
          <Section title="Needs attention">
            <div className="card divide-y divide-line">
              {failing.map((w) => (
                <Link
                  key={`${w.project}/${w.spec.name}`}
                  to={`/p/${w.project}/workloads/${w.spec.name}`}
                  className="flex items-center gap-3 px-4 py-2.5 hover:bg-hover"
                >
                  <Icon.Warning className="text-warn" />
                  <span className="font-mono text-[12.5px]">
                    {w.project}/{w.spec.name}
                  </span>
                  <span className="min-w-0 flex-1 truncate text-fg-3">
                    {w.warnings?.length ? <Ticks text={w.warnings.join("; ")} /> : "an instance failed"}
                  </span>
                  <StateBadge state={workloadState(w)} />
                </Link>
              ))}
            </div>
          </Section>
        )}

        <div className="grid grid-cols-1 gap-8 2xl:grid-cols-[minmax(0,1fr)_420px]">
          <Section title="Running instances">
            {running.length === 0 ? (
              <Empty icon={<Icon.Container />} title="Nothing is running" body="Start a workload from a project's Workloads page, or apply a manifest." />
            ) : (
              <div className="card overflow-hidden">
                <table className="table">
                  <thead>
                    <tr>
                      <th>Instance</th>
                      <th className="w-28">Project</th>
                      <th className="w-40">CPU</th>
                      <th className="w-44">Memory</th>
                      <th className="w-52">Net ↓ / ↑</th>
                      <th className="w-52">Disk r / w</th>
                    </tr>
                  </thead>
                  <tbody>
                    {running.map((s) => {
                      const h = stats.history.get(s.instance) ?? [];
                      const r = h[h.length - 1]?.rates;
                      const w = workloads.find((x) => x.project === s.project && x.spec.name === s.workload);
                      return (
                        <tr key={s.instance}>
                          <td>
                            <Link
                              to={`/p/${s.project}/workloads/${s.workload}`}
                              className="flex items-center gap-2 font-mono text-[12.5px] hover:text-accent"
                            >
                              <span className="text-fg-3">{w ? kindIcon(w) : <Icon.Container size={14} />}</span>
                              {s.instance}
                            </Link>
                          </td>
                          <td className="text-fg-3">{s.project}</td>
                          <td>
                            <div className="flex items-center gap-2">
                              <Sparkline values={h.map((x) => x.rates?.cpuOfAlloc ?? 0)} max={100} width={56} height={18} />
                              <span className="font-mono text-[11.5px] text-fg-2">{r ? pct(r.cpuOfAlloc) : "—"}</span>
                            </div>
                          </td>
                          <td>
                            <div className="w-32">
                              <div className="mb-1 font-mono text-[11px] text-fg-2">
                                {bytes(s.rss)} <span className="text-fg-4">/ {bytes(s.memory, 0)}</span>
                              </div>
                              <Meter value={s.rss / s.memory} />
                            </div>
                          </td>
                          <td className="font-mono text-[11.5px] text-fg-3">
                            {r ? `${rate(r.netRx)} / ${rate(r.netTx)}` : "—"}
                          </td>
                          <td className="font-mono text-[11.5px] text-fg-3">
                            {r ? `${rate(r.diskRead)} / ${rate(r.diskWrite)}` : "—"}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </Section>

          <div>
            <Section title="Host">
              <div className="card divide-y divide-line">
                <Row k="Version" v={info.data?.version} />
                <Row
                  k="Tailnet"
                  v={
                    ts.data?.enabled ? (
                      <Badge tone={ts.data.state === "Running" ? "green" : "yellow"} dot>
                        {ts.data.state ?? "starting"}
                      </Badge>
                    ) : (
                      <Badge>off</Badge>
                    )
                  }
                />
                <Row k="Node" v={ts.data?.dns_name} mono />
                <Row k="Addresses" v={ts.data?.addresses?.join(", ")} mono />
                <Row k="S3" v={info.data?.s3_endpoint} mono />
                <Row k="Data" v={info.data?.data_dir} mono />
              </div>
            </Section>
            <Section title="Recent events" actions={<Link to="/events" className="btn-ghost btn-sm">All</Link>}>
              <div className="card divide-y divide-line">
                {events.slice(0, 10).map((e, i) => (
                  <div key={i} className="flex items-center gap-3 px-4 py-2 font-mono text-[11.5px]">
                    <span className="w-14 shrink-0 text-fg-4" title={time(e.time)}>
                      {age(e.time, now)}
                    </span>
                    <span className="min-w-0 flex-1 truncate text-fg-2">
                      <span className="text-fg-4">{e.project}/</span>
                      {e.name}
                    </span>
                    <span className={cx("shrink-0", actionClass(e.action))}>{e.action}</span>
                  </div>
                ))}
                {events.length === 0 && <div className="px-4 py-6 text-center text-fg-4">No events yet.</div>}
              </div>
            </Section>
          </div>
        </div>
      </Page>
    </>
  );
}

function Row({ k, v, mono }: { k: string; v: React.ReactNode; mono?: boolean }) {
  return (
    <div className="flex min-h-10 items-center gap-4 px-4 py-2">
      <span className="label w-24 shrink-0">{k}</span>
      <span className={cx("min-w-0 flex-1 truncate text-right", mono && "font-mono text-[12px] text-fg-2")}>
        {v ?? <span className="text-fg-4">—</span>}
      </span>
    </div>
  );
}

/** Sums across instances, `back` samples ago. */
function sumAt(stats: ReturnType<typeof useStats>, back: number) {
  let any = false;
  const s = { cpu: 0, netRx: 0, netTx: 0, rss: 0 };
  for (const h of stats.history.values()) {
    const x = h[h.length - 1 - back];
    if (!x) continue;
    any = true;
    s.rss += x.stats.rss;
    if (x.rates) {
      s.cpu += x.rates.cpu;
      s.netRx += x.rates.netRx;
      s.netTx += x.rates.netTx;
    }
  }
  return any ? s : null;
}
