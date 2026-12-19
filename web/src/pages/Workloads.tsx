import { useState } from "react";
import { Link, useNavigate, useParams } from "react-router";
import { useQueryClient } from "@tanstack/react-query";
import { api, proj, wl } from "../lib/api";
import { age, nameError, pct, until } from "../lib/format";
import { useNow, useStats } from "../lib/live";
import { useInfo, useNetworks, useSecrets, useVolumes, useWorkloads } from "../lib/queries";
import { vmImagesFor } from "../lib/vmImages";
import type { EnvValue, Mount, PortMapping, WorkloadSpec, WorkloadView } from "../lib/types";
import { kindIcon, workloadState } from "../shell/Shell";
import { Icon } from "../ui/icons";
import {
  Badge,
  Empty,
  ErrorNote,
  Field,
  Loading,
  Menu,
  Modal,
  Page,
  PageHeader,
  Sparkline,
  StateBadge,
  cx,
  useAction,
  useConfirm,
} from "../ui/kit";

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
                        <span className="text-fg-4">/{w.stopped ? 0 : w.spec.replicas}</span>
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
      <CreateWorkload project={project} open={creating} onClose={() => setCreating(false)} />
    </>
  );
}

// ---------------------------------------------------------------------------
// New workload
// ---------------------------------------------------------------------------

/** Why `s` can't be a VM's disk image, once something is typed. */
function vmImageError(s: string): string | undefined {
  const v = s.trim();
  if (!v || /^https?:\/\//.test(v) || v.startsWith("/")) return undefined;
  return `${v} looks like a container image. A VM needs a disk image: an http(s) URL or an absolute path.`;
}

function lines(s: string) {
  return s
    .split(/[\n,]/)
    .map((x) => x.trim())
    .filter(Boolean);
}

/** `sh -c '…'`-style splitting: whitespace, with single/double quotes. */
function shellSplit(s: string): string[] {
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
  if (cur || any) out.push(cur);
  return out;
}

function parsePorts(s: string): PortMapping[] {
  return lines(s).map((p) => {
    const m = /^(?:([\d.:a-f[\]]+):)?(\d+):(\d+)(?:\/(tcp|udp))?$/i.exec(p);
    if (!m) throw new Error(`port \`${p}\`: use [BIND:]HOST:GUEST[/udp]`);
    const pm: PortMapping = { host: +m[2], guest: +m[3], protocol: (m[4]?.toLowerCase() as "tcp" | "udp") ?? "tcp" };
    if (m[1]) pm.bind = m[1].replace(/^\[|\]$/g, "");
    return pm;
  });
}

function parseEnv(s: string): Record<string, EnvValue> {
  const env: Record<string, EnvValue> = {};
  for (const l of s.split("\n").map((x) => x.trim()).filter(Boolean)) {
    const sec = /^([A-Za-z_][A-Za-z0-9_]*)@secret=([a-z][a-z0-9-]*)$/.exec(l);
    if (sec) {
      env[sec[1]] = { secret: sec[2] };
      continue;
    }
    const i = l.indexOf("=");
    if (i <= 0) throw new Error(`env \`${l}\`: use KEY=value or KEY@secret=NAME`);
    env[l.slice(0, i)] = l.slice(i + 1);
  }
  return env;
}

function parseMounts(s: string): Mount[] {
  return lines(s).map((m) => {
    const [volume, path, ro] = m.split(":");
    if (!volume || !path?.startsWith("/")) throw new Error(`volume \`${m}\`: use VOLUME:/path[:ro]`);
    return { volume, path, read_only: ro === "ro" };
  });
}

function CreateWorkload({ project, open, onClose }: { project: string; open: boolean; onClose: () => void }) {
  const info = useInfo();
  const qc = useQueryClient();
  const nav = useNavigate();
  const networks = useNetworks(project);
  const volumes = useVolumes(project);
  const secrets = useSecrets(project);
  const [kind, setKind] = useState<"container" | "vm">("container");
  const [f, setF] = useState({
    name: "",
    image: "",
    command: "",
    cpus: "1",
    memory: "512MiB",
    replicas: "1",
    restart: "on-failure",
    networks: [] as string[],
    ports: "",
    env: "",
    mounts: "",
    egress: "",
    tailnet: "",
    schedule: "",
    nested: false,
  });
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  const set = (k: keyof typeof f) => (e: React.ChangeEvent<HTMLInputElement | HTMLTextAreaElement | HTMLSelectElement>) =>
    setF({ ...f, [k]: e.target.value });

  const submit = async () => {
    setError(null);
    try {
      const spec: WorkloadSpec = {
        name: f.name.trim(),
        kind,
        image: f.image.trim(),
        cpus: +f.cpus,
        memory: f.memory.trim(),
        replicas: +f.replicas,
        restart: f.restart as WorkloadSpec["restart"],
      };
      if (f.command.trim()) spec.command = shellSplit(f.command.trim());
      if (f.networks.length) spec.networks = f.networks;
      if (f.ports.trim()) spec.ports = parsePorts(f.ports);
      if (f.env.trim()) spec.env = parseEnv(f.env);
      if (f.mounts.trim()) spec.mounts = parseMounts(f.mounts);
      if (f.egress.trim()) spec.egress = lines(f.egress);
      if (f.tailnet.trim()) spec.tailnet = lines(f.tailnet);
      if (f.schedule.trim()) spec.schedule = f.schedule.trim();
      if (f.nested) spec.nested_containers = true;
      setBusy(true);
      await api.post(`${proj(project)}/workloads`, spec);
      qc.invalidateQueries({ queryKey: ["workloads", project] });
      qc.invalidateQueries({ queryKey: ["projects"] });
      onClose();
      nav(`/p/${project}/workloads/${spec.name}`);
    } catch (e) {
      setError(e);
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal
      open={open}
      onClose={onClose}
      wide
      title={`New workload in ${project}`}
      footer={
        <>
          <button className="btn-secondary" onClick={onClose}>
            Cancel
          </button>
          <button className="btn-primary" onClick={submit} disabled={busy || !f.name || !!nameError(f.name) || !f.image || (kind === "vm" && !!vmImageError(f.image))}>
            {f.schedule ? "Create job" : kind === "vm" ? "Boot VM" : "Run container"}
          </button>
        </>
      }
    >
      <div className="mb-5 grid grid-cols-2 gap-2">
        {(["container", "vm"] as const).map((k) => (
          <button
            key={k}
            className={cx(
              "flex items-start gap-3 rounded-[4px] border p-3 text-left transition-colors",
              kind === k ? "border-accent-line bg-accent-bg" : "border-line-strong hover:border-fg-4",
            )}
            onClick={() => setKind(k)}
          >
            <span className={kind === k ? "text-accent" : "text-fg-3"}>
              {k === "vm" ? <Icon.Vm size={18} /> : <Icon.Container size={18} />}
            </span>
            <span>
              <span className="block font-medium">{k === "vm" ? "Virtual machine" : "Container"}</span>
              <span className="block text-[12px] text-fg-3">
                {k === "vm" ? "A full OS from a disk image, with a serial console." : "An OCI image in its own microVM."}
              </span>
            </span>
          </button>
        ))}
      </div>
      <div className="grid grid-cols-2 gap-x-4">
        <Field label="Name" error={nameError(f.name)}>
          {(id) => (
            <input id={id} className="input-mono" placeholder="api" value={f.name} onChange={(e) => setF({ ...f, name: e.target.value.toLowerCase() })} autoFocus />
          )}
        </Field>
        {kind === "vm" ? (
          <Field
            label="Disk image"
            hint="A raw or qcow2 cloud disk image: an http(s) URL, or an absolute path on the daemon's host. Not a container image."
            error={vmImageError(f.image)}
          >
            {(id) => (
              <input
                id={id}
                className="input-mono"
                placeholder="https://cloud-images.ubuntu.com/noble/current/noble-server-cloudimg-amd64.img"
                value={f.image}
                onChange={set("image")}
              />
            )}
          </Field>
        ) : (
          <Field label="Image" hint="An OCI image, e.g. docker.io/library/nginx:alpine">
            {(id) => <input id={id} className="input-mono" value={f.image} onChange={set("image")} />}
          </Field>
        )}
      </div>
      {kind === "vm" && (
        <div className="-mt-1 mb-4">
          <div className="mb-1.5 text-[12px] text-fg-4">
            Suggested images{info.data?.arch ? ` for ${info.data.arch}` : ""}, all with cloud-init:
          </div>
          <div className="flex flex-wrap gap-1.5">
            {vmImagesFor(info.data?.arch).map((i) => (
              <button
                key={i.label}
                type="button"
                title={i.url}
                className={cx(
                  "h-7 rounded-[3px] border px-2.5 text-[12px]",
                  f.image.trim() === i.url
                    ? "border-accent-line bg-accent-bg text-accent"
                    : "border-line-strong text-fg-2 hover:border-fg-4 hover:text-fg",
                )}
                onClick={() => setF({ ...f, image: i.url })}
              >
                {i.label}
              </button>
            ))}
          </div>
        </div>
      )}
      {kind === "container" && (
        <Field label="Command" hint="Replaces the image's command. Quotes group words.">
          {(id) => <input id={id} className="input-mono" placeholder="(image default)" value={f.command} onChange={set("command")} />}
        </Field>
      )}
      <div className="grid grid-cols-4 gap-x-4">
        <Field label="vCPUs">{(id) => <input id={id} type="number" min={1} className="input-mono" value={f.cpus} onChange={set("cpus")} />}</Field>
        <Field label="Memory">{(id) => <input id={id} className="input-mono" value={f.memory} onChange={set("memory")} />}</Field>
        <Field label="Replicas">
          {(id) => <input id={id} type="number" min={0} className="input-mono" value={f.replicas} onChange={set("replicas")} />}
        </Field>
        <Field label="Restart">
          {(id) => (
            <select id={id} className="input-mono" value={f.restart} onChange={set("restart")}>
              <option value="on-failure">on-failure</option>
              <option value="always">always</option>
              <option value="never">never</option>
            </select>
          )}
        </Field>
      </div>
      <Field label="Networks" hint="Without any, it joins the project's default network.">
        {() => (
          <div className="flex flex-wrap gap-1.5">
            {(networks.data ?? []).map((n) => {
              const on = f.networks.includes(n.spec.name);
              return (
                <button
                  key={n.spec.name}
                  className={cx("btn btn-sm", on ? "border-accent-line bg-accent-bg text-accent" : "border-line-strong text-fg-3")}
                  onClick={() =>
                    setF({ ...f, networks: on ? f.networks.filter((x) => x !== n.spec.name) : [...f.networks, n.spec.name] })
                  }
                >
                  {n.spec.name}
                </button>
              );
            })}
            {!networks.data?.length && <span className="text-fg-4">No networks yet.</span>}
          </div>
        )}
      </Field>
      <div className="grid grid-cols-2 gap-x-4">
        <Field label="Published ports" hint="[BIND:]HOST:GUEST, one per line">
          {(id) => <textarea id={id} rows={2} className="input-mono h-auto py-1.5" placeholder="8080:80" value={f.ports} onChange={set("ports")} />}
        </Field>
        <Field label="Tailnet ports" hint="PORT[/udp], reachable from the tailnet">
          {(id) => <textarea id={id} rows={2} className="input-mono h-auto py-1.5" placeholder="80" value={f.tailnet} onChange={set("tailnet")} />}
        </Field>
        <Field
          label="Environment"
          hint={
            <>
              KEY=value or KEY@secret=NAME
              {secrets.data?.length ? ` · secrets: ${secrets.data.map((s) => s.name).join(", ")}` : ""}
            </>
          }
        >
          {(id) => <textarea id={id} rows={3} className="input-mono h-auto py-1.5" value={f.env} onChange={set("env")} />}
        </Field>
        <Field
          label="Volumes"
          hint={<>VOLUME:/path[:ro]{volumes.data?.length ? ` · ${volumes.data.map((v) => v.spec.name).join(", ")}` : ""}</>}
        >
          {(id) => <textarea id={id} rows={3} className="input-mono h-auto py-1.5" placeholder="data:/var/lib/data" value={f.mounts} onChange={set("mounts")} />}
        </Field>
        <Field label="Egress" hint="host:port or cidr:port[/udp]; nothing else outside its networks is reachable">
          {(id) => <textarea id={id} rows={2} className="input-mono h-auto py-1.5" placeholder="0.0.0.0/0:443" value={f.egress} onChange={set("egress")} />}
        </Field>
        <Field label="Schedule" hint="Cron: runs as a job instead of staying up">
          {(id) => <input id={id} className="input-mono" placeholder="*/15 * * * *" value={f.schedule} onChange={set("schedule")} />}
        </Field>
      </div>
      {kind === "container" && (
        <label className="flex items-center gap-2 text-fg-2">
          <input type="checkbox" checked={f.nested} onChange={(e) => setF({ ...f, nested: e.target.checked })} className="accent-[#3ddc97]" />
          Nested containers (prepare the guest for Docker or Podman)
        </label>
      )}
      {error != null && (
        <div className="mt-4">
          <ErrorNote error={error} />
        </div>
      )}
    </Modal>
  );
}

export type { WorkloadView };
