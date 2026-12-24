import { useEffect, useRef, useState } from "react";
import { Link, NavLink, Outlet, useLocation, useNavigate } from "react-router";
import { useQueryClient } from "@tanstack/react-query";
import { useEvents, useNow } from "../lib/live";
import {
  useCurrentProject,
  useProjects,
  useDatabases,
  useInfo,
  useWorkloads,
} from "../lib/queries";
import { age, time } from "../lib/format";
import { signOut } from "../lib/passkey";
import { Badge, Dot, cx, stateTone, Ticks } from "../ui/kit";
import { Icon } from "../ui/icons";
import { RestartBanner } from "../pages/Config";
import { DeleteProject } from "./DeleteProject";
import type { WorkloadView } from "../lib/types";

export function workloadState(w: WorkloadView): string {
  if (w.stopped) return "stopped";
  const live = w.instances.filter((i) => !["exited", "failed"].includes(i.state));
  if (live.some((i) => i.state === "running")) return "running";
  if (live.length) return live[0].state;
  if (w.instances.some((i) => i.state === "failed")) return "failed";
  if (w.spec.schedule) return "scheduled";
  if (w.completed) return "exited";
  return w.instances[0]?.state ?? "pending";
}

export function kindIcon(w: WorkloadView, size = 14) {
  if (w.spec.schedule) return <Icon.Job size={size} />;
  return w.spec.kind === "vm" ? <Icon.Vm size={size} /> : <Icon.Container size={size} />;
}

function ProjectSwitcher({ project }: { project: string }) {
  const projects = useProjects();
  const [open, setOpen] = useState(false);
  const [creating, setCreating] = useState("");
  const [deleting, setDeleting] = useState(false);
  const nav = useNavigate();
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!open) return;
    const f = (e: MouseEvent) => !ref.current?.contains(e.target as Node) && setOpen(false);
    window.addEventListener("mousedown", f);
    return () => window.removeEventListener("mousedown", f);
  }, [open]);
  const list = Array.from(new Set([...(projects.data ?? []), project])).sort();
  const go = (p: string) => {
    setOpen(false);
    nav(`/p/${encodeURIComponent(p)}/workloads`);
  };
  return (
    <div className="relative px-3" ref={ref}>
      <button
        className="flex h-10 w-full items-center gap-2.5 rounded-[4px] border border-line-strong bg-panel px-2.5 text-left hover:border-fg-4"
        onClick={() => setOpen(!open)}
      >
        <div className="grid size-5 place-items-center rounded-[3px] bg-accent-bg font-mono text-[10px] uppercase text-accent">
          {project.slice(0, 2)}
        </div>
        <div className="min-w-0 flex-1">
          <div className="label text-[9.5px] leading-none text-fg-4">Project</div>
          <div className="truncate text-[13px] leading-tight">{project}</div>
        </div>
        <Icon.ChevronDown size={14} className="text-fg-3" />
      </button>
      {open && (
        <div className="absolute inset-x-3 top-full z-40 mt-1 rounded-[4px] border border-line-strong bg-panel py-1 shadow-[0_12px_32px_#00000090]">
          <div className="max-h-72 overflow-y-auto">
            {list.map((p) => (
              <button
                key={p}
                className={cx(
                  "flex h-8 w-full items-center gap-2 px-3 text-left text-[12.5px] hover:bg-hover",
                  p === project && "text-accent",
                )}
                onClick={() => go(p)}
              >
                <span className="flex-1 truncate">{p}</span>
                {p === project && <Icon.Check size={13} />}
              </button>
            ))}
          </div>
          <div className="border-t border-line p-2">
            <form
              onSubmit={(e) => {
                e.preventDefault();
                if (/^[a-z][a-z0-9-]{0,62}$/.test(creating)) {
                  go(creating);
                  setCreating("");
                }
              }}
            >
              <input
                className="input-mono h-7"
                placeholder="new project…"
                value={creating}
                onChange={(e) => setCreating(e.target.value.toLowerCase())}
              />
            </form>
            <div className="mt-1 px-0.5 text-[11px] text-fg-4">A project exists once it has a resource.</div>
          </div>
          <div className="border-t border-line py-1">
            <button
              className="flex h-8 w-full items-center gap-2 px-3 text-left text-[12.5px] text-fg-3 hover:bg-hover hover:text-err"
              onClick={() => {
                setOpen(false);
                setDeleting(true);
              }}
            >
              <Icon.Trash size={13} />
              <span className="flex-1 truncate">
                Delete <span className="font-mono">{project}</span>…
              </span>
            </button>
          </div>
        </div>
      )}
      {deleting && <DeleteProject project={project} onClose={() => setDeleting(false)} />}
    </div>
  );
}

function NavItem({
  to,
  icon,
  label,
  count,
  end,
}: {
  to: string;
  icon: React.ReactNode;
  label: string;
  count?: number;
  end?: boolean;
}) {
  return (
    <NavLink
      to={to}
      end={end}
      className={({ isActive }) =>
        cx(
          "group flex h-8 items-center gap-2.5 rounded-[3px] px-2.5 text-[13px] transition-colors",
          isActive ? "bg-accent-bg text-accent" : "text-fg-2 hover:bg-hover hover:text-fg",
        )
      }
    >
      <span className="shrink-0 opacity-90">{icon}</span>
      <span className="flex-1 truncate">{label}</span>
      {count != null && count > 0 && <span className="font-mono text-[10.5px] text-fg-4">{count}</span>}
    </NavLink>
  );
}

function ResourceTree({ project }: { project: string }) {
  const workloads = useWorkloads(project);
  const loc = useLocation();
  // A database's server is listed under Databases.
  const list = [...(workloads.data ?? [])]
    .filter((w) => !w.database)
    .sort((a, b) => a.spec.name.localeCompare(b.spec.name));
  if (!list.length) return null;
  return (
    <div className="mt-1">
      {list.map((w) => {
        const to = `/p/${encodeURIComponent(project)}/workloads/${encodeURIComponent(w.spec.name)}`;
        const active = loc.pathname.startsWith(to + "/") || loc.pathname === to;
        const st = workloadState(w);
        return (
          <Link
            key={w.spec.name}
            to={to}
            className={cx(
              "flex h-7 items-center gap-2 rounded-[3px] pl-7 pr-2.5 text-[12.5px] transition-colors",
              active ? "bg-hover text-fg" : "text-fg-3 hover:bg-hover hover:text-fg-2",
            )}
          >
            <Dot tone={st === "scheduled" ? "blue" : stateTone(st)} pulse={["pending", "pulling", "starting", "stopping"].includes(st)} />
            <span className="flex-1 truncate font-mono text-[12px]">{w.spec.name}</span>
            <span className="text-fg-4">{kindIcon(w, 12)}</span>
          </Link>
        );
      })}
    </div>
  );
}

function Sidebar({ project, user }: { project: string; user: string | null }) {
  const workloads = useWorkloads(project);
  const databases = useDatabases(project);
  const info = useInfo();
  const qc = useQueryClient();
  const p = `/p/${encodeURIComponent(project)}`;
  return (
    <aside className="flex w-[244px] shrink-0 flex-col border-r border-line bg-raise">
      <Link to="/" className="flex h-14 shrink-0 items-center gap-2.5 border-b border-line px-4">
        <Icon.Logo />
        <span className="text-[14px] font-semibold tracking-[-0.01em] text-white">ownlab</span>
      </Link>
      <div className="min-h-0 flex-1 overflow-y-auto pb-4">
        <div className="px-2 pt-3">
          <NavItem to="/" end icon={<Icon.Overview />} label="Overview" />
        </div>
        <div className="mt-4">
          <ProjectSwitcher project={project} />
        </div>
        <div className="mt-2 px-2">
          <NavItem to={`${p}/workloads`} end icon={<Icon.Container />} label="Workloads" count={workloads.data?.length} />
          <ResourceTree project={project} />
          <NavItem to={`${p}/databases`} icon={<Icon.Database />} label="Databases" count={databases.data?.length || undefined} />
          <NavItem to={`${p}/policy`} icon={<Icon.Network />} label="Policy" />
          <NavItem to={`${p}/volumes`} icon={<Icon.Volume />} label="Volumes" />
          <NavItem to={`${p}/snapshots`} icon={<Icon.Copy />} label="Snapshots" />
          <NavItem to={`${p}/buckets`} icon={<Icon.Bucket />} label="Buckets" />
          <NavItem to={`${p}/secrets`} icon={<Icon.Secret />} label="Secrets" />
          <NavItem to={`${p}/trash`} icon={<Icon.Trash />} label="Trash" />
          <NavItem to={`${p}/apply`} icon={<Icon.Apply />} label="Manifest" />
        </div>
        <div className="label mb-1 mt-6 px-5 text-[10px] text-fg-4">Host</div>
        <div className="px-2">
          {info.data?.drives && <NavItem to="/drives" icon={<Icon.Volume />} label="Drives" />}
          <NavItem to="/registry" icon={<Icon.Registry />} label="Registry" />
          <NavItem to="/tailnet" icon={<Icon.Tailnet />} label="Tailnet" />
          <NavItem to="/events" icon={<Icon.Events />} label="Events" />
          <NavItem to="/settings" icon={<Icon.Settings />} label="Settings" />
        </div>
      </div>
      <div className="flex h-12 shrink-0 items-center gap-2.5 border-t border-line px-4">
        <div className="grid size-6 place-items-center rounded-full bg-panel font-mono text-[10px] uppercase text-fg-2">
          {(user ?? "?").slice(0, 1)}
        </div>
        <div className="min-w-0 flex-1 truncate text-[12px] text-fg-2">{user ?? "signed in"}</div>
        <button
          className="btn-ghost btn-sm"
          title="Sign out"
          onClick={async () => {
            await signOut().catch(() => {});
            qc.clear();
            location.href = "/";
          }}
        >
          Sign out
        </button>
      </div>
    </aside>
  );
}

function Breadcrumbs() {
  const loc = useLocation();
  const parts = loc.pathname.split("/").filter(Boolean).map(decodeURIComponent);
  const crumbs: { label: string; to: string }[] = [{ label: "ownlab", to: "/" }];
  if (parts[0] === "p" && parts[1]) {
    crumbs.push({ label: parts[1], to: `/p/${encodeURIComponent(parts[1])}/workloads` });
    let to = `/p/${encodeURIComponent(parts[1])}`;
    for (const x of parts.slice(2)) {
      to += `/${encodeURIComponent(x)}`;
      crumbs.push({ label: x, to });
    }
  } else {
    let to = "";
    for (const x of parts) {
      to += `/${encodeURIComponent(x)}`;
      crumbs.push({ label: x, to });
    }
  }
  return (
    <div className="flex min-w-0 items-center gap-1.5 font-mono text-[11.5px]">
      {crumbs.map((c, i) => (
        <span key={i} className="flex min-w-0 items-center gap-1.5">
          {i > 0 && <span className="text-fg-4">/</span>}
          {i === crumbs.length - 1 ? (
            <span className="truncate text-fg-2">{c.label}</span>
          ) : (
            <Link to={c.to} className="truncate text-fg-4 hover:text-fg-2">
              {c.label}
            </Link>
          )}
        </span>
      ))}
    </div>
  );
}

function EventLog({ open, setOpen }: { open: boolean; setOpen: (b: boolean) => void }) {
  const { events, conn } = useEvents();
  const now = useNow(5000);
  return (
    <div className={cx("shrink-0 border-t border-line bg-raise", open ? "h-[200px]" : "h-8")}>
      <button
        className="flex h-8 w-full items-center gap-3 px-4 text-left hover:bg-hover"
        onClick={() => setOpen(!open)}
      >
        <Icon.ChevronDown size={12} className={cx("text-fg-3 transition-transform", !open && "-rotate-90")} />
        <span className="label">Event log</span>
        <Badge tone={conn === "live" ? "green" : conn === "down" ? "red" : "yellow"} dot={conn === "live" ? "pulse" : true}>
          {conn}
        </Badge>
        {!open && events[0] && (
          <span className="min-w-0 truncate font-mono text-[11px] text-fg-3">
            {time(events[0].time)} {events[0].project}/{events[0].name} {events[0].action}
            {events[0].detail && (
              <>
                {" — "}
                <Ticks text={events[0].detail} />
              </>
            )}
          </span>
        )}
      </button>
      {open && (
        <div className="h-[168px] overflow-y-auto border-t border-line font-mono text-[11.5px]">
          <table className="w-full table-fixed">
            <tbody>
              {events.slice(0, 200).map((e, i) => (
                <tr key={i} className="border-b border-line/60 hover:bg-hover">
                  <td className="w-40 truncate py-1 pl-4 pr-3 text-fg-4 tabular-nums" title={e.time}>
                    {time(e.time)} <span className="text-fg-4/70">{age(e.time, now)}</span>
                  </td>
                  <td className="w-28 truncate px-3 text-fg-3">{e.project}</td>
                  <td className="w-24 truncate px-3 text-fg-4">{e.kind}</td>
                  <td className="w-48 truncate px-3 text-fg-2">
                    {e.workload && e.workload !== e.name ? `${e.workload}/` : ""}
                    {e.name}
                  </td>
                  <td className={cx("w-32 truncate px-3", actionClass(e.action))}>{e.action}</td>
                  <td className="truncate px-3 text-fg-3">{e.detail && <Ticks text={e.detail} />}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

export function actionClass(a: string) {
  if (["failed", "error", "timed-out", "oom"].some((x) => a.includes(x))) return "text-err";
  if (["running", "created", "succeeded", "started", "restored"].includes(a)) return "text-accent";
  if (["deleted", "exited", "stopped", "purged", "trashed"].includes(a)) return "text-fg-3";
  return "text-warn";
}

export function Shell({ user }: { user: string | null }) {
  const project = useCurrentProject();
  const [logOpen, setLogOpen] = useState(() => localStorage.getItem("ownlab.log") === "1");
  useEffect(() => localStorage.setItem("ownlab.log", logOpen ? "1" : "0"), [logOpen]);
  const { conn } = useEvents();
  return (
    <div className="flex h-full">
      <Sidebar project={project} user={user} />
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="flex h-14 shrink-0 items-center gap-4 border-b border-line px-8">
          <Breadcrumbs />
          <div className="flex-1" />
          {/* Only worth a word when the console has lost the daemon. */}
          {conn === "down" && (
            <div className="flex items-center gap-2 font-mono text-[10.5px] uppercase tracking-[0.08em] text-err">
              <Dot tone="red" />
              disconnected
            </div>
          )}
        </header>
        <RestartBanner />
        <main className="min-h-0 flex-1 overflow-y-auto">
          <Outlet />
        </main>
        <EventLog open={logOpen} setOpen={setLogOpen} />
      </div>
    </div>
  );
}
