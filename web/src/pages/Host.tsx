import { useState } from "react";
import { useQueries, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "react-router";
import { api, proj, request } from "../lib/api";
import { age, bytes, dateTime, time } from "../lib/format";
import { useEvents, useNow } from "../lib/live";
import { passkeysSupported, registerPasskey } from "../lib/passkey";
import { useConfig, useInfo, useProjects, useRegistry, useRegistryTokens, useTailscale } from "../lib/queries";
import type { GrantView, Passkey, RegistryTokenCreated, WorkloadView } from "../lib/types";
import { actionClass } from "../shell/Shell";
import { Icon } from "../ui/icons";
import {
  Badge,
  CopyButton,
  Empty,
  ErrorNote,
  Field,
  Loading,
  Modal,
  Note,
  Page,
  PageHeader,
  Properties,
  Section,
  cx,
  useAction,
  useConfirm,
  Ticks,
} from "../ui/kit";
import { ConfigSections, EnableButton, RestartButton, SettingsButton } from "./Config";

// ---------------------------------------------------------------------------
// Registry
// ---------------------------------------------------------------------------

export function Registry() {
  const reg = useRegistry();
  const tokens = useRegistryTokens(!!reg.data?.enabled);
  const qc = useQueryClient();
  const act = useAction();
  const confirm = useConfirm();
  const [creating, setCreating] = useState(false);
  const [created, setCreated] = useState<RegistryTokenCreated | null>(null);
  const refresh = () => qc.invalidateQueries({ queryKey: ["registry"] });

  if (reg.isPending) return <Page><Loading what="registry" /></Page>;
  if (reg.error) return <Page><ErrorNote error={reg.error} /></Page>;
  const r = reg.data!;

  return (
    <>
      <PageHeader
        icon={<Icon.Registry size={18} />}
        kicker="Host"
        title="Registry"
        actions={
          r.enabled && (
            <>
              <SettingsButton group="registry" />
              <button
                className="btn-secondary"
                onClick={() =>
                  act(async () => {
                    const g = await api.post<Record<string, unknown>>("/registry/gc");
                    refresh();
                    return g;
                  }, "Garbage collection finished")
                }
              >
                Collect garbage
              </button>
              <button className="btn-primary" onClick={() => setCreating(true)}>
                <Icon.Plus size={13} /> New token
              </button>
            </>
          )
        }
      />
      <Page>
        {!r.enabled ? (
          <Empty icon={<Icon.Registry />} title="The registry is off" body="A built-in OCI registry to push images to, and run them from."
            action={<EnableButton setting="registry.enabled" label="Turn on the registry" />}
          />
        ) : (
          <>
            {r.tailnet_error && (
              <div className="mb-6">
                <Note>{r.tailnet_error}</Note>
              </div>
            )}
            <Section title="Endpoints">
              <Properties
                cols={1}
                rows={[
                  ...(r.endpoints ?? []).map(
                    (e) =>
                      [
                        "Endpoint",
                        <span className="flex items-center gap-2 font-mono text-[12px]">
                          {e} <CopyButton text={e} />
                        </span>,
                      ] as [string, React.ReactNode],
                  ),
                  ["Pulls", r.anonymous_pull ? "anonymous" : "token required"],
                  ["Stored", bytes(r.bytes)],
                ]}
              />
            </Section>
            <Section title={`Repositories · ${r.repositories.length}`}>
              {r.repositories.length === 0 ? (
                <Empty title="No images yet" body={`docker push ${r.endpoints?.[0] ?? "<endpoint>"}/name:tag`} />
              ) : (
                <div className="card overflow-hidden">
                  <table className="table">
                    <thead>
                      <tr>
                        <th className="w-72">Repository</th>
                        <th>Tags</th>
                        <th className="w-28">Manifests</th>
                      </tr>
                    </thead>
                    <tbody>
                      {r.repositories.map((repo) => (
                        <tr key={repo.name}>
                          <td className="font-mono text-[12.5px]">{repo.name}</td>
                          <td>
                            <div className="flex flex-wrap gap-1.5 py-1.5">
                              {repo.tags.map(([tag, digest]) => (
                                <span key={tag} className="group inline-flex items-center" title={digest}>
                                  <Badge>{tag}</Badge>
                                  <button
                                    className="ml-0.5 hidden text-fg-4 hover:text-err group-hover:inline"
                                    title={`Delete ${repo.name}:${tag}`}
                                    onClick={async () =>
                                      (await confirm({
                                        title: `Delete ${repo.name}:${tag}?`,
                                        body: "The tag is removed; unreferenced layers go at the next garbage collection.",
                                        confirm: "Delete",
                                        danger: true,
                                      })) &&
                                      act(
                                        () =>
                                          api
                                            .del(`/registry/images?reference=${encodeURIComponent(`${repo.name}:${tag}`)}`)
                                            .then(refresh),
                                        `Deleted ${repo.name}:${tag}`,
                                      )
                                    }
                                  >
                                    <Icon.Close size={11} />
                                  </button>
                                </span>
                              ))}
                            </div>
                          </td>
                          <td className="font-mono text-[12px] text-fg-3">{repo.manifests}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </Section>
            <Section title="Tokens">
              {tokens.data?.length ? (
                <div className="card overflow-hidden">
                  <table className="table">
                    <thead>
                      <tr>
                        <th>Name</th>
                        <th className="w-32">Access</th>
                        <th>Repositories</th>
                        <th className="w-48">Created</th>
                        <th className="w-48">Expires</th>
                        <th className="w-24" />
                      </tr>
                    </thead>
                    <tbody>
                      {tokens.data.map((t) => (
                        <tr key={t.name}>
                          <td className="font-mono text-[12.5px]">{t.name}</td>
                          <td>
                            <Badge tone={t.push ? "yellow" : "neutral"}>{t.push ? "push + pull" : "pull"}</Badge>
                          </td>
                          <td className="font-mono text-[11.5px] text-fg-3">{t.repositories?.join(", ") || "all"}</td>
                          <td className="font-mono text-[11.5px] text-fg-3">{dateTime(t.created_at)}</td>
                          <td className="font-mono text-[11.5px] text-fg-3">{t.expires_at ? dateTime(t.expires_at) : "never"}</td>
                          <td>
                            <button
                              className="btn-ghost btn-sm text-err"
                              onClick={async () =>
                                (await confirm({ title: `Revoke ${t.name}?`, body: "Clients using it can no longer push or pull.", confirm: "Revoke", danger: true })) &&
                                act(() => api.del(`/registry/tokens/${t.name}`).then(refresh), `Revoked ${t.name}`)
                              }
                            >
                              Revoke
                            </button>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              ) : (
                <Empty title="No tokens" body="Tokens let docker, podman, or CI push and pull." />
              )}
            </Section>
          </>
        )}
      </Page>
      {creating && (
        <CreateToken
          close={() => setCreating(false)}
          created={(c) => {
            setCreating(false);
            setCreated(c);
            refresh();
          }}
        />
      )}
      <Modal
        open={!!created}
        onClose={() => setCreated(null)}
        title={`Token ${created?.token.name}`}
        footer={
          <button className="btn-primary" onClick={() => setCreated(null)}>
            Done
          </button>
        }
      >
        <Note tone="blue">This is the only time the secret is shown.</Note>
        <div className="mt-4 space-y-3">
          <div>
            <div className="label mb-1">Secret</div>
            <div className="flex items-center gap-2 rounded-[3px] border border-line bg-base px-3 py-2 font-mono text-[12px]">
              <span className="flex-1 break-all">{created?.secret}</span>
              <CopyButton text={created?.secret ?? ""} />
            </div>
          </div>
          {created?.endpoints.map((e) => (
            <div key={e}>
              <div className="label mb-1">Log in</div>
              <div className="flex items-center gap-2 rounded-[3px] border border-line bg-base px-3 py-2 font-mono text-[12px]">
                <span className="flex-1 break-all">
                  docker login {e} -u {created.token.name}
                </span>
                <CopyButton text={`docker login ${e} -u ${created.token.name}`} />
              </div>
            </div>
          ))}
        </div>
      </Modal>
    </>
  );
}

function CreateToken({ close, created }: { close: () => void; created: (c: RegistryTokenCreated) => void }) {
  const [f, setF] = useState({ name: "", push: false, repositories: "", expires: "" });
  const [error, setError] = useState<unknown>(null);
  const go = async () => {
    setError(null);
    try {
      const repos = f.repositories.split(/[\s,]+/).filter(Boolean);
      created(
        await api.post<RegistryTokenCreated>("/registry/tokens", {
          name: f.name,
          push: f.push,
          ...(repos.length ? { repositories: repos } : {}),
          ...(f.expires ? { expires: f.expires } : {}),
        }),
      );
    } catch (e) {
      setError(e);
    }
  };
  return (
    <Modal
      open
      onClose={close}
      title="New registry token"
      footer={
        <>
          <button className="btn-secondary" onClick={close}>
            Cancel
          </button>
          <button className="btn-primary" disabled={!f.name} onClick={go}>
            Create
          </button>
        </>
      }
    >
      <Field label="Name">{(id) => <input id={id} className="input-mono" autoFocus value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} />}</Field>
      <Field label="Repositories" hint="Names, prefix/*, or empty for all">
        {(id) => <input id={id} className="input-mono" value={f.repositories} onChange={(e) => setF({ ...f, repositories: e.target.value })} />}
      </Field>
      <Field label="Expires" hint="e.g. 30d, 12h; empty for never">
        {(id) => <input id={id} className="input-mono" value={f.expires} onChange={(e) => setF({ ...f, expires: e.target.value })} />}
      </Field>
      <label className="flex items-center gap-2 text-fg-2">
        <input type="checkbox" checked={f.push} onChange={(e) => setF({ ...f, push: e.target.checked })} className="accent-[#3ddc97]" />
        Allow pushing
      </label>
      {error != null && (
        <div className="mt-4">
          <ErrorNote error={error} />
        </div>
      )}
    </Modal>
  );
}

// ---------------------------------------------------------------------------
// Tailnet
// ---------------------------------------------------------------------------

export function Tailnet() {
  const ts = useTailscale();
  if (ts.isPending) return <Page><Loading what="tailnet" /></Page>;
  if (ts.error) return <Page><ErrorNote error={ts.error} /></Page>;
  const t = ts.data!;
  const approved = new Set(t.approved_routes ?? []);
  return (
    <>
      <PageHeader
        icon={<Icon.Tailnet size={18} />}
        kicker="Host"
        title={
          <span className="flex items-center gap-3">
            Tailnet
            {t.enabled ? (
              <Badge tone={t.state === "Running" ? "green" : "yellow"} dot>
                {t.state ?? "starting"}
              </Badge>
            ) : (
              <Badge>off</Badge>
            )}
          </span>
        }
        actions={t.enabled && <SettingsButton group="tailscale" />}
      />
      <Page>
        {!t.enabled ? (
          <Empty icon={<Icon.Tailnet />} title="Tailscale is off" body="Join a tailnet to reach workloads, and this console, from your devices."
            action={<EnableButton setting="tailscale.enabled" label="Turn on Tailscale" />}
          />
        ) : (
          <>
            {t.error && (
              <div className="mb-6">
                <Note>{t.error}</Note>
              </div>
            )}
            <Section title="Node">
              <Properties
                rows={[
                  ["Hostname", t.hostname],
                  ["DNS name", t.dns_name && <span className="font-mono text-[12px]">{t.dns_name}</span>],
                  ["Addresses", t.addresses?.length ? <span className="font-mono text-[12px]">{t.addresses.join(", ")}</span> : null],
                  ["State", t.state],
                ]}
              />
            </Section>
            <Section title="Subnet routes">
              {t.advertised_routes?.length ? (
                <div className="card divide-y divide-line">
                  {t.advertised_routes.map((r) => (
                    <div key={r} className="flex h-10 items-center gap-3 px-4">
                      <span className="flex-1 font-mono text-[12px]">{r}</span>
                      {approved.has(r) ? (
                        <Badge tone="green" dot>
                          approved
                        </Badge>
                      ) : (
                        <Badge tone="yellow" dot>
                          awaiting approval
                        </Badge>
                      )}
                    </div>
                  ))}
                </div>
              ) : (
                <Empty title="No routes" body="Workloads with tailnet ports are routed here." />
              )}
            </Section>
            <Section title="Services" actions={!!t.services?.length && <ServeWorkload small />}>
              {t.services?.length ? (
                <div className="card overflow-hidden">
                  <table className="table">
                    <thead>
                      <tr>
                        <th>Service</th>
                        <th className="w-40">Workload</th>
                        <th>Endpoints</th>
                        <th>Addresses</th>
                        <th className="w-32">Status</th>
                      </tr>
                    </thead>
                    <tbody>
                      {t.services.map((s) => (
                        <tr key={s.name}>
                          <td>
                            <div className="font-mono text-[12.5px]">{s.name}</div>
                            {s.dns_name && <div className="font-mono text-[11px] text-fg-4">{s.dns_name}</div>}
                          </td>
                          <td className="font-mono text-[12px] text-fg-2">
                            {s.project}/{s.workload}
                          </td>
                          <td className="font-mono text-[11.5px] text-fg-3">{s.endpoints.join(", ")}</td>
                          <td className="font-mono text-[11.5px] text-fg-3">{s.addresses?.join(", ") || "—"}</td>
                          <td>
                            {s.error ? (
                              <span className="text-[12px] text-warn" title={s.error}>
                                {s.error}
                              </span>
                            ) : (
                              <Badge tone="green" dot>
                                serving
                              </Badge>
                            )}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              ) : (
                <Empty
                  title="No services"
                  body="A Tailscale Service gives a workload a name and address of its own on the tailnet."
                  action={<ServeWorkload />}
                />
              )}
            </Section>
          </>
        )}
      </Page>
    </>
  );
}

/** Pick a workload, then fill in its service. */
function ServeWorkload({ small }: { small?: boolean }) {
  const [open, setOpen] = useState(false);
  const projects = useProjects();
  const lists = useQueries({
    queries: (open ? (projects.data ?? []) : []).map((p) => ({
      queryKey: ["workloads", p],
      queryFn: () => api.get<WorkloadView[]>(`${proj(p)}/workloads`),
    })),
  });
  // A database's server can't be edited itself.
  const workloads = lists.flatMap((l) => l.data ?? []).filter((w) => !w.database && !w.spec.service);
  return (
    <>
      <button className={cx("btn-secondary", small && "btn-sm")} onClick={() => setOpen(true)}>
        <Icon.Plus size={12} /> Serve a workload
      </button>
      <Modal open={open} onClose={() => setOpen(false)} title="Serve which workload?">
        {projects.isPending || lists.some((l) => l.isPending) ? (
          <Loading what="workloads" />
        ) : workloads.length === 0 ? (
          <div className="text-fg-3">There are no workloads that aren't served already.</div>
        ) : (
          <div className="card divide-y divide-line">
            {workloads.map((w) => (
              <Link
                key={`${w.project}/${w.spec.name}`}
                className="flex h-10 items-center px-4 font-mono text-[12.5px] hover:bg-hover"
                to={`/p/${encodeURIComponent(w.project)}/workloads/${encodeURIComponent(w.spec.name)}/access?edit=service`}
              >
                <span className="text-fg-4">{w.project}/</span>
                {w.spec.name}
              </Link>
            ))}
          </div>
        )}
      </Modal>
    </>
  );
}

// ---------------------------------------------------------------------------
// Events
// ---------------------------------------------------------------------------

export function EventsPage() {
  const { events, conn } = useEvents();
  const now = useNow(5000);
  const [filter, setFilter] = useState("");
  const list = events.filter(
    (e) => !filter || `${e.project} ${e.kind} ${e.name} ${e.workload ?? ""} ${e.action} ${e.detail ?? ""}`.includes(filter),
  );
  return (
    <>
      <PageHeader
        icon={<Icon.Events size={18} />}
        kicker="Host"
        title={
          <span className="flex items-center gap-3">
            Events
            <Badge tone={conn === "live" ? "green" : conn === "down" ? "red" : "yellow"} dot={conn === "live" ? "pulse" : true}>
              {conn}
            </Badge>
          </span>
        }
        actions={
          <div className="relative">
            <Icon.Search size={13} className="absolute left-2.5 top-1/2 -translate-y-1/2 text-fg-4" />
            <input className="input w-64 pl-8" placeholder="Filter" value={filter} onChange={(e) => setFilter(e.target.value)} />
          </div>
        }
      />
      <Page>
        <div className="card overflow-hidden">
          <table className="table">
            <thead>
              <tr>
                <th className="w-40">Time</th>
                <th className="w-28">Project</th>
                <th className="w-24">Kind</th>
                <th className="w-48">Resource</th>
                <th className="w-36">Action</th>
                <th>Detail</th>
              </tr>
            </thead>
            <tbody className="font-mono text-[12px]">
              {list.map((e, i) => (
                <tr key={i}>
                  <td className="text-fg-3" title={dateTime(e.time)}>
                    {time(e.time)} <span className="text-fg-4">· {age(e.time, now)}</span>
                  </td>
                  <td className="text-fg-2">{e.project}</td>
                  <td className="text-fg-3">{e.kind}</td>
                  <td>
                    {e.workload && e.workload !== e.name && <span className="text-fg-4">{e.workload}/</span>}
                    {e.name}
                  </td>
                  <td className={actionClass(e.action)}>{e.action}</td>
                  <td className="max-w-[420px] truncate text-fg-3" title={e.detail}>
                    {e.detail && <Ticks text={e.detail} />}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          {list.length === 0 && <div className="px-4 py-8 text-center text-fg-4">No events.</div>}
        </div>
      </Page>
    </>
  );
}

// ---------------------------------------------------------------------------
// Settings
// ---------------------------------------------------------------------------

export function Settings() {
  const info = useInfo();
  const qc = useQueryClient();
  const act = useAction();
  const confirm = useConfirm();
  const now = useNow(30000);
  const passkeys = useQuery({
    queryKey: ["passkeys"],
    queryFn: () => request<Passkey[]>("GET", "/auth/passkeys"),
  });
  const refresh = () => {
    qc.invalidateQueries({ queryKey: ["passkeys"] });
    qc.invalidateQueries({ queryKey: ["grants"] });
  };

  return (
    <>
      <PageHeader icon={<Icon.Settings size={18} />} kicker="Host" title="Settings" />
      <Page>
        <Section
          title="Passkeys"
          actions={
            passkeysSupported() && (
              <button
                className="btn-secondary btn-sm"
                onClick={() => act(() => registerPasskey().then(refresh), "Passkey added")}
              >
                <Icon.Plus size={12} /> Add passkey
              </button>
            )
          }
        >
          {passkeys.isPending ? (
            <Loading />
          ) : passkeys.error ? (
            <ErrorNote error={passkeys.error} />
          ) : (
            <div className="card divide-y divide-line">
              {passkeys.data!.map((k) => (
                <div key={k.id} className="flex items-center gap-4 px-4 py-3">
                  <Icon.Key className="text-fg-3" />
                  <div className="min-w-0 flex-1">
                    <div className="truncate">{k.label}</div>
                    <div className="font-mono text-[11px] text-fg-4">
                      {k.id.slice(0, 16)}… · added {k.created_at ? `${age(k.created_at, now)} ago` : "—"} · last used{" "}
                      {k.last_used ? `${age(k.last_used, now)} ago` : "never"}
                    </div>
                  </div>
                  <button
                    className={cx("btn-ghost btn-sm text-err")}
                    disabled={passkeys.data!.length < 2}
                    title={passkeys.data!.length < 2 ? "Register another passkey before removing this one" : undefined}
                    onClick={async () =>
                      (await confirm({ title: "Remove this passkey?", body: "It can no longer sign in to this console, and clients it gave access lose it.", confirm: "Remove", danger: true })) &&
                      act(() => request("DELETE", `/auth/passkeys/${k.id}`).then(refresh), "Passkey removed")
                    }
                  >
                    Remove
                  </button>
                </div>
              ))}
            </div>
          )}
          <p className="mt-2 text-[12px] text-fg-4">
            Lost access? <span className="font-mono">ownlab web reset</span> on the host removes every passkey; the next visitor
            registers a new one.
          </p>
        </Section>
        <Clients />
        <ConfigSections />
        <Section title="Daemon" actions={<RestartButton />}>
          <Properties
            cols={1}
            rows={[
              ["Version", info.data?.version],
              ["Data", info.data?.data_dir && <span className="font-mono text-[12px]">{info.data.data_dir}</span>],
              ["OIDC issuer", info.data?.issuer && <span className="font-mono text-[12px]">{info.data.issuer}</span>],
              ["S3", info.data?.s3_endpoint && <span className="font-mono text-[12px]">{info.data.s3_endpoint}</span>],
            ]}
          />
        </Section>
      </Page>
    </>
  );
}

/** Other machines and agents that were given access (`ownlab login`). */
function Clients() {
  const qc = useQueryClient();
  const act = useAction();
  const confirm = useConfirm();
  const now = useNow(30000);
  const config = useConfig();
  const mcp = !!(config.data?.settings as { mcp?: { enabled?: boolean } } | undefined)?.mcp?.enabled;
  const grants = useQuery({ queryKey: ["grants"], queryFn: () => api.get<GrantView[]>("/grants") });

  return (
    <Section title="Clients with access">
      {grants.isPending ? (
        <Loading />
      ) : grants.error ? (
        <ErrorNote error={grants.error} />
      ) : (
        grants.data.length > 0 && (
          <div className="card divide-y divide-line">
            {grants.data.map((g) => (
              <div key={g.id} className="flex items-center gap-4 px-4 py-3">
                <div className="min-w-0 flex-1">
                  <div className="flex items-center gap-2">
                    <span className="truncate">{g.client}</span>
                    {g.mcp && <Badge tone="blue">MCP</Badge>}
                    <Badge tone={g.level === "admin" ? "yellow" : "neutral"}>{g.level}</Badge>
                    {g.projects?.map((p) => <Badge key={p}>{p}</Badge>)}
                  </div>
                  <div className="font-mono text-[11px] text-fg-4">
                    given {age(g.created_at, now)} ago · last renewed {age(g.last_used, now)} ago
                  </div>
                </div>
                <button
                  className="btn-ghost btn-sm text-err"
                  onClick={async () =>
                    (await confirm({
                      title: `End the access of ${g.client}?`,
                      body: "It has to sign in again to use this ownlab.",
                      confirm: "End access",
                      danger: true,
                    })) &&
                    act(
                      () => api.del(`/grants/${g.id}`).then(() => qc.invalidateQueries({ queryKey: ["grants"] })),
                      "Access ended",
                    )
                  }
                >
                  End access
                </button>
              </div>
            ))}
          </div>
        )
      )}
      <p className="mt-2 text-[12px] text-fg-4">
        To use this ownlab from another machine, run{" "}
        <span className="font-mono">ownlab login {window.location.host}</span> there.
        {mcp ? (
          <>
            {" "}
            For an AI agent, add the MCP server <span className="font-mono">{window.location.origin}/mcp</span>.
          </>
        ) : (
          " AI agents can connect once the MCP server is turned on below."
        )}
      </p>
    </Section>
  );
}
