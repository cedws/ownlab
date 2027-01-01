// The daemon's settings (its config.toml), and restarting it to apply them.

import { createContext, useContext, useState, type ReactNode } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { api } from "../lib/api";
import { items } from "../lib/spec";
import { useConfig } from "../lib/queries";
import type { ConfigView } from "../lib/types";
import { Check } from "../ui/form";
import { ErrorNote, Field, Loading, Modal, Note, Properties, Section, Spinner, cx, useAction, useConfirm } from "../ui/kit";

interface Setting {
  key: string;
  label: string;
  hint?: string;
  /** What it is when it isn't set. */
  unset?: string;
  /** Yes/no settings; `auto` can also be left to the daemon. */
  kind?: "bool" | "auto" | "port" | "list";
}

interface SettingGroup {
  title: string;
  settings: Setting[];
}

const GROUPS = {
  general: {
    title: "General",
    settings: [
      { key: "bind", label: "Publish on", hint: "The host address published ports bind to, unless a workload names one.", unset: "127.0.0.1" },
      { key: "limits.project_disk", label: "Disk space per project", hint: "The most each project may take, e.g. 200GiB. Volumes and disks count with their full size.", unset: "no limit" },
      { key: "s3_port", label: "S3 port", kind: "port", hint: "Tailnet HTTPS port of the S3 endpoint; 0 for none.", unset: "9000" },
      { key: "ipv6_prefix", label: "IPv6 prefix", hint: "Instances get their addresses from it. Changing it moves every project.", unset: "random, kept" },
      { key: "issuer", label: "OIDC issuer", hint: "The issuer in workloads' identity tokens.", unset: "http://metadata.ownlab.internal" },
    ],
  },
  tailscale: {
    title: "Tailscale",
    settings: [
      { key: "tailscale.enabled", label: "Join a tailnet", kind: "bool" },
      { key: "tailscale.hostname", label: "Node name", unset: "ownlab" },
      { key: "tailscale.tags", label: "Tags", kind: "list", hint: "ACL tags of the node, e.g. tag:ownlab. The auth key, or whoever logs in, must own them." },
      { key: "tailscale.auth_key_file", label: "Auth key file", hint: "A file on the host. Without one, the daemon shows a login link.", unset: "none" },
      { key: "tailscale.login_server", label: "Login server", hint: "For Headscale.", unset: "Tailscale's" },
    ],
  },
  web: {
    title: "Web console",
    settings: [
      { key: "web.enabled", label: "Serve this console", kind: "auto", unset: "on with Tailscale" },
      { key: "web.tailnet_port", label: "Tailnet port", kind: "port", unset: "443" },
      { key: "web.setup_port", label: "Setup page port", kind: "port", hint: "Host port of the page that shows the login link; 0 for none.", unset: "8090" },
      { key: "web.setup_bind", label: "Setup page address", unset: "0.0.0.0" },
    ],
  },
  mcp: {
    title: "MCP server",
    settings: [
      { key: "mcp.enabled", label: "Let AI agents connect", kind: "bool", hint: "Each one still needs your approval here before it can do anything." },
    ],
  },
  registry: {
    title: "Registry",
    settings: [
      { key: "registry.enabled", label: "Run a registry", kind: "bool" },
      { key: "registry.port", label: "Host port", kind: "port", hint: "0 for the tailnet only.", unset: "5000" },
      { key: "registry.bind", label: "Host address", unset: "as published ports" },
      { key: "registry.tailnet", label: "Serve on the tailnet", kind: "auto", unset: "on with Tailscale" },
      { key: "registry.tailnet_port", label: "Tailnet port", kind: "port", unset: "443" },
      { key: "registry.anonymous_pull", label: "Allow pulls without a token", kind: "bool" },
    ],
  },
  metrics: {
    title: "Metrics",
    settings: [
      { key: "metrics.otlp_endpoint", label: "OTLP collector", hint: "OpenTelemetry metrics are pushed here, e.g. http://localhost:4318.", unset: "none" },
      { key: "metrics.interval", label: "Every", unset: "60s" },
    ],
  },
  guests: {
    title: "Guest kernel and firmware",
    settings: [
      { key: "kernel", label: "Kernel", hint: "Path of an uncompressed kernel for containers, on the host.", unset: "ownlab's, downloaded" },
      { key: "kernel_modules", label: "Kernel modules", hint: "The /lib/modules directory that goes with it.", unset: "none" },
      { key: "firmware", label: "VM firmware", hint: "Path of a cloud-hypervisor UEFI build, on the host.", unset: "downloaded" },
    ],
  },
} satisfies Record<string, SettingGroup>;

type GroupName = keyof typeof GROUPS;
type Value = string | boolean;

const at = (settings: ConfigView["settings"], key: string): unknown =>
  key.split(".").reduce<unknown>((v, k) => (v as Record<string, unknown> | undefined)?.[k], settings);

/** A setting as its field holds it. */
function fieldOf(s: Setting, v: unknown): Value {
  if (s.kind === "bool") return v === true;
  if (s.kind === "auto") return v == null ? "" : v ? "on" : "off";
  if (s.kind === "list") return ((v as string[] | undefined) ?? []).join(", ");
  return v == null ? "" : String(v);
}

/** What the field's text means, for the daemon; `null` removes the setting. */
function valueOf(s: Setting, v: Value): unknown {
  if (typeof v === "boolean") return v;
  const t = v.trim();
  if (!t) return null;
  if (s.kind === "auto") return t === "on";
  if (s.kind === "list") return items(t);
  if (s.kind === "port") {
    if (!/^\d+$/.test(t) || +t > 65535) throw new Error(`${s.label}: \`${t}\` is not a port`);
    return +t;
  }
  return t;
}

/** Changes that can move or end this very page. */
function endsConsole(changes: Record<string, unknown>): string | undefined {
  if (changes["tailscale.enabled"] === false || changes["web.enabled"] === false)
    return "This console is only served on the tailnet: after the restart you can't open it any more. To undo this, edit config.toml on the host.";
  const moving = ["tailscale.hostname", "tailscale.login_server", "tailscale.tags", "web.tailnet_port"];
  if (moving.some((k) => k in changes))
    return "This can change the console's address, or need a new login to the tailnet. Passkeys only work on the name they were made for. If the console doesn't come back, edit config.toml on the host.";
  return undefined;
}

// ---------------------------------------------------------------------------
// Restarting
// ---------------------------------------------------------------------------

/** Wait for the daemon to stop and come back, then load the page again. */
async function comeBack(expired: () => void) {
  let down = false;
  const giveUp = Date.now() + 4 * 60_000;
  for (;;) {
    await new Promise((r) => setTimeout(r, 1000));
    const status = await fetch("/api/v1/info", { signal: AbortSignal.timeout(5000) }).then(
      (r) => r.status,
      () => 0,
    );
    // A new daemon knows no sessions: it answers 401.
    if (status === 401 || (down && status === 200)) return location.assign(location.pathname);
    if (status !== 200) down = true;
    if (Date.now() > giveUp) expired();
  }
}

const RestartCtx = createContext<(note?: string) => Promise<void>>(async () => {});
const useRestart = () => useContext(RestartCtx);

export function RestartProvider({ children }: { children: ReactNode }) {
  const act = useAction();
  const confirm = useConfirm();
  const [state, setState] = useState<"" | "waiting" | "late">("");
  const restart = async (note?: string) => {
    const ok = await confirm({
      title: "Restart the daemon?",
      body: (
        <>
          {note && <span className="mb-2 block">{note}</span>}
          Every container and VM on this host stops, and starts again once the daemon is back. You then sign in again.
        </>
      ),
      confirm: "Restart",
      danger: true,
    });
    if (ok && (await act(() => api.post("/restart")))) {
      setState("waiting");
      comeBack(() => setState("late"));
    }
  };
  return (
    <RestartCtx.Provider value={restart}>
      {children}
      <Modal open={!!state} onClose={() => {}} title="Restarting">
        <div className="flex items-center gap-3 text-fg-2">
          <Spinner />
          {state === "late"
            ? "The daemon isn't back yet. Its log on the host says why; its address may also have changed."
            : "Stopping instances and starting the daemon again. This page reloads when it's back."}
        </div>
      </Modal>
    </RestartCtx.Provider>
  );
}

export function RestartButton() {
  const restart = useRestart();
  return (
    <button className="btn-secondary btn-sm" onClick={() => restart()}>
      Restart
    </button>
  );
}

/** Shown on every page while saved settings wait for a restart. */
export function RestartBanner() {
  const config = useConfig();
  const restart = useRestart();
  if (!config.data?.restart_needed) return null;
  return (
    <div className="flex shrink-0 items-center gap-3 border-b border-warn-line bg-warn-bg px-8 py-2 text-[12.5px] text-warn">
      <span className="flex-1">Settings were changed. They apply when the daemon restarts.</span>
      <button className="btn-secondary btn-sm" onClick={() => restart()}>
        Restart now
      </button>
    </div>
  );
}

// ---------------------------------------------------------------------------
// Settings
// ---------------------------------------------------------------------------

function useSave() {
  const qc = useQueryClient();
  const restart = useRestart();
  /** Save, then offer the restart that applies it. */
  return async (changes: Record<string, unknown>) => {
    const view = await api.patch<ConfigView>("/config", changes);
    qc.setQueryData(["config"], view);
    if (view.restart_needed) restart(endsConsole(changes));
  };
}

/** Turns a feature on. */
export function EnableButton({ setting, label }: { setting: string; label: string }) {
  const save = useSave();
  const act = useAction();
  const config = useConfig();
  if (config.data && at(config.data.settings, setting) === true) {
    return <span className="text-[12.5px] text-fg-3">It's turned on, and starts when the daemon restarts.</span>;
  }
  return (
    <>
      <button
        className="btn-primary"
        onClick={() =>
          act(() => save({ [setting]: true }), "Saved")
        }
      >
        {label}
      </button>
    </>
  );
}

function SettingsDialog({ group, view, close }: { group: GroupName; view: ConfigView; close: () => void }) {
  const { title, settings }: SettingGroup = GROUPS[group];
  const save = useSave();
  const confirm = useConfirm();
  const [before] = useState(() => Object.fromEntries(settings.map((s) => [s.key, fieldOf(s, at(view.settings, s.key))])));
  const [f, setF] = useState(before);
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  const changed = settings.filter((s) => f[s.key] !== before[s.key]);
  const put = (k: string, v: Value) => setF({ ...f, [k]: v });

  const go = async () => {
    if (busy || !changed.length) return;
    setError(null);
    setBusy(true);
    try {
      const changes = Object.fromEntries(changed.map((s) => [s.key, valueOf(s, f[s.key])]));
      const risk = endsConsole(changes);
      if (risk && !(await confirm({ title: "Save this?", body: risk, confirm: "Save", danger: true }))) return;
      await save(changes);
      close();
    } catch (e) {
      setError(e);
    } finally {
      setBusy(false);
    }
  };

  return (
    <>
      <Modal
        open
        onClose={close}
        title={`${title} settings`}
        footer={
          <>
            <button className="btn-secondary" onClick={close}>
              Cancel
            </button>
            <button className="btn-primary" disabled={busy || !changed.length} onClick={go}>
              Save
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
          {settings.map((s) =>
            s.kind === "bool" ? (
              <Check key={s.key} label={s.label} checked={f[s.key] === true} onChange={(b) => put(s.key, b)} />
            ) : (
              <Field key={s.key} label={s.label} hint={s.hint}>
                {(id) =>
                  s.kind === "auto" ? (
                    <select id={id} className="input-mono" value={f[s.key] as string} onChange={(e) => put(s.key, e.target.value)}>
                      <option value="">default ({s.unset})</option>
                      <option value="on">on</option>
                      <option value="off">off</option>
                    </select>
                  ) : (
                    <input
                      id={id}
                      className="input-mono"
                      placeholder={s.unset}
                      value={f[s.key] as string}
                      onChange={(e) => put(s.key, e.target.value)}
                    />
                  )
                }
              </Field>
            ),
          )}
          <button type="submit" hidden />
        </form>
        {error != null && <ErrorNote error={error} title="Not saved" />}
      </Modal>
    </>
  );
}

export function SettingsButton({ group, small }: { group: GroupName; small?: boolean }) {
  const config = useConfig();
  const [open, setOpen] = useState(false);
  return (
    <>
      <button
        className={cx("btn-secondary", small && "btn-sm")}
        disabled={!config.data || !!config.data.error}
        onClick={() => setOpen(true)}
      >
        {small ? "Edit" : "Settings"}
      </button>
      {open && config.data && <SettingsDialog group={group} view={config.data} close={() => setOpen(false)} />}
    </>
  );
}

function shown(s: Setting, v: unknown): ReactNode {
  if (s.kind === "bool") return v ? "yes" : "no";
  if (v == null || (Array.isArray(v) && !v.length)) return <span className="text-fg-4">{s.unset ?? "none"}</span>;
  if (typeof v === "boolean") return v ? "yes" : "no";
  return <span className="font-mono text-[12px]">{Array.isArray(v) ? v.join(", ") : String(v)}</span>;
}

/** Every group of settings, each with a button to change it. */
export function ConfigSections() {
  const config = useConfig();
  if (config.isPending) return <Loading what="settings" />;
  if (config.error || !config.data) return <ErrorNote error={config.error} />;
  const { settings, file, error } = config.data;
  return (
    <>
      {error && (
        <div className="mb-6">
          <Note>{`${file} can't be used, so settings can't be changed here until it's fixed on the host: ${error}`}</Note>
        </div>
      )}
      {(Object.keys(GROUPS) as GroupName[]).map((g) => {
        const group: SettingGroup = GROUPS[g];
        return (
          <Section key={g} title={group.title} actions={<SettingsButton group={g} small />}>
            <Properties rows={group.settings.map((s) => [s.label, shown(s, at(settings, s.key))])} />
          </Section>
        );
      })}
      <p className="-mt-4 mb-8 text-[12px] text-fg-4">
        Kept in <span className="font-mono">{file}</span>. The paths of the programs the daemon runs (
        <span className="font-mono">[tools]</span>) can only be changed there.
      </p>
    </>
  );
}
