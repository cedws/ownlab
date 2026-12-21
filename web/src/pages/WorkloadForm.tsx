// Creating a workload, and editing everything about one.

import { useMemo, useState } from "react";
import { Link, useNavigate } from "react-router";
import { useQueryClient } from "@tanstack/react-query";
import { api, proj, wl } from "../lib/api";
import { nameError } from "../lib/format";
import { addRules } from "../lib/policy";
import { useInfo, useSecrets, useVolumes } from "../lib/queries";
import { effectOf, items, workloadFields, workloadSpec, type WorkloadFields } from "../lib/spec";
import type { WorkloadSpec, WorkloadView } from "../lib/types";
import { vmImagesFor } from "../lib/vmImages";
import { Check, Group, Rows } from "../ui/form";
import { Icon } from "../ui/icons";
import { ErrorNote, Field, Modal, Note, cx, useToast } from "../ui/kit";

/** Why `s` can't be a VM's disk image, once something is typed. */
function vmImageError(s: string): string | undefined {
  const v = s.trim();
  if (!v || /^https?:\/\//.test(v) || v.startsWith("/")) return undefined;
  return `${v} looks like a container image. A VM needs a disk image: an http(s) URL or an absolute path.`;
}

const EFFECT = {
  none: "Nothing changed.",
  live: "Applies to running instances at once.",
  resize: "Running instances are resized without a restart if they have room; otherwise they are replaced.",
  replace: "Running instances are replaced: they stop and start again with the new settings.",
};

/** The part of the form to show first (`?edit=service`). */
export type FormFocus = "service" | undefined;

export function WorkloadForm({
  project,
  edit,
  focus,
  onClose,
}: {
  project: string;
  /** The workload to change; none makes a new one. */
  edit?: WorkloadView;
  focus?: FormFocus;
  onClose: () => void;
}) {
  const info = useInfo();
  const qc = useQueryClient();
  const nav = useNavigate();
  const toast = useToast();
  const volumes = useVolumes(project);
  const secrets = useSecrets(project);
  const [kind, setKind] = useState(edit?.spec.kind ?? "container");
  // What the form started with; the page behind it keeps refreshing.
  const [base] = useState<WorkloadSpec>(
    () =>
      edit?.spec ?? { name: "", kind: "container", image: "", cpus: 1, memory: "512MiB", replicas: 1, restart: "on-failure", concurrency: "forbid" },
  );
  const [before] = useState(() => workloadFields(base));
  const [f, setF] = useState(before);
  const [egress, setEgress] = useState("");
  const [tailnet, setTailnet] = useState("");
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  const put = <K extends keyof WorkloadFields>(k: K, v: WorkloadFields[K]) => setF((f) => ({ ...f, [k]: v }));
  const vm = kind === "vm";

  /** The spec as the form has it, or what's wrong with it. */
  const draft = useMemo(() => {
    try {
      const spec: WorkloadSpec = { ...workloadSpec(base, before, f), kind };
      // Filled in before switching to the other kind, which hides them.
      const hidden: (keyof WorkloadSpec)[] = vm ? ["entrypoint", "command", "env", "scratch", "sockets", "nested_containers"] : ["disk", "ssh_keys"];
      if (!edit) for (const k of hidden) Object.assign(spec, { [k]: undefined });
      return { spec };
    } catch (error) {
      return { error };
    }
  }, [base, before, f, kind, vm, edit]);
  const effect = draft.spec ? effectOf(base, draft.spec) : undefined;

  const submit = async () => {
    setError(draft.error ?? null);
    if (!draft.spec) return;
    const spec = draft.spec;
    setBusy(true);
    try {
      if (edit) {
        await api.put(wl(project, spec.name), spec);
        toast("ok", `Saved ${spec.name}`);
      } else {
        await api.post(`${proj(project)}/workloads`, spec);
        // Its egress and tailnet ports are policy rules.
        const rules: string[] = [];
        if (egress.trim()) rules.push(`${spec.name} -> internet: ${items(egress).join(", ")}`);
        if (tailnet.trim()) rules.push(`tailnet -> ${spec.name}:${items(tailnet).join(", ")}`);
        await addRules(project, rules).catch((e) => {
          throw new Error(`${spec.name} was created, but adding its rules to the policy failed: ${e.message}`);
        });
      }
      for (const k of ["policy", "workloads", "workload"]) qc.invalidateQueries({ queryKey: [k, project] });
      qc.invalidateQueries({ queryKey: ["projects"] });
      onClose();
      if (!edit) nav(`/p/${project}/workloads/${spec.name}`);
    } catch (e) {
      setError(e);
    } finally {
      setBusy(false);
    }
  };

  const text = (k: keyof WorkloadFields, label: string, hint?: string, placeholder?: string, type?: string) => (
    <Field label={label} hint={hint}>
      {(id) => (
        <input
          id={id}
          type={type}
          className="input-mono"
          placeholder={placeholder}
          value={f[k] as string}
          onChange={(e) => put(k, e.target.value as never)}
        />
      )}
    </Field>
  );
  const area = (k: keyof WorkloadFields, label: string, hint?: string, placeholder?: string, rows = 3) => (
    <Field label={label} hint={hint}>
      {(id) => (
        <textarea
          id={id}
          rows={rows}
          className="input-mono h-auto resize-y py-1.5"
          placeholder={placeholder}
          value={f[k] as string}
          onChange={(e) => put(k, e.target.value as never)}
        />
      )}
    </Field>
  );
  const secretOptions = (secrets.data ?? []).map((s) => ({ value: s.name, label: s.name }));
  const volumeOptions = (volumes.data ?? [])
    .filter((v) => !v.database)
    .map((v) => ({ value: v.spec.name, label: `${v.spec.name} (${v.spec.size})` }));

  return (
    <Modal
      open
      onClose={onClose}
      wide
      title={edit ? `Edit ${edit.spec.name}` : `New workload in ${project}`}
      footer={
        <>
          {edit && effect && <span className="mr-auto text-[12px] text-fg-3">{EFFECT[effect]}</span>}
          <button className="btn-secondary" onClick={onClose}>
            Cancel
          </button>
          <button
            className="btn-primary"
            onClick={submit}
            disabled={busy || !f.name || !!nameError(f.name) || !f.image || (vm && !!vmImageError(f.image)) || (!!edit && effect === "none")}
          >
            {edit ? "Save" : f.schedule ? "Create job" : vm ? "Boot VM" : "Run container"}
          </button>
        </>
      }
    >
      {edit?.origin === "apply" && (
        <div className="mb-4">
          <Note tone="blue">
            This workload came from a manifest file. The file isn't changed: applying it again undoes what you save here,
            unless you copy the project's current manifest from its Manifest page first.
          </Note>
        </div>
      )}
      {!edit && (
        <div className="mb-5 grid grid-cols-2 gap-2">
          {(["container", "vm"] as const).map((k) => (
            <button
              key={k}
              type="button"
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
      )}
      <div className={cx("grid gap-x-4", !edit && "grid-cols-2")}>
        {!edit && (
          <Field label="Name" error={nameError(f.name)}>
            {(id) => (
              <input id={id} className="input-mono" placeholder="api" value={f.name} onChange={(e) => put("name", e.target.value.toLowerCase())} autoFocus />
            )}
          </Field>
        )}
        <Field
          label={vm ? "Disk image" : "Image"}
          hint={
            vm
              ? edit
                ? "Only used for new disks: an existing VM keeps the disk it has."
                : "A raw or qcow2 cloud disk image: an http(s) URL, or an absolute path on the daemon's host. Not a container image."
              : "An OCI image, e.g. docker.io/library/nginx:alpine"
          }
          error={vm ? vmImageError(f.image) : undefined}
        >
          {(id) => <input id={id} className="input-mono" value={f.image} onChange={(e) => put("image", e.target.value)} />}
        </Field>
      </div>
      {vm && !edit && (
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
                onClick={() => put("image", i.url)}
              >
                {i.label}
              </button>
            ))}
          </div>
        </div>
      )}
      <div className="grid grid-cols-4 gap-x-4">
        {text("cpus", "vCPUs", undefined, undefined, "number")}
        {text("memory", "Memory")}
        {text("replicas", "Replicas", undefined, undefined, "number")}
        <Field label="Restart">
          {(id) => (
            <select id={id} className="input-mono" value={f.restart} onChange={(e) => put("restart", e.target.value)}>
              <option value="on-failure">on-failure</option>
              <option value="always">always</option>
              <option value="never">never</option>
            </select>
          )}
        </Field>
      </div>
      {!vm && (
        <div className="grid grid-cols-2 gap-x-4">
          {area("command", "Command", "Replaces the image's command. Quotes group words.", "(image default)", 1)}
          {area("entrypoint", "Entrypoint", "Replaces the image's entrypoint.", "(image default)", 1)}
        </div>
      )}

      <Group title="Network" open={!edit || f.ports.length > 0}>
        <Rows
          label="Published ports"
          hint="Host ports that reach the workload. They bind to the daemon's default address unless one is given."
          add="Add port"
          fresh={{ protocol: "tcp" }}
          columns={[
            { key: "host", placeholder: "host port", width: "w-28" },
            { key: "guest", placeholder: "workload port", width: "w-32" },
            { key: "protocol", width: "w-20", options: [{ value: "tcp", label: "tcp" }, { value: "udp", label: "udp" }] },
            { key: "bind", placeholder: "host address (optional)" },
          ]}
          rows={f.ports}
          onChange={(v) => put("ports", v)}
        />
        {edit ? (
          <p className="mb-4 text-[12px] text-fg-3">
            What it may connect to, and who may connect to it, is in the{" "}
            <Link className="text-accent hover:underline" to={`/p/${encodeURIComponent(project)}/policy?focus=${encodeURIComponent(f.name)}`}>
              project's policy
            </Link>
            .
          </p>
        ) : (
          <div className="grid grid-cols-2 gap-x-4">
            <Field label="Tailnet ports" hint="PORT[/udp], reachable from the tailnet (adds a policy rule)">
              {(id) => <textarea id={id} rows={2} className="input-mono h-auto py-1.5" placeholder="80" value={tailnet} onChange={(e) => setTailnet(e.target.value)} />}
            </Field>
            <Field label="Egress" hint="host:port, cidr:port or *:port[/udp] (adds a policy rule); nothing else outside the project is reachable">
              {(id) => <textarea id={id} rows={2} className="input-mono h-auto py-1.5" placeholder="*:443" value={egress} onChange={(e) => setEgress(e.target.value)} />}
            </Field>
          </div>
        )}
      </Group>

      <Group title="Tailscale Service" open={focus === "service" || !!f.serviceName}>
        {text("serviceName", "Service name", "Served on the tailnet as `svc:NAME`, which must be defined in the tailnet. Clear it to stop serving.", "web")}
        <Rows
          label="Endpoints"
          add="Add endpoint"
          fresh={{ mode: "https", port: "443" }}
          columns={[
            {
              key: "mode",
              width: "w-44",
              options: ["https", "http", "tcp"].map((m) => ({ value: m, label: m })),
            },
            { key: "port", placeholder: "tailnet port" },
            { key: "target", placeholder: "workload port" },
          ]}
          rows={f.endpoints}
          onChange={(v) => put("endpoints", v)}
        />
        {area("appCaps", "App capabilities", "Passed on in the `Tailscale-App-Capabilities` header; one per line.", "example.com/cap/app", 1)}
      </Group>

      <Group title={vm ? "Secrets" : "Environment and secrets"} open={!edit || f.env.length > 0 || f.secrets.length > 0}>
        {!vm && (
          <Rows
            label="Environment"
            add="Add variable"
            fresh={{ kind: "value" }}
            columns={(r) => [
              { key: "name", placeholder: "NAME", width: "w-52" },
              { key: "kind", width: "w-24", options: [{ value: "value", label: "value" }, { value: "secret", label: "secret" }] },
              r.kind === "secret"
                ? { key: "value", options: secretOptions, placeholder: "choose a secret" }
                : { key: "value", multiline: true },
            ]}
            rows={f.env}
            onChange={(v) => put("env", v)}
          />
        )}
        <Field label={vm ? "Secrets" : "Other secrets"} hint={`Readable through the metadata service${vm ? "" : ", besides those in the environment"}.`}>
          {() => {
            const all = [...new Set([...secretOptions.map((s) => s.value), ...f.secrets])];
            return all.length ? (
              <div className="flex flex-wrap gap-x-4 gap-y-1.5">
                {all.map((s) => (
                  <label key={s} className="flex items-center gap-1.5 font-mono text-[12px] text-fg-2">
                    <input
                      type="checkbox"
                      className="accent-[#3ddc97]"
                      checked={f.secrets.includes(s)}
                      onChange={(e) => put("secrets", e.target.checked ? [...f.secrets, s] : f.secrets.filter((x) => x !== s))}
                    />
                    {s}
                  </label>
                ))}
              </div>
            ) : (
              <span className="text-[12px] text-fg-4">The project has no secrets.</span>
            );
          }}
        </Field>
      </Group>

      <Group title="Storage" open={!edit || f.mounts.length > 0 || !!f.disk}>
        <Rows
          label="Volumes"
          hint={volumeOptions.length ? undefined : "The project has no volumes yet; make one on its Volumes page."}
          add="Mount a volume"
          fresh={{ mode: "rw" }}
          columns={[
            { key: "volume", options: volumeOptions, placeholder: "choose a volume", width: "w-56" },
            { key: "path", placeholder: "/var/lib/data" },
            { key: "mode", width: "w-32", options: [{ value: "rw", label: "read-write" }, { value: "ro", label: "read-only" }] },
          ]}
          rows={f.mounts}
          onChange={(v) => put("mounts", v)}
        />
        <div className="grid grid-cols-2 gap-x-4">
          {vm
            ? text("disk", "Disk size", "The VM's own disk. It can grow, not shrink.", "(the image's size)")
            : text("scratch", "Scratch disk", "Room for what a container writes outside its volumes; lost when it stops.", "(default size)")}
        </div>
      </Group>

      <Group title="Schedule" open={!!f.schedule}>
        <div className="grid grid-cols-2 gap-x-4">
          {text("schedule", "Schedule", "Cron: runs as a job instead of staying up.", "*/15 * * * *")}
          {text("timezone", "Time zone", "Defaults to the host's.", "Europe/London")}
          <Field label="If the last run is still going">
            {(id) => (
              <select id={id} className="input-mono" value={f.concurrency} onChange={(e) => put("concurrency", e.target.value)}>
                <option value="forbid">skip the new run</option>
                <option value="allow">run both</option>
                <option value="replace">stop the old run</option>
              </select>
            )}
          </Field>
          {text("timeout", "Timeout", "Stop a run after this long.", "30m")}
          {text("history", "Runs to keep", undefined, "(default)")}
        </div>
      </Group>

      <Group title={vm ? "cloud-init" : "User data"} open={!!f.userData || (vm && (!edit || !!f.sshKeys))}>
        {vm && area("sshKeys", "SSH public keys", "One per line, for the image's default user.", "ssh-ed25519 AAAA…", 2)}
        {area("userData", "User data", vm ? "cloud-init user data, run on first boot." : "Readable from the metadata service at `/v1/user-data`.", vm ? "#cloud-config" : undefined, 4)}
      </Group>

      <Group title="Limits and advanced" open={!!(f.diskBandwidth || f.diskIops || f.networkBandwidth || f.sockets.length || f.nested)}>
        <div className="grid grid-cols-3 gap-x-4">
          {text("diskBandwidth", "Disk bandwidth", "Per second, all disks together", "50MiB")}
          {text("diskIops", "Disk operations", "Per second", "1000")}
          {text("networkBandwidth", "Network bandwidth", "Per second, each way", "10MiB")}
        </div>
        {!vm && (
          <>
            <Rows
              label="Sockets"
              hint="Unix sockets in the guest, forwarded to the host."
              add="Forward a socket"
              columns={[
                { key: "name", placeholder: "docker", width: "w-52" },
                { key: "path", placeholder: "/var/run/docker.sock" },
              ]}
              rows={f.sockets}
              onChange={(v) => put("sockets", v)}
            />
            <Check label="Nested containers (prepare the guest for Docker or Podman)" checked={f.nested} onChange={(b) => put("nested", b)} />
          </>
        )}
      </Group>
      {error != null && (
        <div className="mt-4">
          <ErrorNote error={error} />
        </div>
      )}
    </Modal>
  );
}
