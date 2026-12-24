import { useState, type ReactNode } from "react";
import { Link, useParams } from "react-router";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { api, proj } from "../lib/api";
import { age, bytes, dateTime, nameError } from "../lib/format";
import { useNow } from "../lib/live";
import { useBuckets, useInfo, useSecrets, useTrash, useVolumes } from "../lib/queries";
import type { BucketView, VolumeView } from "../lib/types";
import { DriveField } from "./Drives";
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
  Page,
  PageHeader,
  Section,
  useAction,
  useConfirm,
} from "../ui/kit";

function OriginBadge({ origin }: { origin: string }) {
  return origin === "apply" ? (
    <Badge tone="purple" className="h-4 px-1 text-[9px]">
      manifest
    </Badge>
  ) : null;
}

/** Marks what a database made: it changes with the database. */
function DatabaseBadge({ project, database }: { project: string; database?: string | null }) {
  if (!database) return null;
  return (
    <Link to={`/p/${project}/databases/${database}`} title={`Managed by database ${database}`}>
      <Badge tone="blue" className="h-4 px-1 text-[9px]">
        db · {database}
      </Badge>
    </Link>
  );
}

export function ListPage<T>({
  icon,
  title,
  project,
  query,
  empty,
  create,
  head,
  row,
  footer,
}: {
  icon: ReactNode;
  title: string;
  project: string;
  query: { isPending: boolean; error: unknown; data?: T[] };
  empty: { title: string; body: string };
  create?: { label: string; render: (close: () => void) => ReactNode };
  head: ReactNode;
  row: (t: T) => ReactNode;
  footer?: ReactNode;
}) {
  const [open, setOpen] = useState(false);
  return (
    <>
      <PageHeader
        icon={icon}
        kicker={`Project · ${project}`}
        title={title}
        actions={
          create && (
            <button className="btn-primary" onClick={() => setOpen(true)}>
              <Icon.Plus size={13} /> {create.label}
            </button>
          )
        }
      />
      <Page>
        {query.isPending ? (
          <Loading what={title.toLowerCase()} />
        ) : query.error ? (
          <ErrorNote error={query.error} />
        ) : !query.data?.length ? (
          <Empty icon={icon} title={empty.title} body={empty.body} />
        ) : (
          <div className="card overflow-hidden">
            <table className="table">
              <thead>
                <tr>{head}</tr>
              </thead>
              <tbody>{query.data.map(row)}</tbody>
            </table>
          </div>
        )}
        {footer}
      </Page>
      {create && open && create.render(() => setOpen(false))}
    </>
  );
}

export function useInvalidate(...keys: unknown[][]) {
  const qc = useQueryClient();
  return () => {
    for (const k of keys) qc.invalidateQueries({ queryKey: k });
    qc.invalidateQueries({ queryKey: ["projects"] });
  };
}

export function CreateDialog({
  title,
  submit,
  close,
  children,
  disabled,
  action = "Create",
}: {
  title: string;
  action?: string;
  submit: () => Promise<unknown>;
  close: () => void;
  children: ReactNode;
  disabled?: boolean;
}) {
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  const go = async () => {
    setBusy(true);
    setError(null);
    try {
      await submit();
      close();
    } catch (e) {
      setError(e);
    } finally {
      setBusy(false);
    }
  };
  return (
    <Modal
      open
      onClose={close}
      title={title}
      footer={
        <>
          <button className="btn-secondary" onClick={close}>
            Cancel
          </button>
          <button className="btn-primary" disabled={busy || disabled} onClick={go}>
            {action}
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
        {children}
        <button type="submit" hidden />
      </form>
      {error != null && <ErrorNote error={error} />}
    </Modal>
  );
}

/** Change the one thing about a volume or bucket that can be: its size. */
function EditSize({
  title,
  label,
  hint,
  value,
  required,
  close,
  save,
}: {
  title: string;
  label: string;
  hint: string;
  value: string;
  required?: boolean;
  close: () => void;
  save: (size: string) => Promise<unknown>;
}) {
  const [size, setSize] = useState(value);
  return (
    <CreateDialog
      title={title}
      action="Save"
      close={close}
      disabled={size.trim() === value || (required && !size.trim())}
      submit={() => save(size.trim())}
    >
      <Field label={label} hint={hint}>
        {(id) => <input id={id} className="input-mono" autoFocus value={size} onChange={(e) => setSize(e.target.value)} />}
      </Field>
    </CreateDialog>
  );
}

// ---------------------------------------------------------------------------

export function Volumes() {
  const { project = "default" } = useParams();
  const q = useVolumes(project);
  const refresh = useInvalidate(["volumes", project], ["trash", project]);
  const act = useAction();
  const confirm = useConfirm();
  const [f, setF] = useState({ name: "", size: "1GiB", drive: "" });
  const [editing, setEditing] = useState<VolumeView | null>(null);
  return (
    <>
    <ListPage
      icon={<Icon.Volume size={18} />}
      title="Volumes"
      project={project}
      query={q}
      empty={{ title: "No volumes", body: "Volumes are block devices that outlive the instances that mount them." }}
      create={{
        label: "New volume",
        render: (close) => (
          <CreateDialog
            title="New volume"
            close={close}
            disabled={!f.name || !!nameError(f.name)}
            submit={async () => {
              await api.post(`${proj(project)}/volumes`, { name: f.name, size: f.size, drive: f.drive || undefined });
              refresh();
            }}
          >
            <Field label="Name" error={nameError(f.name)}>{(id) => <input id={id} className="input-mono" autoFocus value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} />}</Field>
            <Field label="Size">{(id) => <input id={id} className="input-mono" value={f.size} onChange={(e) => setF({ ...f, size: e.target.value })} />}</Field>
            <DriveField value={f.drive} onChange={(drive) => setF({ ...f, drive })} />
          </CreateDialog>
        ),
      }}
      head={
        <>
          <th>Name</th>
          <th className="w-28">Size</th>
          <th className="w-56">Attached to</th>
          <th className="w-14" />
        </>
      }
      row={(v) => (
        <tr key={v.spec.name}>
          <td>
            <div className="flex items-center gap-2 font-mono text-[12.5px]">
              {v.spec.name} <OriginBadge origin={v.origin} />
              <DatabaseBadge project={project} database={v.database} />
            </div>
          </td>
          <td className="font-mono text-[12px] text-fg-2">
            {v.spec.size}
            {v.spec.drive && <span className="text-fg-4"> · {v.spec.drive}</span>}
          </td>
          <td className="font-mono text-[12px]">{v.attached_to ?? <span className="text-fg-4">—</span>}</td>
          <td>
            <Menu
              items={[
                { label: "Resize", disabled: !!v.database, onClick: () => setEditing(v) },
                {
                  label: "Delete",
                  danger: true,
                  disabled: !!v.database,
                  onClick: async () =>
                    (await confirm({
                      title: `Delete volume ${v.spec.name}?`,
                      body: "It moves to the trash: its data is kept until purged.",
                      confirm: "Move to trash",
                      danger: true,
                    })) && act(() => api.del(`${proj(project)}/volumes/${v.spec.name}`).then(refresh), `Moved ${v.spec.name} to the trash`),
                },
              ]}
            />
          </td>
        </tr>
      )}
    />
    {editing && (
      <EditSize
        title={`Resize ${editing.spec.name}`}
        label="Size"
        hint="It can only grow, when an instance next attaches it: restart the workload that uses it. In a VM, then run `resize2fs` on its device."
        value={editing.spec.size}
        required
        close={() => setEditing(null)}
        save={async (size) => {
          await api.put(`${proj(project)}/volumes/${editing.spec.name}`, { ...editing.spec, size });
          refresh();
        }}
      />
    )}
    </>
  );
}

// ---------------------------------------------------------------------------

/** `SecretAccessKey` or `secret_access_key` -> `Secret access key`. */
function words(key: string): string {
  const s = key
    .replace(/_/g, " ")
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    .toLowerCase();
  return s.charAt(0).toUpperCase() + s.slice(1);
}

function S3Credentials() {
  const info = useInfo();
  const [show, setShow] = useState(false);
  const creds = useQuery({
    queryKey: ["s3creds"],
    queryFn: () => api.get<Record<string, string>>("/s3/credentials"),
    enabled: show,
  });
  return (
    <Section title="S3 from your devices" className="mt-8">
      <p className="mb-3 text-fg-3">
        Over the tailnet only, with the admin credentials (path-style requests, which the AWS CLI and SDKs use for a
        custom endpoint). Workloads use the endpoints above, with credentials from the metadata service.
      </p>
      <div className="card px-4 py-3">
        <div className="flex items-center gap-4">
          <span className="label w-40 shrink-0">Endpoint</span>
          <span className="min-w-0 flex-1 truncate font-mono text-[12px]">
            {info.data?.s3_endpoint ?? <span className="text-fg-4">not on the tailnet (needs Tailscale with HTTPS certificates)</span>}
          </span>
          {!show && info.data?.s3_endpoint && (
            <button className="btn-secondary btn-sm" onClick={() => setShow(true)}>
              Reveal credentials
            </button>
          )}
        </div>
        {show && creds.data && (
          <div className="mt-2 divide-y divide-line border-t border-line">
            {Object.entries(creds.data)
              // The endpoint is shown above.
              .filter(([k]) => k.toLowerCase() !== "endpoint")
              .map(([k, v]) => (
              <div key={k} className="flex items-center gap-4 py-2">
                <span className="label w-40 shrink-0">{words(k)}</span>
                <span className="flex-1 truncate font-mono text-[12px]">{String(v)}</span>
                <CopyButton text={String(v)} />
              </div>
            ))}
          </div>
        )}
        {creds.error && <ErrorNote error={creds.error} />}
      </div>
    </Section>
  );
}

export function Buckets() {
  const { project = "default" } = useParams();
  const q = useBuckets(project);
  const refresh = useInvalidate(["buckets", project], ["trash", project]);
  const act = useAction();
  const confirm = useConfirm();
  const [f, setF] = useState({ name: "", quota: "" });
  const [editing, setEditing] = useState<BucketView | null>(null);
  return (
    <>
    <ListPage
      icon={<Icon.Bucket size={18} />}
      title="Buckets"
      project={project}
      query={q}
      empty={{ title: "No buckets", body: "S3 buckets. Workloads get access through the project's policy (`api -> bucket:uploads`)." }}
      create={{
        label: "New bucket",
        render: (close) => (
          <CreateDialog
            title="New bucket"
            close={close}
            disabled={!f.name || !!nameError(f.name)}
            submit={async () => {
              await api.post(`${proj(project)}/buckets`, { name: f.name, ...(f.quota ? { quota: f.quota } : {}) });
              refresh();
            }}
          >
            <Field label="Name" error={nameError(f.name)}>{(id) => <input id={id} className="input-mono" autoFocus value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} />}</Field>
            <Field label="Quota" hint="Optional, e.g. 10GiB">
              {(id) => <input id={id} className="input-mono" value={f.quota} onChange={(e) => setF({ ...f, quota: e.target.value })} />}
            </Field>
          </CreateDialog>
        ),
      }}
      head={
        <>
          <th>Name</th>
          <th className="w-24">Objects</th>
          <th className="w-28">Size</th>
          <th className="w-28">Quota</th>
          <th>From workloads</th>
          <th>Access (policy)</th>
          <th className="w-14" />
        </>
      }
      row={(b) => (
        <tr key={b.spec.name}>
          <td>
            <div className="flex items-center gap-2 font-mono text-[12.5px]">
              {b.spec.name} <OriginBadge origin={b.origin} />
            </div>
          </td>
          <td className="font-mono text-[12px] text-fg-2">{b.objects.toLocaleString()}</td>
          <td className="font-mono text-[12px] text-fg-2">{bytes(b.bytes)}</td>
          <td className="font-mono text-[12px] text-fg-3">{b.spec.quota ?? "—"}</td>
          <td>
            <span className="flex items-center gap-1 font-mono text-[11.5px] text-fg-2">
              http://{b.spec.name}.s3.ownlab.internal
              <CopyButton text={`http://${b.spec.name}.s3.ownlab.internal`} className="size-5" />
            </span>
          </td>
          <td className="font-mono text-[11.5px] text-fg-3">
            {b.grants.map(([w, access]) => `${w}:${access}`).join(", ") || "—"}
          </td>
          <td>
            <Menu
              items={[
                { label: "Edit quota", onClick: () => setEditing(b) },
                {
                  label: "Delete",
                  danger: true,
                  onClick: async () =>
                    (await confirm({
                      title: `Delete bucket ${b.spec.name}?`,
                      body: "It moves to the trash: its objects are kept until purged.",
                      confirm: "Move to trash",
                      danger: true,
                    })) && act(() => api.del(`${proj(project)}/buckets/${b.spec.name}`).then(refresh), `Moved ${b.spec.name} to the trash`),
                },
              ]}
            />
          </td>
        </tr>
      )}
      footer={<S3Credentials />}
    />
    {editing && (
      <EditSize
        title={`Quota of ${editing.spec.name}`}
        label="Quota"
        hint="E.g. 10GiB; empty for none. Objects already stored are kept."
        value={editing.spec.quota ?? ""}
        close={() => setEditing(null)}
        save={async (quota) => {
          await api.put(`${proj(project)}/buckets/${editing.spec.name}`, { name: editing.spec.name, ...(quota && { quota }) });
          refresh();
        }}
      />
    )}
    </>
  );
}

// ---------------------------------------------------------------------------

function SetSecret({ project, name, close }: { project: string; name?: string; close: () => void }) {
  const refresh = useInvalidate(["secrets", project]);
  const [f, setF] = useState({ name: name ?? "", value: "" });
  return (
    <CreateDialog
      title={name ? `Set ${name}` : "New secret"}
      close={close}
      disabled={!f.name || !f.value}
      submit={async () => {
        await api.put(`${proj(project)}/secrets/${f.name}`, { value: f.value });
        refresh();
      }}
    >
      {!name && (
        <Field label="Name" error={nameError(f.name)}>{(id) => <input id={id} className="input-mono" autoFocus value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} />}</Field>
      )}
      <Field label="Value" hint="Stored encrypted; never shown again. Instances using it get the new value when they restart.">
        {(id) => (
          <textarea
            id={id}
            rows={4}
            autoFocus={!!name}
            className="input-mono h-auto py-1.5"
            value={f.value}
            spellCheck={false}
            autoComplete="off"
            onChange={(e) => setF({ ...f, value: e.target.value })}
          />
        )}
      </Field>
    </CreateDialog>
  );
}

export function Secrets() {
  const { project = "default" } = useParams();
  const q = useSecrets(project);
  const refresh = useInvalidate(["secrets", project]);
  const act = useAction();
  const confirm = useConfirm();
  const now = useNow(10000);
  const [editing, setEditing] = useState<string | null>(null);
  return (
    <>
      <ListPage
        icon={<Icon.Secret size={18} />}
        title="Secrets"
        project={project}
        query={q}
        empty={{ title: "No secrets", body: "Values workloads read as environment variables (KEY@secret=NAME)." }}
        create={{ label: "New secret", render: (close) => <SetSecret project={project} close={close} /> }}
        head={
          <>
            <th>Name</th>
            <th className="w-32">Updated</th>
            <th className="w-14" />
          </>
        }
        row={(s) => (
          <tr key={s.name}>
            <td>
              <div className="flex items-center gap-2 font-mono text-[12.5px]">
                {s.name}
                <DatabaseBadge project={project} database={s.database} />
              </div>
            </td>
            <td className="font-mono text-[12px] text-fg-3" title={dateTime(s.updated_at)}>
              {age(s.updated_at, now)} ago
            </td>
            <td>
              <Menu
                items={[
                  { label: "Set value", onClick: () => setEditing(s.name), disabled: !!s.database },
                  {
                    label: "Delete",
                    danger: true,
                    disabled: !!s.database,
                    onClick: async () =>
                      (await confirm({ title: `Delete secret ${s.name}?`, body: "Workloads that use it fail to start until it is set again.", confirm: "Delete", danger: true })) &&
                      act(() => api.del(`${proj(project)}/secrets/${s.name}`).then(refresh), `Deleted ${s.name}`),
                  },
                ]}
              />
            </td>
          </tr>
        )}
      />
      {editing && <SetSecret project={project} name={editing} close={() => setEditing(null)} />}
    </>
  );
}

// ---------------------------------------------------------------------------

export function Trash() {
  const { project = "default" } = useParams();
  const q = useTrash(project);
  const refresh = useInvalidate(["trash", project], ["volumes", project], ["buckets", project]);
  const act = useAction();
  const confirm = useConfirm();
  const now = useNow(10000);
  return (
    <ListPage
      icon={<Icon.Trash size={18} />}
      title="Trash"
      project={project}
      query={q}
      empty={{ title: "The trash is empty", body: "Deleted volumes and buckets wait here until they are purged." }}
      head={
        <>
          <th>Name</th>
          <th className="w-24">Kind</th>
          <th className="w-28">Size</th>
          <th className="w-28">Deleted</th>
          <th className="w-20">By</th>
          <th className="w-48" />
        </>
      }
      row={(t) => (
        <tr key={t.id}>
          <td className="font-mono text-[12.5px]">
            {t.resource.name} <span className="text-fg-4">{t.id}</span>
          </td>
          <td>
            <Badge>{t.resource.kind}</Badge>
          </td>
          <td className="font-mono text-[12px] text-fg-2">{bytes(t.bytes)}</td>
          <td className="font-mono text-[12px] text-fg-3" title={dateTime(t.deleted_at)}>
            {age(t.deleted_at, now)} ago
          </td>
          <td className="text-fg-3">{t.deleted_by}</td>
          <td>
            <div className="flex justify-end gap-1">
              <button
                className="btn-secondary btn-sm"
                onClick={() => act(() => api.post(`${proj(project)}/trash/${t.id}/restore`, {}).then(refresh), `Restored ${t.resource.name}`)}
              >
                Restore
              </button>
              <button
                className="btn-danger btn-sm"
                onClick={async () =>
                  (await confirm({
                    title: `Purge ${t.resource.name}?`,
                    body: `Its data (${bytes(t.bytes)}) is deleted for good.`,
                    confirm: "Purge",
                    danger: true,
                    typed: t.resource.name,
                  })) && act(() => api.del(`${proj(project)}/trash/${t.id}`).then(refresh), `Purged ${t.resource.name}`)
                }
              >
                Purge
              </button>
            </div>
          </td>
        </tr>
      )}
    />
  );
}
