import { useState } from "react";
import { Link, useNavigate } from "react-router";
import { useQueryClient } from "@tanstack/react-query";
import { api, proj } from "../lib/api";
import {
  useBackups,
  useBuckets,
  useDatabases,
  useSecrets,
  useSnapshots,
  useTrash,
  useVolumes,
  useWorkloads,
} from "../lib/queries";
import { bytes, dateTime } from "../lib/format";
import { ErrorNote, Modal, useAction, useConfirm } from "../ui/kit";
import { Icon } from "../ui/icons";

/**
 * Deletes the project once it is empty. A project with resources, trashed
 * items, or database backups is refused (here and by the daemon): the
 * dialog lists what is left, with links to where each is deleted.
 */
export function DeleteProject({ project, onClose }: { project: string; onClose: () => void }) {
  const qc = useQueryClient();
  const nav = useNavigate();
  const act = useAction();
  const confirm = useConfirm();
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);

  // Resources a database made go with the database.
  const own = <T extends { database?: string | null }>(xs?: T[]) => xs?.filter((x) => !x.database);
  const qs = {
    workloads: useWorkloads(project),
    databases: useDatabases(project),
    volumes: useVolumes(project),
    buckets: useBuckets(project),
    secrets: useSecrets(project),
    trash: useTrash(project),
    snapshots: useSnapshots(project),
    backups: useBackups(project),
  };
  const loading = Object.values(qs).some((q) => q.isLoading);
  const failed = Object.values(qs).find((q) => q.error)?.error;
  const p = `/p/${encodeURIComponent(project)}`;
  const left: { label: string; n: number; to: string }[] = [
    { label: "workload", n: own(qs.workloads.data)?.length ?? 0, to: `${p}/workloads` },
    { label: "database", n: qs.databases.data?.length ?? 0, to: `${p}/databases` },
    { label: "volume", n: own(qs.volumes.data)?.length ?? 0, to: `${p}/volumes` },
    { label: "bucket", n: qs.buckets.data?.length ?? 0, to: `${p}/buckets` },
    { label: "secret", n: own(qs.secrets.data)?.length ?? 0, to: `${p}/secrets` },
    { label: "snapshot", n: qs.snapshots.data?.length ?? 0, to: `${p}/snapshots` },
    { label: "trashed item", n: qs.trash.data?.length ?? 0, to: `${p}/trash` },
  ].filter((x) => x.n > 0);
  const backups = qs.backups.data ?? [];
  const empty = !loading && !failed && left.length === 0 && backups.length === 0;

  const deleteBackup = async (id: string, database: string) => {
    const ok = await confirm({
      title: `Delete backup ${id}?`,
      body: (
        <>
          This backup of <span className="font-mono">{database}</span> is deleted for good.
        </>
      ),
      confirm: "Delete backup",
      danger: true,
    });
    if (!ok) return;
    await act(async () => {
      await api.del(`${proj(project)}/backups/${encodeURIComponent(id)}`);
      await qc.invalidateQueries({ queryKey: ["backups", project] });
    }, `Deleted backup ${id}`);
  };

  const go = async () => {
    setBusy(true);
    setError(null);
    try {
      await api.del(proj(project));
      const rest = ((await qc.fetchQuery({ queryKey: ["projects"], queryFn: () => api.get<string[]>("/projects") })) ?? []).filter(
        (x) => x !== project,
      );
      qc.removeQueries({ predicate: (q) => q.queryKey[1] === project });
      onClose();
      nav(`/p/${encodeURIComponent(rest.includes("default") || !rest.length ? "default" : rest[0])}/workloads`);
    } catch (e) {
      setError(e);
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal
      open
      onClose={onClose}
      title={
        <>
          Delete project <span className="font-mono">{project}</span>
        </>
      }
      footer={
        <>
          <button className="btn-secondary" onClick={onClose}>
            Cancel
          </button>
          <button className="btn-danger" disabled={!empty || busy} onClick={go}>
            Delete project
          </button>
        </>
      }
    >
      {loading ? (
        <div className="text-fg-3">Checking what the project holds…</div>
      ) : failed ? (
        <ErrorNote error={failed} />
      ) : empty ? (
        <div className="text-fg-2">
          The project is empty. Deleting it clears its job history and logs, and it leaves the project list.
        </div>
      ) : (
        <>
          <div className="mb-3 text-fg-2">Only an empty project can be deleted. Delete what it still holds first:</div>
          {left.length > 0 && (
            <ul className="mb-3 divide-y divide-line rounded-[3px] border border-line">
              {left.map((x) => (
                <li key={x.label}>
                  <Link
                    to={x.to}
                    onClick={onClose}
                    className="flex h-9 items-center gap-2 px-3 text-[12.5px] text-fg-2 hover:bg-hover hover:text-fg"
                  >
                    <span className="flex-1">
                      <span className="font-mono text-fg">{x.n}</span> {x.label}
                      {x.n === 1 ? "" : "s"}
                    </span>
                    <Icon.Chevron size={13} className="text-fg-4" />
                  </Link>
                </li>
              ))}
            </ul>
          )}
          {backups.length > 0 && (
            <>
              <div className="label mb-1.5">Database backups</div>
              <ul className="divide-y divide-line rounded-[3px] border border-line">
                {backups.map((b) => (
                  <li key={b.id} className="flex h-9 items-center gap-3 px-3 text-[12.5px]">
                    <span className="w-24 shrink-0 truncate font-mono">{b.database}</span>
                    <span className="flex-1 truncate text-fg-3">{dateTime(b.started_at)}</span>
                    <span className="shrink-0 font-mono text-fg-3">{bytes(b.bytes)}</span>
                    <button
                      className="shrink-0 text-fg-3 hover:text-err"
                      title="Delete this backup"
                      onClick={() => deleteBackup(b.id, b.database)}
                    >
                      <Icon.Trash size={13} />
                    </button>
                  </li>
                ))}
              </ul>
            </>
          )}
        </>
      )}
      {error != null && (
        <div className="mt-3">
          <ErrorNote error={error} />
        </div>
      )}
    </Modal>
  );
}
