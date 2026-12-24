import { useState } from "react";
import { Link, useParams } from "react-router";
import { api, proj } from "../lib/api";
import { age, bytes, dateTime, nameError } from "../lib/format";
import { useNow } from "../lib/live";
import { useSnapshots } from "../lib/queries";
import type { SnapshotView } from "../lib/types";
import { Icon } from "../ui/icons";
import { Field, Menu, useAction, useConfirm } from "../ui/kit";
import { CreateDialog, ListPage, useInvalidate } from "./Resources";

export function Snapshots() {
  const { project = "default" } = useParams();
  const q = useSnapshots(project);
  const refresh = useInvalidate(["snapshots", project], ["workloads", project], ["volumes", project], ["trash", project]);
  const act = useAction();
  const confirm = useConfirm();
  const now = useNow(10000);
  const [forking, setForking] = useState<SnapshotView | null>(null);
  const url = (s: SnapshotView) => `${proj(project)}/snapshots/${encodeURIComponent(s.name)}`;
  return (
    <>
      <ListPage
        icon={<Icon.Copy size={18} />}
        title="Snapshots"
        project={project}
        query={q}
        empty={{
          title: "No snapshots",
          body: "Take one from a running workload's page: it keeps the memory, disk, and volumes, to go back to or to start copies from.",
        }}
        head={
          <>
            <th>Name</th>
            <th>Workload</th>
            <th>Volumes</th>
            <th className="w-28">Size</th>
            <th className="w-28">Taken</th>
            <th className="w-14" />
          </>
        }
        row={(s) => (
          <tr key={s.name}>
            <td className="font-mono text-[12.5px]">{s.name}</td>
            <td className="font-mono text-[12.5px]">
              <Link to={`/p/${project}/workloads/${s.workload}`}>{s.workload}</Link>
            </td>
            <td className="font-mono text-[12px] text-fg-2">{s.volumes.join(", ") || "–"}</td>
            <td className="font-mono text-[12px] text-fg-2">{bytes(s.bytes)}</td>
            <td className="font-mono text-[12px] text-fg-3" title={dateTime(s.created_at)}>
              {age(s.created_at, now)} ago
            </td>
            <td>
              <Menu
                items={[
                  { label: "Fork", onClick: () => setForking(s) },
                  {
                    label: "Restore",
                    onClick: async () =>
                      (await confirm({
                        title: `Take ${s.workload} back to ${s.name}?`,
                        body: "What it did since is lost, but for its volumes' data, which goes to the trash.",
                        confirm: "Restore",
                        danger: true,
                      })) && act(() => api.post(`${url(s)}/restore`).then(refresh), `Restoring ${s.workload}`),
                  },
                  {
                    label: "Delete",
                    danger: true,
                    onClick: async () =>
                      (await confirm({
                        title: `Delete snapshot ${s.name}?`,
                        body: "It is deleted for good.",
                        confirm: "Delete",
                        danger: true,
                      })) && act(() => api.del(url(s)).then(refresh), `Deleted ${s.name}`),
                  },
                ]}
              />
            </td>
          </tr>
        )}
      />
      {forking && (
        <Fork
          snapshot={forking}
          close={() => setForking(null)}
          submit={(name) => api.post(`${url(forking)}/fork`, { name }).then(refresh)}
        />
      )}
    </>
  );
}

function Fork({
  snapshot,
  close,
  submit,
}: {
  snapshot: SnapshotView;
  close: () => void;
  submit: (name: string) => Promise<unknown>;
}) {
  const [name, setName] = useState("");
  return (
    <CreateDialog
      title={`Fork ${snapshot.name}`}
      action="Fork"
      close={close}
      disabled={!name || !!nameError(name)}
      submit={() => submit(name)}
    >
      <Field label="Name" hint="The new workload. It gets copies of the volumes, and no published ports." error={nameError(name)}>
        {(id) => <input id={id} className="input-mono" autoFocus value={name} onChange={(e) => setName(e.target.value)} />}
      </Field>
    </CreateDialog>
  );
}
