import { useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { api } from "../lib/api";
import { bytes, nameError } from "../lib/format";
import { useDrives, useInfo } from "../lib/queries";
import type { DriveView } from "../lib/types";
import { Icon } from "../ui/icons";
import {
  Badge,
  Empty,
  ErrorNote,
  Field,
  Loading,
  Modal,
  Note,
  Page,
  PageHeader,
  useAction,
  useConfirm,
  type Tone,
} from "../ui/kit";

const states: Record<DriveView["state"], { label: string; tone: Tone }> = {
  blank: { label: "blank", tone: "neutral" },
  used: { label: "in other use", tone: "neutral" },
  "setting-up": { label: "setting up", tone: "blue" },
  ready: { label: "ready", tone: "green" },
  locked: { label: "locked", tone: "yellow" },
  missing: { label: "missing", tone: "red" },
  failed: { label: "failed", tone: "red" },
};

/** Which drive to store something on. Nothing to choose without any. */
export function DriveField({ value, onChange }: { value: string; onChange: (drive: string) => void }) {
  const info = useInfo();
  const drives = useDrives(!!info.data?.drives);
  const ready = (drives.data?.drives ?? []).filter((d) => d.state === "ready");
  if (!ready.length) return null;
  return (
    <Field label="Drive" hint="Where it is stored. It can't move later.">
      {(id) => (
        <select id={id} className="input" value={value} onChange={(e) => onChange(e.target.value)}>
          <option value="">The machine's own disk</option>
          {ready.map((d) => (
            <option key={d.name} value={d.name}>
              {d.name} ({bytes(d.free)} free)
            </option>
          ))}
        </select>
      )}
    </Field>
  );
}

export function Drives() {
  const q = useDrives();
  const qc = useQueryClient();
  const act = useAction();
  const confirm = useConfirm();
  const [adding, setAdding] = useState<DriveView | null>(null);
  const refresh = () => qc.invalidateQueries({ queryKey: ["drives"] });
  const drives = q.data?.drives ?? [];
  const busy = drives.some((d) => d.state === "setting-up");

  return (
    <>
      <PageHeader icon={<Icon.Volume size={18} />} kicker="Host" title="Drives" />
      <Page>
        {busy && (
          <div className="mb-6">
            <Note tone="blue">
              Go on at the machine's own screen and keyboard (Alt+F2). {q.data?.prompt}{" "}
              <button className="underline" onClick={() => act(() => api.post("/drives/cancel").then(refresh))}>
                Cancel
              </button>
            </Note>
          </div>
        )}
        {q.isPending ? (
          <Loading what="drives" />
        ) : q.error ? (
          <ErrorNote error={q.error} />
        ) : !drives.length ? (
          <Empty
            icon={<Icon.Volume />}
            title="No other drives"
            body="Connect a drive to the machine to store volumes and databases on it."
          />
        ) : (
          <div className="card overflow-hidden">
            <table className="table">
              <thead>
                <tr>
                  <th className="w-32">Device</th>
                  <th>Name</th>
                  <th className="w-28">Size</th>
                  <th className="w-28">Free</th>
                  <th className="w-32">State</th>
                  <th className="w-28" />
                </tr>
              </thead>
              <tbody>
                {drives.map((d) => (
                  <tr key={d.id || d.name}>
                    <td className="font-mono text-[12px]">{d.device || <span className="text-fg-4">—</span>}</td>
                    <td>
                      <div className="font-mono text-[12.5px]">{d.name || <span className="text-fg-4">—</span>}</div>
                      <div className="text-[11.5px] text-fg-4">
                        {[d.model, d.serial, d.contents && `has ${d.contents}`].filter(Boolean).join(" · ")}
                      </div>
                      {d.error && <div className="text-[11.5px] text-err">{d.error}</div>}
                      {d.corrupted > 0 && (
                        <div className="text-[11.5px] text-err">
                          Returned corrupted data {d.corrupted} times. Replace this drive.
                        </div>
                      )}
                    </td>
                    <td className="font-mono text-[12px] text-fg-2">{bytes(d.size)}</td>
                    <td className="font-mono text-[12px] text-fg-2">{d.state === "ready" ? bytes(d.free) : ""}</td>
                    <td>
                      <Badge tone={states[d.state].tone}>{states[d.state].label}</Badge>
                      {d.encrypted && <div className="mt-0.5 text-[11px] text-fg-4">encrypted</div>}
                    </td>
                    <td className="text-right">
                      {["blank", "used", "locked", "failed"].includes(d.state) && !!d.id && (
                        <button className="btn-secondary btn-sm" disabled={busy} onClick={() => setAdding(d)}>
                          Set up
                        </button>
                      )}
                      {d.state === "missing" && (
                        <button
                          className="btn-secondary btn-sm"
                          onClick={async () =>
                            (await confirm({
                              title: `Forget drive ${d.name}?`,
                              body: "Only if it won't come back. Volumes on it stay listed until you delete them.",
                              confirm: "Forget",
                              danger: true,
                            })) && act(() => api.del(`/drives/${encodeURIComponent(d.name)}`).then(refresh), `Forgot ${d.name}`)
                          }
                        >
                          Forget
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Page>
      {adding && <SetUp drive={adding} close={() => setAdding(null)} done={refresh} />}
    </>
  );
}

function SetUp({ drive, close, done }: { drive: DriveView; close: () => void; done: () => void }) {
  const [name, setName] = useState("");
  const [error, setError] = useState<unknown>(null);
  const problem = nameError(name) ?? (name.length > 20 ? "At most 20 characters" : undefined);
  const go = async () => {
    if (!name || problem) return;
    try {
      await api.post(`/drives/${encodeURIComponent(drive.id)}/setup`, { name });
      done();
      close();
    } catch (e) {
      setError(e);
    }
  };
  return (
    <Modal
      open
      onClose={close}
      title={`Set up ${drive.device}`}
      footer={
        <>
          <button className="btn-secondary" onClick={close}>
            Cancel
          </button>
          <button className="btn-primary" disabled={!name || !!problem} onClick={go}>
            Set up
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
        <p className="mb-4 text-fg-3">
          {drive.state === "blank"
            ? "You need to be at the machine if its disk is encrypted, with your security key and recovery key."
            : "Everything on this drive will be erased. Someone at the machine has to confirm it."}
        </p>
        <Field label="Name" hint="What volumes call it." error={problem}>
          {(id) => <input id={id} className="input-mono" autoFocus value={name} onChange={(e) => setName(e.target.value)} />}
        </Field>
        <button type="submit" hidden />
      </form>
      {error != null && <ErrorNote error={error} />}
    </Modal>
  );
}
