import { useEffect, useState } from "react";
import { useParams } from "react-router";
import { useQueryClient } from "@tanstack/react-query";
import { api, ApiError, proj, request } from "../lib/api";
import type { ApplyResponse, PlannedChange } from "../lib/types";
import { Icon } from "../ui/icons";
import { Badge, ErrorNote, Page, PageHeader, Section, cx, useConfirm, useToast } from "../ui/kit";

const actionTone = {
  create: "green",
  update: "yellow",
  replace: "yellow",
  delete: "red",
  unchanged: "neutral",
} as const;

function Changes({ changes }: { changes: PlannedChange[] }) {
  const shown = changes.filter((c) => c.action !== "unchanged");
  if (!shown.length) {
    return <div className="card px-4 py-6 text-center text-fg-3">No changes: the project already matches the manifest.</div>;
  }
  return (
    <div className="card divide-y divide-line">
      {shown.map((c) => (
        <div key={`${c.kind}/${c.name}`} className="px-4 py-2.5">
          <div className="flex items-center gap-3">
            <Badge tone={actionTone[c.action as keyof typeof actionTone] ?? "neutral"}>{c.action}</Badge>
            <span className="label">{c.kind}</span>
            <span className="font-mono text-[12.5px]">{c.name}</span>
          </div>
          {c.details && c.details.length > 0 && (
            <ul className="mt-1.5 space-y-0.5 pl-1 font-mono text-[11.5px] text-fg-3">
              {c.details.map((d) => (
                <li key={d}>· {d}</li>
              ))}
            </ul>
          )}
        </div>
      ))}
    </div>
  );
}

export function Apply() {
  const { project = "default" } = useParams();
  const qc = useQueryClient();
  const toast = useToast();
  const confirm = useConfirm();
  const [text, setText] = useState<string | null>(null);
  const [loaded, setLoaded] = useState("");
  const [prune, setPrune] = useState(false);
  const [plan, setPlan] = useState<ApplyResponse | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);

  const load = async () => {
    setError(null);
    setPlan(null);
    try {
      const t = await api.text(`${proj(project)}/manifest.toml`);
      setText(t);
      setLoaded(t);
    } catch (e) {
      setError(e);
      setText(`project = "${project}"\n`);
    }
  };
  useEffect(() => {
    load();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [project]);

  const run = async (dry: boolean) => {
    if (text == null) return;
    setBusy(true);
    setError(null);
    try {
      const manifest = await request<{ project: string }>("POST", "/api/v1/manifest/parse", text);
      if (manifest.project !== project) {
        throw new ApiError(422, `this manifest is for project \`${manifest.project}\`, not \`${project}\``);
      }
      const r = await api.post<ApplyResponse>("/apply", { manifest, prune, dry_run: dry });
      setPlan(r);
      if (!dry) {
        toast("ok", `Applied to ${project}`);
        qc.invalidateQueries();
        setLoaded(text);
      }
    } catch (e) {
      setError(e);
      setPlan(null);
    } finally {
      setBusy(false);
    }
  };

  const dirty = text != null && text !== loaded;

  return (
    <>
      <PageHeader
        icon={<Icon.Apply size={18} />}
        kicker={`Project · ${project}`}
        title="Manifest"
        actions={
          <>
            <label className="mr-2 flex items-center gap-2 text-[12.5px] text-fg-2" title="Delete resources the manifest doesn't list">
              <input type="checkbox" checked={prune} onChange={(e) => setPrune(e.target.checked)} className="accent-[#f6727f]" />
              Prune
            </label>
            <button
              className="btn-ghost"
              disabled={!dirty}
              onClick={async () =>
                (await confirm({ title: "Discard changes?", body: "Reload the manifest from the daemon.", confirm: "Discard", danger: true })) && load()
              }
            >
              Revert
            </button>
            <button className="btn-secondary" disabled={busy} onClick={() => run(true)}>
              Diff
            </button>
            <button
              className="btn-primary"
              disabled={busy}
              onClick={async () => {
                if (
                  prune &&
                  !(await confirm({
                    title: "Apply with prune?",
                    body: "Resources in this project the manifest doesn't list are deleted.",
                    confirm: "Apply",
                    danger: true,
                  }))
                )
                  return;
                run(false);
              }}
            >
              Apply
            </button>
          </>
        }
      />
      <Page className="grid grid-cols-1 gap-6 xl:grid-cols-[minmax(0,1fr)_420px]">
        <div>
          <div className="mb-2 flex items-center justify-between">
            <span className="label">
              ownlab.toml {dirty && <span className="ml-1 text-warn">· modified</span>}
            </span>
            <span className="font-mono text-[11px] text-fg-4">the same format as `ownlab apply`</span>
          </div>
          <textarea
            className={cx(
              "card block h-[calc(100vh-250px)] min-h-[420px] w-full resize-none p-4 font-mono text-[12.5px] leading-[1.6] text-fg outline-none",
              "focus:border-line-strong",
            )}
            spellCheck={false}
            wrap="off"
            value={text ?? ""}
            onChange={(e) => {
              setText(e.target.value);
              setPlan(null);
            }}
            onKeyDown={(e) => {
              if (e.key === "Tab") {
                e.preventDefault();
                const t = e.currentTarget;
                const s = t.selectionStart;
                t.setRangeText("  ", s, t.selectionEnd, "end");
                setText(t.value);
              }
              if ((e.metaKey || e.ctrlKey) && e.key === "Enter") run(true);
            }}
          />
        </div>
        <div>
          {error != null && (
            <div className="mb-6">
              <ErrorNote error={error} />
            </div>
          )}
          <Section title={plan ? (plan.applied ? "Applied" : "Plan") : "Plan"}>
            {plan ? (
              <Changes changes={plan.changes} />
            ) : (
              <div className="card px-4 py-6 text-center text-fg-3">
                Press <span className="font-mono text-fg-2">Diff</span> (⌘/Ctrl + Enter) to see what applying would change.
              </div>
            )}
          </Section>
          <div className="text-[12px] text-fg-4">
            Secrets in a manifest only name values; set them on the Secrets page. Without prune, resources the manifest
            doesn't list are kept.
          </div>
        </div>
      </Page>
    </>
  );
}
