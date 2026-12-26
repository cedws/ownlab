// What belongs to whoever uses the console, rather than to the host.

import { useId } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "react-router";
import { api, request } from "../lib/api";
import { age } from "../lib/format";
import { useNow } from "../lib/live";
import { passkeysSupported, registerPasskey, signOut } from "../lib/passkey";
import { setPref, usePrefs, type Prefs } from "../lib/prefs";
import { useConfig } from "../lib/queries";
import type { GrantView, Passkey } from "../lib/types";
import { Icon } from "../ui/icons";
import { Badge, ErrorNote, Loading, Page, PageHeader, Section, cx, useAction, useConfirm } from "../ui/kit";

export function UserSettings({ user }: { user: string | null }) {
  const qc = useQueryClient();
  return (
    <>
      <PageHeader
        icon={<Icon.Settings size={18} />}
        kicker={user ?? "Signed in"}
        title="User settings"
        actions={
          <button
            className="btn-secondary"
            onClick={async () => {
              await signOut().catch(() => {});
              qc.clear();
              location.href = "/";
            }}
          >
            Sign out
          </button>
        }
      />
      <Page>
        <Appearance />
        <Passkeys />
        <Clients />
      </Page>
    </>
  );
}

function Appearance() {
  const prefs = usePrefs();
  return (
    <Section title="Appearance">
      <div className="card divide-y divide-line">
        <Choice
          label="Theme"
          pref="theme"
          value={prefs.theme}
          options={[
            ["dark", "Dark"],
            ["light", "Light"],
            ["system", "System"],
          ]}
        />
        <Choice
          label="Clock"
          pref="clock"
          value={prefs.clock}
          options={[
            ["24", "24-hour"],
            ["12", "12-hour"],
          ]}
        />
        <Choice
          label="Terminal and log text"
          pref="termSize"
          value={prefs.termSize}
          options={[
            ["11", "Small"],
            ["12.5", "Medium"],
            ["14", "Large"],
            ["16", "Larger"],
          ]}
        />
      </div>
      <p className="mt-2 text-[12px] text-fg-4">Kept in this browser only.</p>
    </Section>
  );
}

function Choice<K extends keyof Prefs>({
  label,
  pref,
  value,
  options,
}: {
  label: string;
  pref: K;
  value: Prefs[K];
  options: [Prefs[K], string][];
}) {
  const name = useId();
  return (
    <fieldset className="flex items-center justify-between gap-4 px-4 py-2.5">
      <legend className="sr-only">{label}</legend>
      <span aria-hidden>{label}</span>
      <div className="flex gap-0.5 rounded-[4px] border border-line-strong bg-base p-0.5">
        {options.map(([v, text]) => (
          <label
            key={v}
            className={cx(
              "relative flex h-6 cursor-pointer items-center rounded-[2px] px-2.5 text-[12px] transition-colors",
              "has-focus-visible:outline has-focus-visible:outline-accent",
              v === value ? "bg-accent-bg text-accent" : "text-fg-3 hover:text-fg",
            )}
          >
            <input
              type="radio"
              className="sr-only"
              name={name}
              checked={v === value}
              onChange={() => setPref(pref, v)}
            />
            {text}
          </label>
        ))}
      </div>
    </fieldset>
  );
}

function Passkeys() {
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
          <>
            {" "}
            AI agents can connect once the MCP server is turned on in the host's{" "}
            <Link to="/settings" className="text-accent hover:underline">
              settings
            </Link>
            .
          </>
        )}
      </p>
    </Section>
  );
}
