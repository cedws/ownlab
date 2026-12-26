import { type FormEvent, type ReactNode, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { useSearchParams } from "react-router";
import { api, request } from "../lib/api";
import type { Level, Scope } from "../lib/types";
import { Icon } from "../ui/icons";
import { cx, ErrorNote, Note, Spinner } from "../ui/kit";

/** Approving clients that ask for access: see the daemon's `web::oauth`. */

const LEVELS: { level: Level; title: string; text: string }[] = [
  { level: "read", title: "Read", text: "See everything but credentials and the contents of backups." },
  { level: "write", title: "Write", text: "Change, run and delete things, and get into workloads and databases." },
  { level: "admin", title: "Admin", text: "Also change this ownlab's settings, and who has access to it." },
];

/** As the daemon writes scopes: `write project:shop`. */
function parseScope(s: string): Scope {
  const parts = s.split(/\s+/).filter(Boolean);
  const level = [...LEVELS].reverse().find((l) => parts.includes(l.level))?.level ?? "read";
  return { level, projects: parts.filter((p) => p.startsWith("project:")).map((p) => p.slice(8)) };
}

function Frame({ label, title, children }: { label: string; title: ReactNode; children: ReactNode }) {
  return (
    <div className="grid h-full place-items-center overflow-auto px-4 py-8">
      <div className="w-full max-w-[460px]">
        <div className="mb-6 flex items-center gap-2.5">
          <Icon.Logo size={22} />
          <span className="text-[17px] font-semibold tracking-[-0.01em]">ownlab</span>
        </div>
        <div className="card overflow-hidden">
          <div className="border-b border-line px-6 py-5">
            <div className="label mb-1">{label}</div>
            <h1 className="text-[18px] font-medium tracking-[-0.01em] break-words">{title}</h1>
          </div>
          <div className="space-y-5 px-6 py-5">{children}</div>
        </div>
      </div>
    </div>
  );
}

/** Choose how much of what was asked for to give, or refuse. */
function Consent({
  asked,
  note,
  decide,
}: {
  asked: Scope;
  note: ReactNode;
  /** Null refuses. */
  decide: (granted: Scope | null) => Promise<void>;
}) {
  const [level, setLevel] = useState<Level>(asked.level);
  const limited = !!asked.projects?.length;
  const known = useQuery({
    queryKey: ["projects"],
    queryFn: () => api.get<string[]>("/projects"),
    enabled: !limited,
  });
  const [only, setOnly] = useState(limited);
  const [projects, setProjects] = useState<string[]>(asked.projects ?? []);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);

  const rank = (l: Level) => LEVELS.findIndex((x) => x.level === l);
  const choices = asked.projects?.length ? asked.projects : (known.data ?? []);
  const toggle = (p: string) =>
    setProjects((all) => (all.includes(p) ? all.filter((x) => x !== p) : [...all, p]));

  const answer = async (granted: Scope | null) => {
    setBusy(true);
    setError(null);
    try {
      await decide(granted);
    } catch (e) {
      setError(e);
      setBusy(false);
    }
  };

  return (
    <>
      {note}
      <fieldset>
        <legend className="label mb-2">Access</legend>
        <div className="space-y-1.5">
          {LEVELS.filter((l) => rank(l.level) <= rank(asked.level)).map((l) => (
            <label
              key={l.level}
              className={cx(
                "flex cursor-pointer gap-3 rounded-[3px] border px-3 py-2",
                level === l.level ? "border-line-strong bg-base" : "border-line",
              )}
            >
              <input
                type="radio"
                name="level"
                className="mt-1"
                checked={level === l.level}
                onChange={() => setLevel(l.level)}
              />
              <span>
                <span className="block">{l.title}</span>
                <span className="block text-[12px] text-fg-3">{l.text}</span>
              </span>
            </label>
          ))}
        </div>
      </fieldset>
      {level !== "admin" && (
        <fieldset>
          <legend className="label mb-2">Projects</legend>
          {!limited && (
            <label className="flex items-center gap-2.5 py-0.5">
              <input type="checkbox" checked={!only} onChange={(e) => setOnly(!e.target.checked)} />
              Every project, now and later
            </label>
          )}
          {only &&
            choices.map((p) => (
              <label key={p} className="flex items-center gap-2.5 py-0.5 font-mono text-[12px]">
                <input type="checkbox" checked={projects.includes(p)} onChange={() => toggle(p)} />
                {p}
              </label>
            ))}
          {only && !limited && known.data?.length === 0 && <p className="text-fg-3">There are no projects yet.</p>}
        </fieldset>
      )}
      {error != null && <ErrorNote error={error} />}
      <div className="flex gap-2">
        <button
          className="btn-primary h-9 flex-1"
          disabled={busy || (level !== "admin" && only && projects.length === 0)}
          onClick={() => answer({ level, projects: level !== "admin" && only ? projects : [] })}
        >
          {busy && <Spinner className="text-on-accent" />}
          Allow
        </button>
        <button className="btn-secondary h-9 flex-1" disabled={busy} onClick={() => answer(null)}>
          Refuse
        </button>
      </div>
      <p className="text-[12px] text-fg-4">You can end this access at any time under User settings.</p>
    </>
  );
}

/** What the daemon found out about the client that asks. */
interface Client {
  name: string;
  /** The site that vouches for the name; none for ownlab's own CLI. */
  site: string | null;
  back_to: string;
}

/** A client sent the browser here, and gets it back with the answer. */
export function Authorize() {
  const [q] = useSearchParams();
  const get = (k: string) => q.get(k) ?? "";
  const asking = {
    client_id: get("client_id"),
    client_name: q.get("client_name"),
    redirect_uri: get("redirect_uri"),
    resource: q.get("resource"),
  };
  const complete =
    get("response_type") === "code" && ["client_id", "redirect_uri", "code_challenge"].every((k) => get(k));
  const about = new URLSearchParams(Object.entries(asking).filter((e): e is [string, string] => e[1] !== null));
  const client = useQuery({
    queryKey: ["client", about.toString()],
    queryFn: () => request<Client>("GET", `/auth/authorize?${about}`),
    enabled: complete,
    retry: false,
  });

  if (!complete) {
    return (
      <Frame label="Sign-in" title="This link is incomplete">
        <p className="text-fg-3">Start the sign-in again, and open the whole address it gives.</p>
      </Frame>
    );
  }
  if (client.error) {
    return (
      <Frame label="Sign-in" title="This request can't be approved">
        <ErrorNote error={client.error} />
      </Frame>
    );
  }
  if (!client.data) {
    return (
      <Frame label="Sign-in" title="Looking up who is asking">
        <Spinner />
      </Frame>
    );
  }
  const { name, site, back_to } = client.data;
  const local = ["localhost", "127.0.0.1", "[::1]"].includes(back_to);

  const decide = async (granted: Scope | null) => {
    const r = await request<{ redirect: string }>("POST", "/auth/authorize", {
      ...asking,
      scope: q.get("scope"),
      code_challenge: get("code_challenge"),
      code_challenge_method: get("code_challenge_method"),
      state: q.get("state"),
      granted,
    });
    window.location.replace(r.redirect);
  };

  return (
    <Frame label="Asking for access" title={name}>
      <Consent
        asked={parseScope(get("scope") || "write")}
        note={
          site ? (
            <Note>
              This is an AI agent's client, as published by <span className="font-mono">{site}</span>. The answer goes to{" "}
              {local ? "a program on this machine" : <span className="font-mono">{back_to}</span>}. Allow it only if you
              just started it. Agents can be misled by what they read, so give no more access than it needs.
            </Note>
          ) : (
            <Note>
              Allow this only if you just ran <code>ownlab login</code> on this machine.
            </Note>
          )
        }
        decide={decide}
      />
    </Frame>
  );
}

interface Asked extends Scope {
  client: string;
  from: string;
  user: string | null;
}

/** A client somewhere else shows a code to enter here. */
export function DevicePage() {
  const [q] = useSearchParams();
  const [typed, setTyped] = useState(q.get("code") ?? "");
  const [code, setCode] = useState("");
  const [asked, setAsked] = useState<Asked | null>(null);
  const [done, setDone] = useState<"allowed" | "refused" | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const path = (c: string) => `/auth/device/${encodeURIComponent(c)}`;

  const look = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      setAsked(await request<Asked>("GET", path(typed)));
      setCode(typed);
    } catch (e) {
      setError(e);
    } finally {
      setBusy(false);
    }
  };

  if (done) {
    return (
      <Frame label="Sign-in" title={done === "allowed" ? "Access given" : "Access refused"}>
        <p className="text-fg-3">
          {done === "allowed"
            ? "It is signed in within a few seconds. You can close this page."
            : "Nothing was given. You can close this page."}
        </p>
      </Frame>
    );
  }
  if (asked) {
    return (
      <Frame label="Asking for access" title={asked.client}>
        <Consent
          asked={asked}
          note={
            <Note>
              {asked.from && (
                <>
                  This came from{" "}
                  <span className="font-mono">{asked.user ? `${asked.user} at ${asked.from}` : asked.from}</span>.{" "}
                </>
              )}
              Allow it only if you started it yourself: with someone else's code, you would give them access.
            </Note>
          }
          decide={async (granted) => {
            await request("POST", path(code), { granted });
            setDone(granted ? "allowed" : "refused");
          }}
        />
      </Frame>
    );
  }
  return (
    <Frame label="Sign-in" title="Enter the code">
      <form onSubmit={look} className="space-y-4">
        <p className="text-fg-3">
          The one <span className="font-mono">ownlab login</span> shows on the machine you are signing in from.
        </p>
        <input
          className="input h-11 w-full text-center font-mono text-[18px] tracking-[0.15em] uppercase"
          aria-label="Code"
          placeholder="XXXX-XXXX"
          autoComplete="off"
          autoFocus
          maxLength={12}
          value={typed}
          onChange={(e) => setTyped(e.target.value)}
        />
        {error != null && <ErrorNote error={error} />}
        <button className="btn-primary h-9 w-full" disabled={busy || typed.replace(/[^a-z]/gi, "").length !== 8}>
          {busy && <Spinner className="text-on-accent" />}
          Continue
        </button>
      </form>
    </Frame>
  );
}
