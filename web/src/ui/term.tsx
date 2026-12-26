import { useEffect, useRef, useState } from "react";
import { Terminal, type ITheme } from "@xterm/xterm";
import { FitAddon } from "@xterm/addon-fit";
import { readBytes, wl, wsUrl } from "../lib/api";
import { activeTheme, onPrefs, prefs } from "../lib/prefs";
import { Badge, cx } from "./kit";
import { Icon } from "./icons";

const darkTheme: ITheme = {
  background: "#080c0d",
  foreground: "#d5dcda",
  cursor: "#3ddc97",
  cursorAccent: "#080c0d",
  selectionBackground: "#3ddc9740",
  black: "#1c2527",
  red: "#f6727f",
  green: "#3ddc97",
  yellow: "#f2b94b",
  blue: "#8fa8ff",
  magenta: "#c39bff",
  cyan: "#5fd4d8",
  white: "#d5dcda",
  brightBlack: "#556160",
  brightRed: "#ff98a2",
  brightGreen: "#74ecb7",
  brightYellow: "#ffd27e",
  brightBlue: "#b4c4ff",
  brightMagenta: "#dcc2ff",
  brightCyan: "#8ce8eb",
  brightWhite: "#f3f6f5",
};

// "White" stays readable on the light background, as programs use it for text.
const lightTheme: ITheme = {
  background: "#f6f8f7",
  foreground: "#1f2827",
  cursor: "#0a7a4e",
  cursorAccent: "#f6f8f7",
  selectionBackground: "#0a7a4e33",
  black: "#141a19",
  red: "#c42c3e",
  green: "#0a7a4e",
  yellow: "#8f5f00",
  blue: "#3f5bd0",
  magenta: "#7a45c9",
  cyan: "#0b7480",
  white: "#5b6765",
  brightBlack: "#7a8684",
  brightRed: "#a81f30",
  brightGreen: "#08623f",
  brightYellow: "#734c00",
  brightBlue: "#2c45b0",
  brightMagenta: "#6232ab",
  brightCyan: "#075c66",
  brightWhite: "#3f4a48",
};

const termTheme = () => (activeTheme() === "light" ? lightTheme : darkTheme);

function makeTerminal(el: HTMLElement, opts: { readOnly?: boolean } = {}) {
  const term = new Terminal({
    theme: termTheme(),
    fontFamily: '"Geist Mono Variable", ui-monospace, Menlo, monospace',
    fontSize: Number(prefs().termSize),
    lineHeight: 1.25,
    cursorBlink: !opts.readOnly,
    cursorStyle: "bar",
    disableStdin: !!opts.readOnly,
    convertEol: !!opts.readOnly,
    scrollback: 10000,
    allowProposedApi: false,
  });
  const fit = new FitAddon();
  term.loadAddon(fit);
  term.open(el);
  const ro = new ResizeObserver(() => {
    try {
      fit.fit();
    } catch {
      /* hidden */
    }
  });
  ro.observe(el);
  requestAnimationFrame(() => fit.fit());
  const off = onPrefs(() => {
    term.options.theme = termTheme();
    term.options.fontSize = Number(prefs().termSize);
    fit.fit();
  });
  return {
    term,
    fit,
    dispose: () => {
      off();
      ro.disconnect();
      term.dispose();
    },
  };
}

// The guest agent's frames: [kind u8][len u32 BE][payload].
const F = { STDIN: 0, STDOUT: 1, STDERR: 2, EXIT: 3, STDIN_EOF: 4, RESIZE: 5, ERROR: 6 } as const;

function frame(kind: number, payload: Uint8Array): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(5 + payload.length);
  out[0] = kind;
  new DataView(out.buffer).setUint32(1, payload.length);
  out.set(payload, 5);
  return out;
}

function resizeFrame(rows: number, cols: number) {
  const p = new Uint8Array(4);
  const v = new DataView(p.buffer);
  v.setUint16(0, rows);
  v.setUint16(2, cols);
  return frame(F.RESIZE, p);
}

type Status = "connecting" | "open" | "closed";

const SHELL = [
  "/bin/sh",
  "-c",
  "if command -v bash >/dev/null 2>&1; then exec bash -l; else exec sh -l; fi",
];

/**
 * An interactive terminal: a shell in a container (over the guest agent),
 * or a VM's serial console.
 */
export function Console({
  project,
  workload,
  kind,
  instance,
  argv,
}: {
  project: string;
  workload: string;
  kind: "container" | "vm";
  instance?: string;
  /** What a container session runs instead of a shell. */
  argv?: string[];
}) {
  const el = useRef<HTMLDivElement>(null);
  const [status, setStatus] = useState<Status>("connecting");
  const [note, setNote] = useState<string | null>(null);
  const [session, setSession] = useState(0);
  const [command, setCommand] = useState("");
  const [full, setFull] = useState(false);
  const initial = JSON.stringify(argv ?? SHELL);

  useEffect(() => {
    if (!el.current) return;
    const { term, dispose } = makeTerminal(el.current);
    const enc = new TextEncoder();
    setStatus("connecting");
    setNote(null);

    let path: string;
    if (kind === "container") {
      const run = command.trim() ? ["/bin/sh", "-c", command.trim()] : JSON.parse(initial);
      const q = new URLSearchParams({ argv: JSON.stringify(run), tty: "true" });
      if (instance) q.set("instance", instance);
      path = `/api/v1${wl(project, workload)}/exec/ws?${q}`;
    } else {
      path = `/api/v1${wl(project, workload)}/console/ws`;
    }
    const ws = new WebSocket(wsUrl(path));
    ws.binaryType = "arraybuffer";
    let buf = new Uint8Array(0);
    let exited = false;
    // Ignore a socket's events once this session is torn down.
    let alive = true;

    const send = (b: Uint8Array<ArrayBuffer>) => ws.readyState === WebSocket.OPEN && ws.send(b);

    ws.onopen = () => {
      if (!alive) return;
      setStatus("open");
      term.focus();
      if (kind === "container") send(resizeFrame(term.rows, term.cols));
      else send(enc.encode("\r"));
    };
    ws.onmessage = (m) => {
      if (!alive) return;
      const data = new Uint8Array(m.data as ArrayBuffer);
      if (kind === "vm") {
        term.write(data);
        return;
      }
      // Reassemble frames.
      const merged = new Uint8Array(buf.length + data.length);
      merged.set(buf);
      merged.set(data, buf.length);
      let off = 0;
      while (merged.length - off >= 5) {
        const k = merged[off];
        const len = new DataView(merged.buffer, merged.byteOffset + off + 1, 4).getUint32(0);
        if (merged.length - off - 5 < len) break;
        const payload = merged.subarray(off + 5, off + 5 + len);
        off += 5 + len;
        if (k === F.STDOUT || k === F.STDERR) term.write(payload.slice());
        else if (k === F.EXIT) {
          exited = true;
          const code = payload.length >= 4 ? new DataView(payload.buffer, payload.byteOffset, 4).getInt32(0) : 0;
          setNote(`process exited with code ${code}`);
        } else if (k === F.ERROR) {
          exited = true;
          const msg = new TextDecoder().decode(payload);
          term.write(`\r\n\x1b[31m${msg}\x1b[0m\r\n`);
          setNote(msg);
        }
      }
      buf = merged.slice(off);
    };
    ws.onclose = (e) => {
      if (!alive) return;
      setStatus("closed");
      if (!exited) setNote(e.reason || (e.code === 1006 ? "the connection failed" : "disconnected"));
    };

    const d1 = term.onData((s) => {
      const b = enc.encode(s);
      send(kind === "container" ? frame(F.STDIN, b) : b);
    });
    const d2 = term.onBinary((s) => {
      const b = Uint8Array.from(s, (c) => c.charCodeAt(0));
      send(kind === "container" ? frame(F.STDIN, b) : b);
    });
    const d3 = term.onResize(({ rows, cols }) => {
      if (kind === "container") send(resizeFrame(rows, cols));
    });

    return () => {
      alive = false;
      d1.dispose();
      d2.dispose();
      d3.dispose();
      ws.close();
      dispose();
    };
    // `command` is read when (re)connecting only.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [project, workload, kind, instance, session, initial]);

  return (
    <div
      className={cx(
        "flex flex-col overflow-hidden border border-line bg-base",
        full ? "fixed inset-0 z-50 rounded-none" : "h-[calc(100vh-260px)] min-h-[360px] rounded-[4px]",
      )}
    >
      <div className="flex h-10 shrink-0 items-center gap-3 border-b border-line bg-raise px-3">
        <Badge tone={status === "open" ? "green" : status === "connecting" ? "yellow" : "neutral"} dot={status === "connecting" ? "pulse" : true}>
          {status}
        </Badge>
        <span className="label truncate">
          {kind === "container" ? "shell" : "serial console"} · {instance ?? workload}
        </span>
        {note && <span className="truncate font-mono text-[11.5px] text-fg-3">{note}</span>}
        <div className="flex-1" />
        {kind === "container" && (
          <input
            className="input-mono h-7 w-64"
            placeholder="command (default: login shell)"
            value={command}
            onChange={(e) => setCommand(e.target.value)}
            onKeyDown={(e) => e.key === "Enter" && setSession((s) => s + 1)}
          />
        )}
        <button className="btn-secondary btn-sm h-7" onClick={() => setSession((s) => s + 1)}>
          <Icon.Restart size={12} />
          {status === "closed" ? "Reconnect" : "Restart"}
        </button>
        <button className="btn-ghost btn-sm h-7" onClick={() => setFull(!full)}>
          {full ? "Exit full screen" : "Full screen"}
        </button>
      </div>
      <div ref={el} className="min-h-0 flex-1" />
    </div>
  );
}

/** A workload's output, followed live. */
export function LogView({
  project,
  workload,
  instance,
  serial,
  previous,
}: {
  project: string;
  workload: string;
  instance?: string;
  serial?: boolean;
  previous?: boolean;
}) {
  const el = useRef<HTMLDivElement>(null);
  const [status, setStatus] = useState<"following" | "ended" | "error" | "connecting">("connecting");
  const [error, setError] = useState<string | null>(null);
  const [session, setSession] = useState(0);
  const [full, setFull] = useState(false);
  const termRef = useRef<Terminal | null>(null);

  useEffect(() => {
    if (!el.current) return;
    const { term, dispose } = makeTerminal(el.current, { readOnly: true });
    termRef.current = term;
    const abort = new AbortController();
    const q = new URLSearchParams();
    if (!previous) q.set("follow", "true");
    if (instance) q.set("instance", instance);
    if (serial) q.set("serial", "true");
    if (previous) q.set("previous", "true");
    setStatus("connecting");
    setError(null);
    let any = false;
    readBytes(
      `/api/v1${wl(project, workload)}/logs?${q}`,
      (b) => {
        if (!any) setStatus(previous ? "ended" : "following");
        any = true;
        term.write(b);
      },
      abort.signal,
    )
      .then(() => {
        if (!abort.signal.aborted) setStatus("ended");
      })
      .catch((e) => {
        if (abort.signal.aborted) return;
        setStatus("error");
        setError(e.message);
      });
    return () => {
      abort.abort();
      termRef.current = null;
      dispose();
    };
  }, [project, workload, instance, serial, previous, session]);

  return (
    <div
      className={cx(
        "flex flex-col overflow-hidden border border-line bg-base",
        full ? "fixed inset-0 z-50" : "h-[calc(100vh-300px)] min-h-[360px] rounded-[4px]",
      )}
    >
      <div className="flex h-10 shrink-0 items-center gap-3 border-b border-line bg-raise px-3">
        <Badge
          tone={status === "following" ? "green" : status === "error" ? "red" : status === "connecting" ? "yellow" : "neutral"}
          dot={status === "following" ? "pulse" : true}
        >
          {status}
        </Badge>
        {error && <span className="truncate font-mono text-[11.5px] text-err">{error}</span>}
        <div className="flex-1" />
        <button className="btn-ghost btn-sm h-7" onClick={() => termRef.current?.clear()}>
          Clear
        </button>
        <button className="btn-ghost btn-sm h-7" onClick={() => termRef.current?.scrollToBottom()}>
          Bottom
        </button>
        <button className="btn-secondary btn-sm h-7" onClick={() => setSession((s) => s + 1)}>
          <Icon.Restart size={12} /> Reload
        </button>
        <button className="btn-ghost btn-sm h-7" onClick={() => setFull(!full)}>
          {full ? "Exit full screen" : "Full screen"}
        </button>
      </div>
      <div ref={el} className="min-h-0 flex-1" />
    </div>
  );
}
