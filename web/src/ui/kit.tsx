import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useId,
  useRef,
  useState,
  type ReactNode,
} from "react";
import { createPortal } from "react-dom";
import { NavLink } from "react-router";
import { Icon } from "./icons";
import { ApiError } from "../lib/api";

export function cx(...c: (string | false | null | undefined)[]) {
  return c.filter(Boolean).join(" ");
}

// ---------------------------------------------------------------------------
// Badges and states
// ---------------------------------------------------------------------------

export type Tone = "green" | "yellow" | "red" | "blue" | "purple" | "neutral";

const toneClass: Record<Tone, string> = {
  green: "text-accent bg-accent-bg border-accent-line",
  yellow: "text-warn bg-warn-bg border-warn-line",
  red: "text-err bg-err-bg border-err-line",
  blue: "text-info bg-info-bg border-info-line",
  purple: "text-purple bg-purple-bg border-purple-line",
  neutral: "text-fg-2 bg-tint border-line-strong",
};

export function Badge({
  tone = "neutral",
  children,
  className,
  dot,
}: {
  tone?: Tone;
  children: ReactNode;
  className?: string;
  dot?: boolean | "pulse";
}) {
  return (
    <span
      className={cx(
        "inline-flex h-[20px] items-center gap-1.5 rounded-[3px] border px-1.5 font-mono text-[10.5px] uppercase leading-none tracking-[0.06em]",
        toneClass[tone],
        className,
      )}
    >
      {dot && (
        <span
          className={cx(
            "size-1.5 rounded-full bg-current",
            dot === "pulse" && "animate-pulse-dot",
          )}
        />
      )}
      {children}
    </span>
  );
}

export function stateTone(state: string): Tone {
  switch (state) {
    case "running":
    case "succeeded":
    case "live":
      return "green";
    case "pending":
    case "pulling":
    case "starting":
    case "stopping":
    case "connecting":
      return "yellow";
    case "failed":
    case "timed-out":
    case "down":
      return "red";
    case "skipped":
    case "exited":
    case "stopped":
    case "asleep":
      return "neutral";
    default:
      return "neutral";
  }
}

export function StateBadge({ state }: { state: string }) {
  const tone = stateTone(state);
  const pulse = ["pending", "pulling", "starting", "stopping"].includes(state);
  return (
    <Badge tone={tone} dot={pulse ? "pulse" : true}>
      {state.replace("_", " ")}
    </Badge>
  );
}

export function Dot({ tone, pulse }: { tone: Tone; pulse?: boolean }) {
  const c = {
    green: "bg-accent",
    yellow: "bg-warn",
    red: "bg-err",
    blue: "bg-info",
    purple: "bg-purple",
    neutral: "bg-fg-4",
  }[tone];
  return <span className={cx("inline-block size-1.5 shrink-0 rounded-full", c, pulse && "animate-pulse-dot")} />;
}

// ---------------------------------------------------------------------------
// Layout pieces
// ---------------------------------------------------------------------------

export function PageHeader({
  icon,
  title,
  kicker,
  actions,
  children,
}: {
  icon?: ReactNode;
  title: ReactNode;
  kicker?: ReactNode;
  actions?: ReactNode;
  children?: ReactNode;
}) {
  return (
    <div className="border-b border-line">
      <div className="flex min-h-[72px] items-center gap-4 px-8 py-4">
        {icon && (
          <div className="grid size-9 place-items-center rounded-[4px] border border-line-strong bg-panel text-accent">
            {icon}
          </div>
        )}
        <div className="min-w-0 flex-1">
          {kicker && <div className="label mb-0.5">{kicker}</div>}
          <h1 className="truncate text-[19px] font-medium tracking-[-0.01em] text-fg">{title}</h1>
        </div>
        {actions && <div className="flex shrink-0 items-center gap-2">{actions}</div>}
      </div>
      {children}
    </div>
  );
}

export function Page({ children, className }: { children: ReactNode; className?: string }) {
  return <div className={cx("px-8 py-6", className)}>{children}</div>;
}

export function Section({
  title,
  actions,
  children,
  className,
}: {
  title: ReactNode;
  actions?: ReactNode;
  children: ReactNode;
  className?: string;
}) {
  return (
    <section className={cx("mb-8", className)}>
      <div className="mb-2.5 flex h-6 items-center justify-between">
        <h2 className="label">{title}</h2>
        {actions && <div className="flex items-center gap-2">{actions}</div>}
      </div>
      {children}
    </section>
  );
}

export function Tabs({ tabs }: { tabs: { to: string; label: string; end?: boolean; count?: number }[] }) {
  return (
    <nav className="flex gap-1 px-8">
      {tabs.map((t) => (
        <NavLink
          key={t.to}
          to={t.to}
          end={t.end}
          className={({ isActive }) =>
            cx(
              "-mb-px flex h-9 items-center gap-2 border-b px-2.5 font-mono text-[11px] uppercase tracking-[0.07em] transition-colors",
              isActive ? "border-accent text-fg" : "border-transparent text-fg-3 hover:text-fg-2",
            )
          }
        >
          {t.label}
          {t.count != null && (
            <span className="rounded-[2px] bg-tint px-1 text-[10px] text-fg-3">{t.count}</span>
          )}
        </NavLink>
      ))}
    </nav>
  );
}

/** A label/value grid, like a spec sheet. */
export function Properties({ rows, cols = 2 }: { rows: [ReactNode, ReactNode][]; cols?: 1 | 2 | 3 }) {
  return (
    <div
      className={cx(
        "card grid overflow-hidden",
        cols === 1 && "grid-cols-1",
        cols === 2 && "grid-cols-1 md:grid-cols-2",
        cols === 3 && "grid-cols-1 md:grid-cols-3",
      )}
    >
      {rows.map(([k, v], i) => (
        <div key={i} className="-mb-px -mr-px flex min-h-10 items-center gap-4 border-b border-r border-line px-4 py-2">
          <div className="label w-28 shrink-0">{k}</div>
          <div className="min-w-0 flex-1 truncate text-fg">{v ?? <span className="text-fg-4">—</span>}</div>
        </div>
      ))}
    </div>
  );
}

export function Empty({
  icon,
  title,
  body,
  action,
}: {
  icon?: ReactNode;
  title: string;
  body?: ReactNode;
  action?: ReactNode;
}) {
  return (
    <div className="card flex flex-col items-center justify-center px-6 py-14 text-center">
      {icon && (
        <div className="mb-3 grid size-10 place-items-center rounded-[4px] border border-line-strong bg-panel text-fg-3">
          {icon}
        </div>
      )}
      <div className="text-[14px] font-medium text-fg">{title}</div>
      {body && <div className="mt-1 max-w-md text-fg-3">{body}</div>}
      {action && <div className="mt-4">{action}</div>}
    </div>
  );
}

export function Spinner({ className }: { className?: string }) {
  return (
    <svg className={cx("size-3.5 animate-spin text-fg-3", className)} viewBox="0 0 16 16" fill="none">
      <circle cx="8" cy="8" r="6" stroke="currentColor" strokeOpacity=".25" strokeWidth="2" />
      <path d="M14 8a6 6 0 0 0-6-6" stroke="currentColor" strokeWidth="2" strokeLinecap="round" />
    </svg>
  );
}

export function Loading({ what }: { what?: string }) {
  return (
    <div className="flex items-center gap-2 py-10 text-fg-3">
      <Spinner />
      <span className="label">{what ? `Loading ${what}` : "Loading"}</span>
    </div>
  );
}

export function ErrorNote({ error, title }: { error: unknown; title?: string }) {
  if (!error) return null;
  const msg = error instanceof Error ? error.message : String(error);
  const problems = error instanceof ApiError ? error.problems : [];
  return (
    <div className="flex gap-2.5 rounded-[3px] border border-err-line bg-err-bg px-3 py-2.5 text-err">
      <Icon.Warning className="mt-0.5 shrink-0" />
      <div className="min-w-0">
        {title && <div className="font-medium">{title}</div>}
        <div className="break-words text-[12.5px]">
          <Ticks text={msg} />
        </div>
        {problems.length > 0 && (
          <ul className="mt-1.5 list-inside list-disc text-[12.5px]">
            {problems.map((p) => (
              <li key={p}>
                <Ticks text={p} />
              </li>
            ))}
          </ul>
        )}
      </div>
    </div>
  );
}

/**
 * Text with its `backticked` spans set in monospace, as the daemon and the
 * console write commands, names and settings in messages.
 */
export function Ticks({ text }: { text: string }) {
  const parts = text.split(/`([^`]+)`/);
  if (parts.length === 1) return <>{text}</>;
  return (
    <>
      {parts.map((p, i) =>
        i % 2 ? (
          <code key={i} className="font-mono text-[0.92em]">
            {p}
          </code>
        ) : (
          p
        ),
      )}
    </>
  );
}

/** `children` with a plain string run through `Ticks`. */
export const ticks = (n: ReactNode) => (typeof n === "string" ? <Ticks text={n} /> : n);

export function Note({ tone = "yellow", children }: { tone?: "yellow" | "blue"; children: ReactNode }) {
  return (
    <div
      className={cx(
        "flex gap-2.5 rounded-[3px] border px-3 py-2.5",
        tone === "yellow" ? "border-warn-line bg-warn-bg text-warn" : "border-info-line bg-info-bg text-info",
      )}
    >
      <Icon.Warning className="mt-0.5 shrink-0" />
      <div className="min-w-0 text-[12.5px]">{ticks(children)}</div>
    </div>
  );
}

export function Mono({ children, className }: { children: ReactNode; className?: string }) {
  return <span className={cx("font-mono text-[12px]", className)}>{children}</span>;
}

export function CopyButton({ text, className }: { text: string; className?: string }) {
  const [done, setDone] = useState(false);
  return (
    <button
      type="button"
      title="Copy"
      className={cx("inline-grid size-6 place-items-center rounded-[3px] text-fg-3 hover:bg-hover hover:text-fg", className)}
      onClick={(e) => {
        e.stopPropagation();
        navigator.clipboard?.writeText(text);
        setDone(true);
        setTimeout(() => setDone(false), 1200);
      }}
    >
      {done ? <Icon.Check className="text-accent" size={14} /> : <Icon.Copy size={14} />}
    </button>
  );
}

// ---------------------------------------------------------------------------
// Charts
// ---------------------------------------------------------------------------

export function Sparkline({
  values,
  max,
  width = 96,
  height = 22,
  className,
}: {
  values: number[];
  max?: number;
  width?: number;
  height?: number;
  className?: string;
}) {
  if (values.length < 2) return <svg width={width} height={height} className={className} />;
  const top = Math.max(max ?? 0, ...values, 1e-9);
  const step = width / (values.length - 1);
  const pts = values.map((v, i) => [i * step, height - 1 - (v / top) * (height - 2)] as const);
  const line = pts.map(([x, y], i) => `${i ? "L" : "M"}${x.toFixed(1)},${y.toFixed(1)}`).join("");
  return (
    <svg width={width} height={height} className={cx("text-accent", className)} aria-hidden>
      <path d={`${line}L${width},${height}L0,${height}Z`} fill="currentColor" opacity=".1" />
      <path d={line} fill="none" stroke="currentColor" strokeWidth="1.25" />
    </svg>
  );
}

export function Meter({ value, className }: { value: number; className?: string }) {
  const v = Math.max(0, Math.min(1, value));
  return (
    <div className={cx("h-1 w-full overflow-hidden rounded-full bg-tint", className)}>
      <div
        className={cx("h-full rounded-full", v > 0.9 ? "bg-err" : v > 0.7 ? "bg-warn" : "bg-accent")}
        style={{ width: `${v * 100}%` }}
      />
    </div>
  );
}

// ---------------------------------------------------------------------------
// Dialogs
// ---------------------------------------------------------------------------

export function Modal({
  open,
  onClose,
  title,
  children,
  footer,
  wide,
}: {
  open: boolean;
  onClose: () => void;
  title: ReactNode;
  children: ReactNode;
  footer?: ReactNode;
  wide?: boolean;
}) {
  useEffect(() => {
    if (!open) return;
    const f = (e: KeyboardEvent) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", f);
    return () => window.removeEventListener("keydown", f);
  }, [open, onClose]);
  if (!open) return null;
  return createPortal(
    <div className="fixed inset-0 z-50 flex items-start justify-center overflow-y-auto bg-backdrop p-4 pt-[10vh] backdrop-blur-[1px]">
      <div className="fixed inset-0" onClick={onClose} />
      <div
        role="dialog"
        aria-modal
        className={cx(
          "relative w-full rounded-[5px] border border-line-strong bg-raise shadow-[0_24px_64px_var(--color-shade)]",
          wide ? "max-w-3xl" : "max-w-lg",
        )}
      >
        <div className="flex h-12 items-center justify-between border-b border-line px-5">
          <div className="text-[14px] font-medium">{title}</div>
          <button className="btn-ghost size-7 px-0" onClick={onClose} aria-label="Close">
            <Icon.Close size={14} />
          </button>
        </div>
        <div className="px-5 py-4">{children}</div>
        {footer && (
          <div className="sticky bottom-0 flex items-center justify-end gap-2 rounded-b-[5px] border-t border-line bg-raise px-5 py-3">{footer}</div>
        )}
      </div>
    </div>,
    document.body,
  );
}

export function Field({
  label,
  hint,
  children,
  error,
}: {
  label: string;
  hint?: ReactNode;
  children: (id: string) => ReactNode;
  error?: string;
}) {
  const id = useId();
  return (
    <div className="mb-4">
      <label htmlFor={id} className="label mb-1.5 block">
        {label}
      </label>
      {children(id)}
      {hint && !error && <div className="mt-1 text-[12px] text-fg-4">{ticks(hint)}</div>}
      {error && <div className="mt-1 text-[12px] text-err">{error}</div>}
    </div>
  );
}

interface ConfirmOptions {
  title: string;
  body: ReactNode;
  confirm: string;
  danger?: boolean;
  /** Ask the user to type this to confirm. */
  typed?: string;
}

const ConfirmCtx = createContext<(o: ConfirmOptions) => Promise<boolean>>(async () => false);

export function ConfirmProvider({ children }: { children: ReactNode }) {
  const [state, setState] = useState<(ConfirmOptions & { resolve: (b: boolean) => void }) | null>(null);
  const [typed, setTyped] = useState("");
  const confirm = useCallback(
    (o: ConfirmOptions) =>
      new Promise<boolean>((resolve) => {
        setTyped("");
        setState({ ...o, resolve });
      }),
    [],
  );
  const close = (v: boolean) => {
    state?.resolve(v);
    setState(null);
  };
  return (
    <ConfirmCtx.Provider value={confirm}>
      {children}
      <Modal
        open={!!state}
        onClose={() => close(false)}
        title={state?.title}
        footer={
          <>
            <button className="btn-secondary" onClick={() => close(false)}>
              Cancel
            </button>
            <button
              className={state?.danger ? "btn-danger" : "btn-primary"}
              disabled={!!state?.typed && typed !== state.typed}
              onClick={() => close(true)}
              autoFocus={!state?.typed}
            >
              {state?.confirm}
            </button>
          </>
        }
      >
        <div className="text-fg-2">{state?.body}</div>
        {state?.typed && (
          <div className="mt-4">
            <div className="label mb-1.5">
              Type <span className="text-fg normal-case">{state.typed}</span> to confirm
            </div>
            <input className="input-mono" autoFocus value={typed} onChange={(e) => setTyped(e.target.value)} />
          </div>
        )}
      </Modal>
    </ConfirmCtx.Provider>
  );
}

export const useConfirm = () => useContext(ConfirmCtx);

// ---------------------------------------------------------------------------
// Toasts
// ---------------------------------------------------------------------------

interface Toast {
  id: number;
  tone: "ok" | "err";
  text: ReactNode;
}

const ToastCtx = createContext<(tone: Toast["tone"], text: ReactNode) => void>(() => {});

export function ToastProvider({ children }: { children: ReactNode }) {
  const [toasts, setToasts] = useState<Toast[]>([]);
  const n = useRef(0);
  const push = useCallback((tone: Toast["tone"], text: ReactNode) => {
    const id = ++n.current;
    setToasts((t) => [...t, { id, tone, text }]);
    setTimeout(() => setToasts((t) => t.filter((x) => x.id !== id)), tone === "err" ? 8000 : 3500);
  }, []);
  return (
    <ToastCtx.Provider value={push}>
      {children}
      {createPortal(
        <div className="pointer-events-none fixed bottom-4 right-4 z-[60] flex w-[380px] flex-col gap-2">
          {toasts.map((t) => (
            <div
              key={t.id}
              className={cx(
                "pointer-events-auto flex items-start gap-2.5 rounded-[4px] border bg-raise px-3.5 py-3 shadow-[0_12px_32px_var(--color-shade)]",
                t.tone === "ok" ? "border-accent-line" : "border-err-line",
              )}
            >
              {t.tone === "ok" ? (
                <Icon.Check className="mt-px shrink-0 text-accent" size={14} />
              ) : (
                <Icon.Warning className="mt-px shrink-0 text-err" size={14} />
              )}
              <div className="min-w-0 break-words text-[12.5px]">{ticks(t.text)}</div>
            </div>
          ))}
        </div>,
        document.body,
      )}
    </ToastCtx.Provider>
  );
}

export const useToast = () => useContext(ToastCtx);

/** Run `f`, toasting its outcome. */
export function useAction() {
  const toast = useToast();
  return useCallback(
    async (f: () => Promise<unknown>, ok?: ReactNode) => {
      try {
        await f();
        if (ok) toast("ok", ok);
        return true;
      } catch (e) {
        toast("err", e instanceof Error ? e.message : String(e));
        return false;
      }
    },
    [toast],
  );
}

// ---------------------------------------------------------------------------
// Menus
// ---------------------------------------------------------------------------

export function Menu({
  items,
  label,
}: {
  items: ({ label: string; onClick: () => void; danger?: boolean; disabled?: boolean } | null)[];
  label?: ReactNode;
}) {
  // The list is portalled and fixed-positioned against the button, so tables'
  // `overflow-hidden` cards and the scrolling main pane can't clip it.
  const [pos, setPos] = useState<{ top?: number; bottom?: number; right: number } | null>(null);
  const button = useRef<HTMLButtonElement>(null);
  const list = useRef<HTMLDivElement>(null);
  const open = pos != null;
  const shown = items.filter((it) => it != null);
  const place = () => {
    const r = button.current!.getBoundingClientRect();
    const right = window.innerWidth - r.right;
    // h-8 rows plus py-1 and the border; open upwards when it won't fit below.
    const height = shown.length * 32 + 10;
    setPos(
      r.bottom + 4 + height > window.innerHeight && r.top - 4 - height >= 0
        ? { bottom: window.innerHeight - r.top + 4, right }
        : { top: r.bottom + 4, right },
    );
  };
  useEffect(() => {
    if (!open) return;
    const outside = (e: MouseEvent) =>
      !button.current?.contains(e.target as Node) && !list.current?.contains(e.target as Node) && setPos(null);
    const close = () => setPos(null);
    const esc = (e: KeyboardEvent) => e.key === "Escape" && setPos(null);
    window.addEventListener("mousedown", outside);
    window.addEventListener("keydown", esc);
    // Any scroll (capture: the main pane scrolls, not the window) or resize
    // would leave the list behind its button.
    window.addEventListener("scroll", close, true);
    window.addEventListener("resize", close);
    return () => {
      window.removeEventListener("mousedown", outside);
      window.removeEventListener("keydown", esc);
      window.removeEventListener("scroll", close, true);
      window.removeEventListener("resize", close);
    };
  }, [open]);
  return (
    <div className="relative">
      <button
        ref={button}
        className={cx(label ? "btn-secondary" : "btn-ghost size-7 px-0")}
        onClick={(e) => {
          e.stopPropagation();
          if (open) setPos(null);
          else place();
        }}
        aria-label="More actions"
        aria-haspopup="menu"
        aria-expanded={open}
      >
        {label ?? <Icon.More />}
      </button>
      {open &&
        createPortal(
          <div
            ref={list}
            role="menu"
            style={{ position: "fixed", top: pos.top, bottom: pos.bottom, right: pos.right }}
            className="z-40 min-w-44 rounded-[4px] border border-line-strong bg-panel py-1 shadow-[0_12px_32px_var(--color-shade)]"
          >
            {shown.map((it) => (
              <button
                key={it.label}
                role="menuitem"
                disabled={it.disabled}
                className={cx(
                  "flex h-8 w-full items-center px-3 text-left text-[12.5px] hover:bg-hover disabled:opacity-40",
                  it.danger ? "text-err" : "text-fg",
                )}
                onClick={(e) => {
                  e.stopPropagation();
                  setPos(null);
                  it.onClick();
                }}
              >
                {it.label}
              </button>
            ))}
          </div>,
          document.body,
        )}
    </div>
  );
}
