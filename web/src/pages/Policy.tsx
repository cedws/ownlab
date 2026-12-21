// The project policy: a graph and its text, side by side.
//
// The text is what is saved; the graph is drawn from the daemon's parse of
// it. Editing either changes the other: typing re-parses (debounced), and
// drawing or removing a connection edits lines of the text.

import { useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { Link, useParams, useSearchParams } from "react-router";
import { useQueryClient } from "@tanstack/react-query";
import { api, proj } from "../lib/api";
import {
  appendLine,
  canConnect,
  connectionRule,
  graphOf,
  lineAt,
  lineRange,
  replaceLine,
  withoutPair,
  type GraphEdge,
  type GraphNode,
  type NodeKind,
} from "../lib/policy";
import { useBuckets, usePolicy, useWorkloads } from "../lib/queries";
import type { PolicyParse, PolicyRule, PolicyView } from "../lib/types";
import { Icon } from "../ui/icons";
import { ErrorNote, Loading, Modal, Page, PageHeader, cx, useConfirm, useToast } from "../ui/kit";

/** What is selected, in either view. */
type Selection = { edge: string } | { node: string } | { line: number } | null;

export function PolicyPage() {
  const { project = "default" } = useParams();
  const [params] = useSearchParams();
  const qc = useQueryClient();
  const toast = useToast();
  const confirm = useConfirm();
  const policy = usePolicy(project);
  const workloads = useWorkloads(project);
  const buckets = useBuckets(project);

  const [text, setText] = useState<string | null>(null);
  const [loaded, setLoaded] = useState("");
  const [parsed, setParsed] = useState<PolicyParse | null>(null);
  const [saveError, setSaveError] = useState<unknown>(null);
  const [saving, setSaving] = useState(false);
  const [selection, setSelection] = useState<Selection>(() => {
    const f = params.get("focus");
    return f ? { node: f } : null;
  });

  // Start from the saved policy (and again after a project switch).
  useEffect(() => {
    setText(null);
    setParsed(null);
  }, [project]);
  useEffect(() => {
    if (text === null && policy.data) {
      setText(policy.data.source);
      setLoaded(policy.data.source);
    }
  }, [policy.data, text]);

  // Parse as the text changes; the newest answer wins.
  const seq = useRef(0);
  useEffect(() => {
    if (text === null) return;
    const n = ++seq.current;
    const t = setTimeout(async () => {
      try {
        const r = await api.post<PolicyParse>(`${proj(project)}/policy/parse`, { source: text });
        if (n === seq.current) setParsed(r);
      } catch {
        /* keep the last parse; saving reports problems */
      }
    }, 180);
    return () => clearTimeout(t);
  }, [text, project, workloads.data, buckets.data]);

  const names = useMemo(() => {
    const ws = workloads.data ?? [];
    return {
      workloads: ws.filter((w) => !w.database).map((w) => w.spec.name),
      databases: ws.filter((w) => w.database).map((w) => w.spec.name),
      buckets: (buckets.data ?? []).map((b) => b.spec.name),
    };
  }, [workloads.data, buckets.data]);
  const rules = parsed?.policy.rules ?? [];
  const graph = useMemo(() => graphOf(rules, names), [rules, names]);
  const errors = parsed?.errors ?? [];

  const save = async () => {
    if (text === null) return;
    setSaving(true);
    setSaveError(null);
    try {
      await api.put<PolicyView>(`${proj(project)}/policy`, { source: text });
      setLoaded(text);
      toast("ok", "Policy saved; it applies now");
      qc.invalidateQueries({ queryKey: ["policy", project] });
      qc.invalidateQueries({ queryKey: ["workloads", project] });
      qc.invalidateQueries({ queryKey: ["buckets", project] });
    } catch (e) {
      setSaveError(e);
    } finally {
      setSaving(false);
    }
  };

  // Lines the selection stands for, to highlight in the text.
  const selectedLines = useMemo(() => {
    if (!selection) return new Set<number>();
    if ("line" in selection) return new Set([selection.line]);
    if ("edge" in selection) return new Set(graph.edges.find((e) => e.key === selection.edge)?.lines ?? []);
    return new Set(graph.edges.filter((e) => e.from === selection.node || e.to === selection.node).flatMap((e) => e.lines));
  }, [selection, graph.edges]);

  if (policy.isPending || text === null) {
    return (
      <>
        <Header project={project} />
        <Page>
          {policy.error ? <ErrorNote error={policy.error} /> : <Loading what="policy" />}
        </Page>
      </>
    );
  }

  const dirty = text !== loaded;
  return (
    <>
      <Header project={project}>
        <Subnet view={policy.data} />
        <span className="mr-2 font-mono text-[11px] text-fg-4">
          {errors.length ? (
            <span className="text-err">
              {errors.length} problem{errors.length === 1 ? "" : "s"}
            </span>
          ) : (
            `${rules.length} rule${rules.length === 1 ? "" : "s"}`
          )}
          {dirty && <span className="ml-2 text-warn">· unsaved</span>}
        </span>
        <button
          className="btn-ghost"
          disabled={!dirty}
          onClick={async () =>
            (await confirm({ title: "Discard changes?", body: "Go back to the saved policy.", confirm: "Discard", danger: true })) &&
            (setText(loaded), setSaveError(null))
          }
        >
          Revert
        </button>
        <button className="btn-primary" disabled={!dirty || saving || errors.length > 0} onClick={save}>
          Save
        </button>
      </Header>
      <Page className="grid grid-cols-1 gap-6 2xl:grid-cols-[minmax(0,1.35fr)_minmax(0,1fr)]">
        <div className="min-w-0">
          <PolicyGraph
            nodes={graph.nodes}
            edges={graph.edges}
            selection={selection}
            onSelect={setSelection}
            onConnect={(line) => {
              const next = appendLine(text, line);
              setText(next);
              // Select the new rule: its line is the last one.
              setSelection({ line: next.split("\n").length - 1 });
            }}
          />
          <Inspector
            text={text}
            rules={rules}
            graph={graph}
            all={[...names.workloads, ...names.databases]}
            selection={selection}
            onSelect={setSelection}
            onChange={setText}
          />
        </div>
        <div className="min-w-0">
          {saveError != null && (
            <div className="mb-4">
              <ErrorNote error={saveError} title="Not saved" />
            </div>
          )}
          <PolicyEditor
            text={text}
            onChange={(t) => {
              setText(t);
              setSaveError(null);
            }}
            errors={errors}
            highlight={selectedLines}
            onCursorLine={(line) => {
              // A rule line selects its edges; elsewhere, keep what is selected.
              if (rules.some((r) => r.line === line)) setSelection({ line });
            }}
            focusLine={selection && "line" in selection ? selection.line : [...selectedLines][0]}
            onSave={() => dirty && errors.length === 0 && save()}
          />
          <Syntax />
        </div>
      </Page>
    </>
  );
}

/** The project's IPv6 /64, which instances get their addresses from. */
function Subnet({ view }: { view?: PolicyView }) {
  if (!view?.subnet) return null;
  return (
    <span
      className="mr-3 font-mono text-[11px] text-fg-3"
      title="Instances reach each other, and are reached from the tailnet, at addresses in this subnet. It's part of the host's IPv6 prefix, which the tailnet routes."
    >
      {view.subnet}
    </span>
  );
}

function Header({ project, children }: { project: string; children?: ReactNode }) {
  return (
    <PageHeader
      icon={<Icon.Network size={18} />}
      kicker={`Project · ${project}`}
      title="Policy"
      actions={children}
    />
  );
}

// ---------------------------------------------------------------------------
// Graph
// ---------------------------------------------------------------------------

/** Node circles' radius. */
const NODE_R = 24;
/** Room around the ring for labels. */
const LABEL_ROOM = 120;

type Pos = Record<string, [number, number]>;

/** Where kinds sit around the ring, clockwise from the top left. */
const kindOrder: NodeKind[] = ["tailnet", "workload", "database", "bucket", "internet"];

/** Nodes on a ring around (0, 0), grouped by kind, and the ring's radius. */
function ringLayout(nodes: GraphNode[]): { pos: Pos; radius: number } {
  const sorted = [...nodes].sort((a, b) => kindOrder.indexOf(a.kind) - kindOrder.indexOf(b.kind));
  // Neighbours about 120 apart, but never a tiny ring.
  const radius = Math.max(170, (sorted.length * 120) / (2 * Math.PI));
  const pos: Pos = {};
  sorted.forEach((n, i) => {
    const a = -Math.PI * 0.75 + (2 * Math.PI * i) / sorted.length;
    pos[n.id] = [Math.round(radius * Math.cos(a)), Math.round(radius * Math.sin(a))];
  });
  return { pos, radius };
}

const DATABASE = "#4cc9f0";

const kindStyle: Record<NodeKind, { icon: (p: { size?: number }) => ReactNode; color: string }> = {
  workload: { icon: Icon.Container, color: "var(--color-accent)" },
  database: { icon: Icon.Database, color: DATABASE },
  bucket: { icon: Icon.Bucket, color: "var(--color-purple)" },
  internet: { icon: Icon.Globe, color: "var(--color-warn)" },
  tailnet: { icon: Icon.Tailnet, color: "var(--color-info)" },
};

/** An edge's colour: by where it goes (or comes from, for the tailnet). */
function edgeKind(e: GraphEdge, kinds: Map<string, NodeKind>): NodeKind {
  if (kinds.get(e.from) === "tailnet") return "tailnet";
  return kinds.get(e.to) ?? "workload";
}

type P = [number, number];
const lerp = (a: P, b: P, t: number): P => [a[0] + (b[0] - a[0]) * t, a[1] + (b[1] - a[1]) * t];
/** The point `r` from `c` towards `to`. */
const towards = (c: P, to: P, r: number): P => {
  const d = Math.hypot(to[0] - c[0], to[1] - c[1]) || 1;
  return [c[0] + ((to[0] - c[0]) / d) * r, c[1] + ((to[1] - c[1]) / d) * r];
};

/**
 * The arc of an edge: a curve bowed to its right (seen from `a` towards
 * `b`), by a fixed share of its length. The two directions of a pair are
 * mirror images, so both show.
 */
function arc(a: P, b: P) {
  const span = Math.hypot(b[0] - a[0], b[1] - a[1]) || 1;
  const mid = lerp(a, b, 0.5);
  const n: P = [-(b[1] - a[1]) / span, (b[0] - a[0]) / span];
  const bow = span * 0.22;
  const c: P = [mid[0] + n[0] * bow, mid[1] + n[1] * bow];
  const p0 = towards(a, c, NODE_R + 3);
  const p1 = towards(b, c, NODE_R + 7);
  // The curve's midpoint, for the label.
  const m: P = [0.25 * p0[0] + 0.5 * c[0] + 0.25 * p1[0], 0.25 * p0[1] + 0.5 * c[1] + 0.25 * p1[1]];
  return { d: `M${p0[0]},${p0[1]} Q${c[0]},${c[1]} ${p1[0]},${p1[1]}`, label: m };
}

function PolicyGraph({
  nodes,
  edges,
  selection,
  onSelect,
  onConnect,
}: {
  nodes: GraphNode[];
  edges: GraphEdge[];
  selection: Selection;
  onSelect: (s: Selection) => void;
  onConnect: (line: string) => void;
}) {
  const svg = useRef<SVGSVGElement>(null);
  const { pos, radius } = useMemo(() => ringLayout(nodes), [nodes]);
  const [wire, setWire] = useState<{ from: string; at: P; over?: string; moved: boolean } | null>(null);
  const [hover, setHover] = useState<{ node: string } | { edge: string } | null>(null);
  const [connecting, setConnecting] = useState<{ from: GraphNode; to: GraphNode } | null>(null);
  // A press on a node captures the pointer, so the click that follows
  // lands on the background: it must not clear what the press selected.
  const pressed = useRef(false);
  const kinds = useMemo(() => new Map(nodes.map((n) => [n.id, n.kind])), [nodes]);
  const byId = useMemo(() => new Map(nodes.map((n) => [n.id, n])), [nodes]);

  const half = radius + LABEL_ROOM;
  const point = (e: { clientX: number; clientY: number }): P => {
    const m = svg.current?.getScreenCTM();
    if (!m) return [0, 0];
    const p = new DOMPoint(e.clientX, e.clientY).matrixTransform(m.inverse());
    return [p.x, p.y];
  };
  const nodeAt = (p: P) =>
    nodes.find((n) => Math.hypot(p[0] - pos[n.id][0], p[1] - pos[n.id][1]) <= NODE_R + 6);

  // What is emphasised: the hover wins over the selection.
  const focus = hover ?? selection;
  const touches = (e: GraphEdge, id: string) => e.from === id || e.to === id;
  const lit = (e: GraphEdge) => {
    if (!focus) return false;
    if ("edge" in focus) return e.key === focus.edge;
    if ("node" in focus) return touches(e, focus.node);
    return e.lines.includes(focus.line);
  };
  const litEdges = edges.filter(lit);
  const anyLit = focus !== null && (litEdges.length > 0 || "node" in focus);
  const litNodes = new Set(litEdges.flatMap((e) => [e.from, e.to]));
  if (focus && "node" in focus) litNodes.add(focus.node);
  // Emphasised edges draw last, over the nodes.
  const edgeLine = (e: GraphEdge) => {
    const kind = edgeKind(e, kinds);
    const on = lit(e);
    const { d } = arc(pos[e.from], pos[e.to]);
    return (
      <g
        key={e.key}
        className="cursor-pointer"
        opacity={anyLit && !on ? 0.16 : 1}
        style={{ transition: "opacity 120ms" }}
        onPointerEnter={() => !wire && setHover({ edge: e.key })}
        onPointerLeave={() => setHover(null)}
        onClick={(ev) => {
          ev.stopPropagation();
          onSelect({ edge: e.key });
        }}
      >
        <path d={d} stroke="transparent" strokeWidth={14} fill="none" />
        <path
          d={d}
          stroke={kindStyle[kind].color}
          strokeWidth={on ? 2.4 : 1.4}
          strokeDasharray={e.wildcard ? "5 4" : undefined}
          fill="none"
          markerEnd={`url(#arrow-${kind})`}
        />
      </g>
    );
  };
  // Labels go over the nodes; at rest they are kept short.
  const edgeLabel = (e: GraphEdge) => {
    const on = lit(e);
    const color = kindStyle[edgeKind(e, kinds)].color;
    const { label: m } = arc(pos[e.from], pos[e.to]);
    const full = e.labels.join(" · ");
    const max = on ? 40 : 16;
    const label = full.length > max ? `${full.slice(0, max - 1)}…` : full;
    const lw = label.length * 5.6 + 12;
    return (
      <g
        key={`label ${e.key}`}
        transform={`translate(${m[0]},${m[1]})`}
        className="cursor-pointer"
        onPointerEnter={() => !wire && setHover({ edge: e.key })}
        onPointerLeave={() => setHover(null)}
        onClick={(ev) => {
          ev.stopPropagation();
          onSelect({ edge: e.key });
        }}
      >
        <rect x={-lw / 2} y={-8.5} width={lw} height={17} rx={8.5} className="fill-raise" stroke={on ? color : "var(--color-line-strong)"} />
        <text textAnchor="middle" y={3.5} className={cx("font-mono text-[10px]", on ? "fill-fg" : "fill-fg-2")}>
          {label}
        </text>
      </g>
    );
  };
  const nodeLayer = nodes.map((n) => {
          const [x, y] = pos[n.id];
          const s = kindStyle[n.kind];
          const target = wire?.moved && wire.over === n.id && wire.from !== n.id;
          const from = wire ? byId.get(wire.from) : undefined;
          const ok = target && from && canConnect(from, n);
          const on = litNodes.has(n.id);
          const dim = anyLit && !on;
          const focused = focus && "node" in focus && focus.node === n.id;
          // Labels sit outside the ring, on the node's side of it.
          const out = towards([0, 0], [x, y], Math.hypot(x, y) + NODE_R + 14);
          const anchor = Math.abs(x) < radius * 0.25 ? "middle" : x < 0 ? "end" : "start";
          const ring = target ? (ok ? "var(--color-accent)" : "var(--color-err)") : n.missing ? "var(--color-err)" : s.color;
          return (
            <g
              key={n.id}
              transform={`translate(${x},${y})`}
              className={n.kind === "internet" || n.kind === "bucket" ? "cursor-pointer" : "cursor-crosshair"}
              opacity={dim ? 0.3 : 1}
              style={{ transition: "opacity 120ms" }}
              onPointerEnter={() => !wire && setHover({ node: n.id })}
              onPointerLeave={() => setHover(null)}
              onPointerDown={(e) => {
                (e.currentTarget.ownerSVGElement as SVGSVGElement).setPointerCapture?.(e.pointerId);
                setHover(null);
                setWire({ from: n.id, at: [x, y], moved: false });
              }}
              onClick={(e) => e.stopPropagation()}
            >
              {focused && <circle r={NODE_R + 6} fill={s.color} opacity={0.35} filter="url(#node-glow)" />}
              <circle
                r={NODE_R}
                className={focused || target ? "fill-hover" : "fill-panel"}
                stroke={ring}
                strokeOpacity={focused || target || n.missing ? 1 : 0.7}
                strokeDasharray={n.missing ? "4 3" : undefined}
                strokeWidth={focused || target ? 2.2 : 1.4}
              />
              {n.kind === "database" && (
                <circle r={NODE_R - 4} fill="none" stroke={ring} strokeOpacity={0.45} strokeWidth={1} />
              )}
              <foreignObject x={-9} y={-9} width={18} height={18} style={{ color: n.missing ? "var(--color-err)" : s.color }}>
                {s.icon({ size: 18 })}
              </foreignObject>
              <text
                x={out[0] - x}
                y={out[1] - y + 4}
                textAnchor={anchor}
                className={cx("font-mono text-[12px]", n.missing ? "fill-err" : focused ? "fill-fg" : "fill-fg-2")}
              >
                {n.label.length > 18 ? `${n.label.slice(0, 17)}…` : n.label}
                {n.missing && " ?"}
              </text>
            </g>
          );
        });

  return (
    <div className="card relative overflow-hidden">
      <div className="flex h-9 items-center gap-3 border-b border-line px-3">
        <span className="label">Graph</span>
        <span className="text-[11.5px] text-fg-4">Drag from one node to another to allow a connection</span>
      </div>
      <svg
        ref={svg}
        className="block h-[min(66vh,680px)] min-h-[380px] w-full select-none bg-base"
        viewBox={`${-half} ${-half} ${half * 2} ${half * 2}`}
        onPointerMove={(e) => {
          if (!wire) return;
          const p = point(e);
          const moved = wire.moved || Math.hypot(p[0] - pos[wire.from][0], p[1] - pos[wire.from][1]) > NODE_R;
          setWire({ ...wire, at: p, over: nodeAt(p)?.id, moved });
        }}
        onPointerUp={() => {
          pressed.current = wire !== null;
          if (wire) {
            if (!wire.moved) {
              // A click: select (or unselect) the node.
              const on = selection && "node" in selection && selection.node === wire.from;
              onSelect(on ? null : { node: wire.from });
            } else if (wire.over && wire.over !== wire.from) {
              const from = byId.get(wire.from);
              const to = byId.get(wire.over);
              if (from && to && canConnect(from, to)) setConnecting({ from, to });
            }
          }
          setWire(null);
        }}
        onPointerLeave={() => setWire(null)}
        onClick={(e) => {
          if (pressed.current) pressed.current = false;
          else if (e.target === svg.current) onSelect(null);
        }}
      >
        <defs>
          {kindOrder.map((k) => (
            <marker key={k} id={`arrow-${k}`} viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6.5" markerHeight="6.5" orient="auto-start-reverse">
              <path d="M0 0 10 5 0 10z" fill={kindStyle[k].color} />
            </marker>
          ))}
          <filter id="node-glow" x="-50%" y="-50%" width="200%" height="200%">
            <feGaussianBlur stdDeviation="5" />
          </filter>
        </defs>

        {/* The ring itself, faintly. */}
        <circle r={radius} fill="none" stroke="var(--color-line)" strokeDasharray="2 5" />

        {edges.filter((e) => !lit(e)).map(edgeLine)}
        {wire?.moved && (
          <path
            d={`M${towards(pos[wire.from], wire.at, NODE_R)[0]},${towards(pos[wire.from], wire.at, NODE_R)[1]} L${wire.at[0]},${wire.at[1]}`}
            stroke="var(--color-fg-3)"
            strokeDasharray="4 3"
            strokeWidth={1.4}
            fill="none"
            pointerEvents="none"
          />
        )}

        {nodeLayer}
        {litEdges.map(edgeLine)}
        {(anyLit ? litEdges : edges).map(edgeLabel)}
      </svg>
      <Legend />
      {connecting && (
        <ConnectDialog
          from={connecting.from}
          to={connecting.to}
          onClose={() => setConnecting(null)}
          onAdd={(line) => {
            onConnect(line);
            setConnecting(null);
          }}
        />
      )}
    </div>
  );
}

function Legend() {
  const item = (color: string, label: string, dashed?: boolean) => (
    <span className="flex items-center gap-1.5">
      <svg width="18" height="6">
        <path d="M0 3h18" stroke={color} strokeWidth={1.5} strokeDasharray={dashed ? "4 3" : undefined} />
      </svg>
      {label}
    </span>
  );
  return (
    <div className="flex flex-wrap items-center gap-x-4 gap-y-1 border-t border-line px-3 py-2 font-mono text-[10.5px] text-fg-3">
      {item(kindStyle.workload.color, "to workloads")}
      {item(kindStyle.database.color, "to databases")}
      {item(kindStyle.internet.color, "to the internet")}
      {item(kindStyle.bucket.color, "to buckets")}
      {item(kindStyle.tailnet.color, "from the tailnet")}
      {item("var(--color-fg-3)", "through *", true)}
    </div>
  );
}

function ConnectDialog({
  from,
  to,
  onClose,
  onAdd,
}: {
  from: GraphNode;
  to: GraphNode;
  onClose: () => void;
  onAdd: (line: string) => void;
}) {
  const [ports, setPorts] = useState(to.kind === "database" ? "5432" : "");
  const [targets, setTargets] = useState("");
  const [access, setAccess] = useState("read");
  const [both, setBoth] = useState(false);
  const peer = to.kind === "workload" || to.kind === "database";
  const line = connectionRule(from, to, { ports, targets, access, both });
  const missing =
    (to.kind === "internet" && !targets.trim()) || (from.kind === "tailnet" && !ports.trim());
  return (
    <Modal
      open
      onClose={onClose}
      title={
        <span className="font-mono">
          {from.label} → {to.label}
        </span>
      }
      footer={
        <>
          <button className="btn-ghost" onClick={onClose}>
            Cancel
          </button>
          <button className="btn-primary" disabled={missing} onClick={() => onAdd(line)}>
            Add rule
          </button>
        </>
      }
    >
      <form
        onSubmit={(e) => {
          e.preventDefault();
          if (!missing) onAdd(line);
        }}
      >
        {peer && (
          <div className="mb-4">
            <label className="label mb-1.5 block">Ports</label>
            <input
              autoFocus
              className="input-mono"
              placeholder={from.kind === "tailnet" ? "443" : "any port"}
              value={ports}
              onChange={(e) => setPorts(e.target.value)}
            />
            <div className="mt-1 text-[12px] text-fg-4">
              Comma-separated; TCP unless written <code className="font-mono">53/udp</code>.
              {from.kind !== "tailnet" && " Empty allows any port."}
            </div>
          </div>
        )}
        {peer && from.kind !== "tailnet" && (
          <label className="mb-4 flex items-center gap-2 text-fg-2">
            <input type="checkbox" checked={both} onChange={(e) => setBoth(e.target.checked)} className="accent-[#3ddc97]" />
            Both ways ({to.label} may connect to {from.label} too)
          </label>
        )}
        {to.kind === "internet" && (
          <div className="mb-4">
            <label className="label mb-1.5 block">Destinations</label>
            <input
              autoFocus
              className="input-mono"
              placeholder="api.stripe.com:443, *.docker.io:443, *:53/udp"
              value={targets}
              onChange={(e) => setTargets(e.target.value)}
            />
            <div className="mt-1 text-[12px] text-fg-4">
              <code className="font-mono">host:port</code>, <code className="font-mono">*.domain:port</code>,{" "}
              <code className="font-mono">cidr:port</code>, or <code className="font-mono">*:port</code> for any public
              address (never the LAN or tailnet).
            </div>
          </div>
        )}
        {to.kind === "bucket" && (
          <div className="mb-4">
            <label className="label mb-1.5 block">Access</label>
            <select className="input" value={access} onChange={(e) => setAccess(e.target.value)}>
              <option value="read">read</option>
              <option value="write">write</option>
              <option value="read-write">read-write</option>
            </select>
          </div>
        )}
        <div className="label mb-1.5">Rule</div>
        <code className="block rounded-[3px] border border-line bg-base px-3 py-2 font-mono text-[12px] text-fg">{line}</code>
      </form>
    </Modal>
  );
}

// ---------------------------------------------------------------------------
// Inspector: what the selection allows, and the lines that say so
// ---------------------------------------------------------------------------

function Inspector({
  text,
  rules,
  graph,
  all,
  selection,
  onSelect,
  onChange,
}: {
  text: string;
  rules: PolicyRule[];
  graph: { nodes: GraphNode[]; edges: GraphEdge[] };
  all: string[];
  selection: Selection;
  onSelect: (s: Selection) => void;
  onChange: (t: string) => void;
}) {
  const label = (id: string) => graph.nodes.find((n) => n.id === id)?.label ?? id;
  const sourceLine = (n: number) => {
    const [a, b] = lineRange(text, n);
    return text.slice(a, b);
  };

  if (!selection) {
    return (
      <div className="mt-3 px-1 text-[12px] text-fg-4">
        Select a connection or a node to see the rules behind it; select a rule in the text to see what it allows.
      </div>
    );
  }

  let title: ReactNode;
  let edges: GraphEdge[];
  if ("edge" in selection) {
    edges = graph.edges.filter((e) => e.key === selection.edge);
    const e = edges[0];
    if (!e) return null;
    title = (
      <>
        {label(e.from)} → {label(e.to)}
      </>
    );
  } else if ("node" in selection) {
    edges = graph.edges.filter((e) => e.from === selection.node || e.to === selection.node);
    title = label(selection.node);
  } else {
    edges = graph.edges.filter((e) => e.lines.includes(selection.line));
    title = `Line ${selection.line}`;
  }
  const lines = [...new Set(edges.flatMap((e) => e.lines))].sort((a, b) => a - b);
  const single = "edge" in selection ? edges[0] : null;

  return (
    <div className="card mt-3">
      <div className="flex h-9 items-center gap-2 border-b border-line px-3">
        <span className="font-mono text-[12px] text-fg">{title}</span>
        {single && <span className="font-mono text-[11px] text-fg-3">{single.labels.join(" · ")}</span>}
        <span className="flex-1" />
        <button className="btn-ghost btn-sm" onClick={() => onSelect(null)}>
          <Icon.Close size={11} />
        </button>
      </div>
      {edges.length === 0 ? (
        <div className="px-3 py-3 text-fg-4">
          {"node" in selection ? "No rule names it: it can't talk to anything, and nothing can reach it." : "No connections."}
        </div>
      ) : (
        <>
          {"line" in selection || "node" in selection ? (
            <div className="flex flex-wrap gap-1.5 border-b border-line px-3 py-2">
              {edges.map((e) => (
                <button
                  key={e.key}
                  className="rounded-[3px] border border-line-strong px-1.5 py-0.5 font-mono text-[11px] text-fg-2 hover:border-fg-4"
                  onClick={() => onSelect({ edge: e.key })}
                >
                  {label(e.from)} → {label(e.to)} <span className="text-fg-4">{e.labels.join(", ")}</span>
                </button>
              ))}
            </div>
          ) : null}
          <div className="divide-y divide-line">
            {lines.map((n) => {
              const rule = rules.find((r) => r.line === n);
              return (
                <RuleRow
                  key={n}
                  line={n}
                  source={sourceLine(n)}
                  onReplace={(next) => onChange(replaceLine(text, n, next))}
                  onRemovePair={
                    single && rule && (pairsOf(rule, all) > 1 || rule.both)
                      ? () => onChange(replaceLine(text, n, withoutPair(rule, single.from, single.to, all)))
                      : undefined
                  }
                  pair={single ? `${label(single.from)} → ${label(single.to)}` : undefined}
                />
              );
            })}
          </div>
        </>
      )}
    </div>
  );
}

/** How many connections a rule allows. */
function pairsOf(r: PolicyRule, all: string[]): number {
  const n = (g: { kind: "all" } | { kind: "names"; names: string[] }) => (g.kind === "all" ? all.length : g.names.length);
  const from = r.from.kind === "tailnet" ? 1 : n(r.from.group);
  const to = r.to.kind === "group" ? n(r.to.group) : 1;
  return from * to;
}

function RuleRow({
  line,
  source,
  onReplace,
  onRemovePair,
  pair,
}: {
  line: number;
  source: string;
  onReplace: (lines: string[]) => void;
  onRemovePair?: () => void;
  pair?: string;
}) {
  const [editing, setEditing] = useState<string | null>(null);
  return (
    <div className="flex min-h-10 items-center gap-3 px-3 py-1.5">
      <span className="w-7 shrink-0 text-right font-mono text-[11px] text-fg-4">{line}</span>
      {editing !== null ? (
        <form
          className="flex flex-1 gap-2"
          onSubmit={(e) => {
            e.preventDefault();
            onReplace([editing]);
            setEditing(null);
          }}
        >
          <input autoFocus className="input-mono h-7" value={editing} onChange={(e) => setEditing(e.target.value)} />
          <button className="btn-secondary btn-sm h-7">Apply</button>
          <button type="button" className="btn-ghost btn-sm h-7" onClick={() => setEditing(null)}>
            Cancel
          </button>
        </form>
      ) : (
        <>
          <code className="min-w-0 flex-1 truncate font-mono text-[12px] text-fg">{source.trim()}</code>
          <button className="btn-ghost btn-sm" onClick={() => setEditing(source.trim())}>
            Edit
          </button>
          {onRemovePair && (
            <button className="btn-ghost btn-sm" title={`Rewrite the rule without ${pair}`} onClick={onRemovePair}>
              Remove only {pair}
            </button>
          )}
          <button className="btn-ghost btn-sm text-err" onClick={() => onReplace([])}>
            Delete rule
          </button>
        </>
      )}
    </div>
  );
}

// ---------------------------------------------------------------------------
// Text editor
// ---------------------------------------------------------------------------

const LINE_H = 20;

/** Colour spans for one line of policy text. */
function highlight(line: string): ReactNode[] {
  const hash = line.indexOf("#");
  const code = hash < 0 ? line : line.slice(0, hash);
  const comment = hash < 0 ? "" : line.slice(hash);
  const out: ReactNode[] = [];
  const re =
    /(<->|->)|\b(internet|tailnet)\b|(bucket:)|(\((?:read-write|read|write)\))|([{}*,])|((?<=[:,\s])\d+(?:\/(?:tcp|udp))?(?=[,\s]|$))/g;
  let last = 0;
  let m: RegExpExecArray | null;
  while ((m = re.exec(code))) {
    if (m.index > last) out.push(code.slice(last, m.index));
    const cls = m[1]
      ? "text-accent"
      : m[2]
        ? m[2] === "internet"
          ? "text-warn"
          : "text-info"
        : m[3] || m[4]
          ? "text-purple"
          : m[5]
            ? "text-fg-3"
            : "text-[#e9c46a]";
    out.push(
      <span key={m.index} className={cls}>
        {m[0]}
      </span>,
    );
    last = m.index + m[0].length;
  }
  if (last < code.length) out.push(code.slice(last));
  if (comment) out.push(<span key="c" className="text-fg-4 italic">{comment}</span>);
  return out;
}

function PolicyEditor({
  text,
  onChange,
  errors,
  highlight: lit,
  onCursorLine,
  focusLine,
  onSave,
}: {
  text: string;
  onChange: (t: string) => void;
  errors: { line: number; message: string }[];
  highlight: Set<number>;
  onCursorLine: (line: number) => void;
  focusLine?: number;
  onSave: () => void;
}) {
  const area = useRef<HTMLTextAreaElement>(null);
  const back = useRef<HTMLDivElement>(null);
  const lines = text.split("\n");
  const errorAt = useMemo(() => {
    const m = new Map<number, string[]>();
    for (const e of errors) m.set(e.line, [...(m.get(e.line) ?? []), e.message]);
    return m;
  }, [errors]);

  // Bring a line selected elsewhere into view (without taking focus).
  useEffect(() => {
    const t = area.current;
    if (!t || !focusLine || document.activeElement === t) return;
    const top = (focusLine - 1) * LINE_H;
    if (top < t.scrollTop || top > t.scrollTop + t.clientHeight - LINE_H * 2) {
      t.scrollTop = Math.max(0, top - t.clientHeight / 3);
    }
  }, [focusLine]);

  const sync = () => {
    if (area.current && back.current) {
      back.current.style.transform = `translate(${-area.current.scrollLeft}px, ${-area.current.scrollTop}px)`;
    }
  };

  return (
    <div>
      <div className="card relative overflow-hidden">
        <div className="flex h-9 items-center gap-3 border-b border-line px-3">
          <span className="label">Text</span>
          <span className="text-[11.5px] text-fg-4">one rule per line · ⌘/Ctrl+S saves</span>
        </div>
        <div className="relative h-[min(62vh,640px)] min-h-[360px] overflow-hidden bg-base">
          {/* What shows: gutter, highlighted lines, coloured text. */}
          <div ref={back} className="pointer-events-none absolute left-0 top-0 min-w-full py-3 font-mono text-[12.5px]" aria-hidden>
            {lines.map((l, i) => {
              const n = i + 1;
              const err = errorAt.get(n);
              return (
                <div
                  key={i}
                  className={cx(
                    "flex whitespace-pre",
                    err ? "bg-err-bg" : lit.has(n) ? "bg-accent-bg" : undefined,
                  )}
                  style={{ height: LINE_H, lineHeight: `${LINE_H}px` }}
                >
                  <span className={cx("w-10 shrink-0 pr-3 text-right text-[11px]", err ? "text-err" : lit.has(n) ? "text-accent" : "text-fg-4")}>
                    {n}
                  </span>
                  <span className="pl-1 text-fg">{highlight(l)}</span>
                  {err && <span className="ml-4 truncate text-[11px] text-err">← {err[0]}</span>}
                </div>
              );
            })}
          </div>
          {/* What is edited: the same text, transparent, over it. */}
          <textarea
            ref={area}
            className="absolute inset-0 block resize-none overflow-auto whitespace-pre bg-transparent py-3 pl-[44px] pr-4 font-mono text-[12.5px] text-transparent caret-fg outline-none selection:bg-[#3ddc9740]"
            style={{ lineHeight: `${LINE_H}px` }}
            spellCheck={false}
            wrap="off"
            value={text}
            placeholder={PLACEHOLDER}
            onScroll={sync}
            onChange={(e) => {
              onChange(e.target.value);
              requestAnimationFrame(sync);
            }}
            onSelect={(e) => onCursorLine(lineAt(text, e.currentTarget.selectionStart))}
            onKeyDown={(e) => {
              if ((e.metaKey || e.ctrlKey) && e.key === "s") {
                e.preventDefault();
                onSave();
              }
            }}
          />
        </div>
      </div>
      {errors.length > 0 && (
        <div className="mt-3 rounded-[3px] border border-err-line bg-err-bg px-3 py-2 font-mono text-[11.5px] text-err">
          {errors.map((e, i) => (
            <div key={i}>
              line {e.line}: {e.message}
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

const PLACEHOLDER = "# Nothing may talk to anything until a rule says so, e.g.\n# api -> db:5432";

function Syntax() {
  const rows: [string, string][] = [
    ["api -> db:5432", "TCP; write 53/udp for UDP; several: 80, 443"],
    ["web -> api", "any port"],
    ["{web, api} <-> {web, api}", "both ways, between all of them"],
    ["api -> internet: api.stripe.com:443", "also *.domain:443, 10.0.0.0/8:22, *:443"],
    ["api -> bucket:uploads (read-write)", "read (default), write, read-write"],
    ["tailnet -> api:443", "reachable from the tailnet"],
    ["* -> metrics:9100", "* is every workload and database"],
  ];
  return (
    <details className="mt-4 text-[12px] text-fg-3">
      <summary className="label cursor-pointer select-none">Syntax</summary>
      <div className="mt-2 grid grid-cols-[auto_1fr] gap-x-4 gap-y-1">
        {rows.map(([code, what]) => (
          <div key={code} className="contents">
            <code className="font-mono text-[11.5px] text-fg-2">{code}</code>
            <span>{what}</span>
          </div>
        ))}
      </div>
    </details>
  );
}

// ---------------------------------------------------------------------------
// Used on a workload's page
// ---------------------------------------------------------------------------

/** The policy's rules that name `name` (or cover it with `*`). */
export function RulesFor({ project, name }: { project: string; name: string }) {
  const policy = usePolicy(project);
  const [parsed, setParsed] = useState<PolicyParse | null>(null);
  useEffect(() => {
    if (!policy.data) return;
    api.post<PolicyParse>(`${proj(project)}/policy/parse`, { source: policy.data.source }).then(setParsed, () => {});
  }, [policy.data, project]);
  if (policy.error) return <ErrorNote error={policy.error} />;
  if (!parsed || !policy.data) return <Loading what="rules" />;
  const lines = policy.data.source.split("\n");
  const names = (g: { kind: "all" } | { kind: "names"; names: string[] }) => g.kind === "all" || g.names.includes(name);
  const mine = parsed.policy.rules.filter(
    (r) =>
      (r.from.kind === "group" && names(r.from.group)) ||
      (r.to.kind === "group" && names(r.to.group)),
  );
  if (!mine.length) {
    return (
      <div className="card px-4 py-3 text-fg-3">
        No rule names <code className="font-mono">{name}</code>: it reaches nothing outside itself, and nothing reaches it.
      </div>
    );
  }
  return (
    <div className="card divide-y divide-line">
      {mine.map((r) => (
        <Link
          key={r.line}
          to={`/p/${encodeURIComponent(project)}/policy?focus=${encodeURIComponent(name)}`}
          className="flex h-10 items-center gap-3 px-4 hover:bg-hover"
        >
          <span className="w-6 text-right font-mono text-[11px] text-fg-4">{r.line}</span>
          <code className="truncate font-mono text-[12px]">{highlight(lines[r.line - 1]?.trim() ?? "")}</code>
        </Link>
      ))}
    </div>
  );
}
