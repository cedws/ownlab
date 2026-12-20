// The project policy as the console edits it.
//
// The text is the source of truth. The daemon parses it
// (`POST .../policy/parse`), and the graph is drawn from what it returns.
// Graph edits never regenerate the whole text: they append, replace, or
// delete single lines, so comments and layout survive.

import { api, proj } from "./api";
import type { PolicyGroup, PolicyRule, PolicyTarget, PolicyView } from "./types";

export const INTERNET = "internet";
export const TAILNET = "tailnet";
export const bucketId = (name: string) => `bucket:${name}`;

export type NodeKind = "workload" | "database" | "bucket" | "internet" | "tailnet";

export interface GraphNode {
  id: string;
  kind: NodeKind;
  label: string;
  /** Named by a rule but not in the project. */
  missing?: boolean;
}

/** A connection between two nodes, and the rules that allow it. */
export interface GraphEdge {
  key: string;
  from: string;
  to: string;
  /** What it allows: ports, destinations, or bucket access. */
  labels: string[];
  lines: number[];
  /** Some rule covers it through `*`. */
  wildcard: boolean;
}

/** "5432/tcp" → "5432"; UDP keeps its suffix. */
export const shortPort = (p: string) => p.replace(/\/tcp$/, "");

export function groupText(g: PolicyGroup): string {
  if (g.kind === "all") return "*";
  return g.names.length === 1 ? g.names[0] : `{${g.names.join(", ")}}`;
}

/** The canonical text of a rule (as the daemon prints it). */
export function ruleText(r: Omit<PolicyRule, "line">): string {
  const from = r.from.kind === "tailnet" ? TAILNET : groupText(r.from.group);
  const arrow = r.both ? " <-> " : " -> ";
  return from + arrow + targetText(r.to);
}

export function targetText(t: PolicyTarget): string {
  switch (t.kind) {
    case "group":
      return groupText(t.group) + (t.ports.length ? `:${t.ports.map(shortPort).join(", ")}` : "");
    case "internet":
      return `${INTERNET}: ${t.targets.map(shortPort).join(", ")}`;
    case "bucket":
      return `bucket:${t.bucket}${t.access === "read" ? "" : ` (${t.access})`}`;
  }
}

// ---------------------------------------------------------------------------
// Line edits
// ---------------------------------------------------------------------------

/** Append a line, keeping the text's final newline. */
export function appendLine(text: string, line: string): string {
  const base = text === "" || text.endsWith("\n") ? text : `${text}\n`;
  return `${base}${line}\n`;
}

/** Replace line `n` (from 1) with `lines` (none deletes it). */
export function replaceLine(text: string, n: number, lines: string[]): string {
  const all = text.split("\n");
  all.splice(n - 1, 1, ...lines);
  return all.join("\n");
}

/** Where line `n` starts and ends in `text`. */
export function lineRange(text: string, n: number): [number, number] {
  let start = 0;
  for (let i = 1; i < n; i++) {
    const nl = text.indexOf("\n", start);
    if (nl < 0) return [text.length, text.length];
    start = nl + 1;
  }
  const end = text.indexOf("\n", start);
  return [start, end < 0 ? text.length : end];
}

/** The line number at character offset `pos`. */
export const lineAt = (text: string, pos: number) => text.slice(0, pos).split("\n").length;

/**
 * The lines that replace `rule` so it no longer allows `from` → `to`, and
 * everything else it allowed still is. `all` is every workload and
 * database, for rules written with `*`.
 */
export function withoutPair(rule: PolicyRule, from: string, to: string, all: string[]): string[] {
  const names = (g: PolicyGroup) => (g.kind === "all" ? all : g.names);
  const at = (id: string) => (id.startsWith("bucket:") ? id.slice(7) : id);
  const keep = (xs: string[], x: string) => xs.filter((y) => y !== x);
  const group = (xs: string[]): PolicyGroup => ({ kind: "names", names: xs });

  if (rule.from.kind === "tailnet") {
    if (rule.to.kind !== "group") return [];
    const rest = keep(names(rule.to.group), at(to));
    return rest.length ? [ruleText({ ...rule, to: { ...rule.to, group: group(rest) } })] : [];
  }
  const sources = names(rule.from.group);
  if (rule.to.kind !== "group") {
    // Internet or bucket: drop the source.
    const rest = keep(sources, from);
    return rest.length ? [ruleText({ ...rule, from: { kind: "group", group: group(rest) } })] : [];
  }
  const targets = names(rule.to.group);
  // Every allowed pair, minus this one (both ways for `<->`), as few
  // lines as possible: one per source.
  const pairs: [string, string][] = [];
  for (const a of sources)
    for (const b of targets) {
      pairs.push([a, b]);
      if (rule.both) pairs.push([b, a]);
    }
  const left = pairs.filter(([a, b]) => !(a === from && b === to));
  const bySource = new Map<string, Set<string>>();
  for (const [a, b] of left) {
    if (!bySource.has(a)) bySource.set(a, new Set());
    bySource.get(a)!.add(b);
  }
  // Sources with the same targets share a line.
  const lines = new Map<string, string[]>();
  for (const [a, bs] of bySource) {
    const k = [...bs].sort().join(",");
    lines.set(k, [...(lines.get(k) ?? []), a]);
  }
  return [...lines].map(([k, as]) =>
    ruleText({
      from: { kind: "group", group: group(as) },
      to: { kind: "group", group: group(k.split(",")), ports: rule.to.kind === "group" ? rule.to.ports : [] },
      both: false,
    }),
  );
}

// ---------------------------------------------------------------------------
// Graph
// ---------------------------------------------------------------------------

/** Nodes and edges for a parsed policy. */
export function graphOf(
  rules: PolicyRule[],
  project: { workloads: string[]; databases: string[]; buckets: string[] },
): { nodes: GraphNode[]; edges: GraphEdge[] } {
  const nodes = new Map<string, GraphNode>();
  nodes.set(TAILNET, { id: TAILNET, kind: "tailnet", label: "tailnet" });
  for (const w of project.workloads) nodes.set(w, { id: w, kind: "workload", label: w });
  for (const d of project.databases) nodes.set(d, { id: d, kind: "database", label: d });
  for (const b of project.buckets) nodes.set(bucketId(b), { id: bucketId(b), kind: "bucket", label: b });
  nodes.set(INTERNET, { id: INTERNET, kind: "internet", label: "internet" });
  const all = [...project.workloads, ...project.databases];

  const ensure = (id: string, kind: NodeKind, label: string) => {
    if (!nodes.has(id)) nodes.set(id, { id, kind, label, missing: true });
  };
  const members = (g: PolicyGroup) => {
    if (g.kind === "all") return all;
    for (const n of g.names) ensure(n, "workload", n);
    return g.names;
  };

  const edges = new Map<string, GraphEdge>();
  const add = (from: string, to: string, label: string, line: number, wildcard: boolean) => {
    const key = `${from}→${to}`;
    const e = edges.get(key) ?? { key, from, to, labels: [], lines: [], wildcard: false };
    if (!e.labels.includes(label)) e.labels.push(label);
    if (!e.lines.includes(line)) e.lines.push(line);
    e.wildcard ||= wildcard;
    edges.set(key, e);
  };

  for (const r of rules) {
    const fromAll = r.from.kind === "group" && r.from.group.kind === "all";
    const sources = r.from.kind === "tailnet" ? [TAILNET] : members(r.from.group);
    switch (r.to.kind) {
      case "group": {
        const wildcard = fromAll || r.to.group.kind === "all";
        const label = r.to.ports.length ? r.to.ports.map(shortPort).join(", ") : "any port";
        for (const b of members(r.to.group))
          for (const a of sources) {
            if (a === b) continue;
            add(a, b, label, r.line, wildcard);
            if (r.both) add(b, a, label, r.line, wildcard);
          }
        break;
      }
      case "internet":
        for (const a of sources) for (const t of r.to.targets) add(a, INTERNET, shortPort(t), r.line, fromAll);
        break;
      case "bucket": {
        const id = bucketId(r.to.bucket);
        ensure(id, "bucket", r.to.bucket);
        for (const a of sources) add(a, id, r.to.access, r.line, fromAll);
        break;
      }
    }
  }
  return { nodes: [...nodes.values()], edges: [...edges.values()] };
}

/** What a new connection from `from` to `to` may be, if anything. */
export function canConnect(from: GraphNode, to: GraphNode): boolean {
  if (from.id === to.id) return false;
  if (from.kind === "internet" || from.kind === "bucket" || to.kind === "tailnet") return false;
  if (from.kind === "tailnet") return to.kind === "workload" || to.kind === "database";
  return true;
}

/** The rule for a new connection, from what the user entered. */
export function connectionRule(
  from: GraphNode,
  to: GraphNode,
  detail: { ports?: string; targets?: string; access?: string; both?: boolean },
): string {
  const list = (s = "") =>
    s
      .split(/[,\s]+/)
      .map((x) => x.trim())
      .filter(Boolean);
  const src = from.kind === "tailnet" ? TAILNET : from.id;
  if (to.kind === "internet") return `${src} -> ${INTERNET}: ${list(detail.targets).join(", ")}`;
  if (to.kind === "bucket")
    return `${src} -> bucket:${to.label}${detail.access && detail.access !== "read" ? ` (${detail.access})` : ""}`;
  const ports = list(detail.ports);
  return `${src} ${detail.both ? "<->" : "->"} ${to.id}${ports.length ? `:${ports.join(", ")}` : ""}`;
}

// ---------------------------------------------------------------------------
// Used outside the policy page
// ---------------------------------------------------------------------------

/** Append rules to the project's policy (e.g. a new workload's egress). */
export async function addRules(project: string, rules: string[]): Promise<void> {
  if (!rules.length) return;
  const v = await api.get<PolicyView>(`${proj(project)}/policy`);
  let source = v.source;
  for (const r of rules) source = appendLine(source, r);
  await api.put(`${proj(project)}/policy`, { source });
}
