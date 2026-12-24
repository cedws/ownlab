import {
  createContext,
  useContext,
  useEffect,
  useRef,
  useState,
  useSyncExternalStore,
  type ReactNode,
} from "react";
import { useQueryClient } from "@tanstack/react-query";
import { api, readLines } from "./api";
import type { InstanceStats, OwnlabEvent } from "./types";

// ---------------------------------------------------------------------------
// Events: one stream for the whole app. Each event refreshes the queries it
// affects, so every page stays live without polling.
// ---------------------------------------------------------------------------

type Conn = "connecting" | "live" | "down";

interface EventsState {
  events: OwnlabEvent[];
  conn: Conn;
}

const EventsCtx = createContext<EventsState>({ events: [], conn: "connecting" });

const KEEP = 500;

function keysFor(e: OwnlabEvent): unknown[][] {
  const p = e.project;
  const keys: unknown[][] = [["projects"], ["overview"]];
  switch (e.kind) {
    case "instance":
    case "workload":
    case "job":
      keys.push(["workloads", p], ["workload", p], ["runs", p], ["tailscale"], ["databases", p], ["database", p]);
      break;
    case "database":
      keys.push(["databases", p], ["database", p], ["backups", p], ["volumes", p], ["secrets", p], ["trash", p], ["workloads", p]);
      break;
    case "network":
      keys.push(["networks", p]);
      break;
    case "volume":
      keys.push(["volumes", p], ["trash", p], ["workloads", p]);
      break;
    case "bucket":
      keys.push(["buckets", p], ["trash", p]);
      break;
    case "snapshot":
      keys.push(["snapshots", p]);
      break;
    case "secret":
      keys.push(["secrets", p]);
      break;
    default:
      keys.push([e.kind]);
  }
  return keys;
}

export function EventsProvider({ children }: { children: ReactNode }) {
  const qc = useQueryClient();
  const [state, setState] = useState<EventsState>({ events: [], conn: "connecting" });

  useEffect(() => {
    const abort = new AbortController();
    let delay = 1000;
    let first = true;
    // Coalesce invalidations: a burst of events refreshes each query once.
    let pending = new Map<string, unknown[]>();
    let timer: number | undefined;
    const flush = () => {
      timer = undefined;
      for (const k of pending.values()) qc.invalidateQueries({ queryKey: k });
      pending = new Map();
    };

    (async () => {
      while (!abort.signal.aborted) {
        try {
          setState((s) => ({ ...s, conn: "connecting" }));
          // The backlog on reconnect replaces what we had.
          const backlog: OwnlabEvent[] = [];
          let live = false;
          const goLive = window.setTimeout(() => {
            live = true;
            setState(() => ({ events: backlog.slice(-KEEP).reverse(), conn: "live" }));
          }, 300);
          await readLines(
            `/api/v1/events?follow=true&tail=200`,
            (line) => {
              let e: OwnlabEvent;
              try {
                e = JSON.parse(line);
              } catch {
                return;
              }
              if (!live) {
                backlog.push(e);
                return;
              }
              delay = 1000;
              setState((s) => ({ events: [e, ...s.events].slice(0, KEEP), conn: "live" }));
              for (const k of keysFor(e)) pending.set(JSON.stringify(k), k);
              timer ??= window.setTimeout(flush, 150);
            },
            abort.signal,
          );
          window.clearTimeout(goLive);
        } catch {
          /* reconnect below */
        }
        if (abort.signal.aborted) break;
        setState((s) => ({ ...s, conn: "down" }));
        if (!first) qc.invalidateQueries();
        first = false;
        await new Promise((r) => setTimeout(r, delay));
        delay = Math.min(delay * 2, 15000);
      }
    })();
    return () => {
      abort.abort();
      if (timer) window.clearTimeout(timer);
    };
  }, [qc]);

  return <EventsCtx.Provider value={state}>{children}</EventsCtx.Provider>;
}

export const useEvents = () => useContext(EventsCtx);

// ---------------------------------------------------------------------------
// Stats: sampled every two seconds; rates come from consecutive samples.
// ---------------------------------------------------------------------------

export interface Rates {
  /** Percent of one CPU (100 = one full vCPU). */
  cpu: number;
  /** Percent of the instance's vCPUs. */
  cpuOfAlloc: number;
  netRx: number;
  netTx: number;
  diskRead: number;
  diskWrite: number;
}

export interface Sample {
  t: number;
  stats: InstanceStats;
  rates: Rates | null;
}

const HISTORY = 90;
const INTERVAL = 2000;

class StatsStore {
  history = new Map<string, Sample[]>();
  latest: InstanceStats[] = [];
  version = 0;
  error: string | null = null;
  private listeners = new Set<() => void>();
  private timer: number | undefined;
  private users = 0;

  subscribe = (f: () => void) => {
    this.listeners.add(f);
    if (this.users++ === 0) this.start();
    return () => {
      this.listeners.delete(f);
      if (--this.users === 0) this.stop();
    };
  };
  snapshot = () => this.version;

  private start() {
    const tick = async () => {
      try {
        const stats = await api.get<InstanceStats[]>("/stats");
        this.ingest(stats, performance.now());
        this.error = null;
      } catch (e) {
        this.error = String(e);
      }
      this.version++;
      this.listeners.forEach((f) => f());
      this.timer = window.setTimeout(tick, INTERVAL);
    };
    tick();
  }
  private stop() {
    window.clearTimeout(this.timer);
  }

  private ingest(stats: InstanceStats[], t: number) {
    const seen = new Set<string>();
    for (const s of stats) {
      seen.add(s.instance);
      const h = this.history.get(s.instance) ?? [];
      const prev = h[h.length - 1];
      let rates: Rates | null = null;
      if (prev) {
        const dt = (t - prev.t) / 1000;
        const d = (a: number, b: number) => Math.max(0, a - b) / dt;
        const cpu = (d(s.cpu_seconds, prev.stats.cpu_seconds) * 100) || 0;
        rates = {
          cpu,
          cpuOfAlloc: cpu / Math.max(1, s.cpus),
          netRx: d(s.net_rx, prev.stats.net_rx),
          netTx: d(s.net_tx, prev.stats.net_tx),
          diskRead: d(s.disk_read, prev.stats.disk_read),
          diskWrite: d(s.disk_write, prev.stats.disk_write),
        };
      }
      h.push({ t, stats: s, rates });
      if (h.length > HISTORY) h.shift();
      this.history.set(s.instance, h);
    }
    for (const k of this.history.keys()) if (!seen.has(k)) this.history.delete(k);
    this.latest = stats;
  }
}

const statsStore = new StatsStore();

/** Live stats; re-renders on every sample. */
export function useStats() {
  useSyncExternalStore(statsStore.subscribe, statsStore.snapshot);
  return statsStore;
}

export function latestRates(store: StatsStore, instance: string): Sample | undefined {
  const h = store.history.get(instance);
  return h?.[h.length - 1];
}

/** Re-render every `ms` (for ages). */
export function useNow(ms = 1000) {
  const [now, setNow] = useState(Date.now());
  useEffect(() => {
    const t = window.setInterval(() => setNow(Date.now()), ms);
    return () => window.clearInterval(t);
  }, [ms]);
  return now;
}

/** The previous value of `v`. */
export function usePrevious<T>(v: T): T | undefined {
  const r = useRef<T | undefined>(undefined);
  useEffect(() => {
    r.current = v;
  });
  return r.current;
}
