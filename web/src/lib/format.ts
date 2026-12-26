import { prefs } from "./prefs";

const UNITS = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];

export function bytes(n: number | null | undefined, digits = 1): string {
  if (n == null || !isFinite(n)) return "—";
  let i = 0;
  let v = n;
  while (v >= 1024 && i < UNITS.length - 1) {
    v /= 1024;
    i++;
  }
  return `${i === 0 ? v.toFixed(0) : v.toFixed(digits)} ${UNITS[i]}`;
}

export function rate(n: number | null | undefined): string {
  if (n == null || !isFinite(n)) return "—";
  return `${bytes(n)}/s`;
}

/** "5s", "3m", "2h", "4d" since `iso`. */
export function age(iso: string | null | undefined, now = Date.now()): string {
  if (!iso) return "—";
  const s = Math.max(0, Math.floor((now - Date.parse(iso)) / 1000));
  if (s < 60) return `${s}s`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m}m`;
  const h = Math.floor(m / 60);
  if (h < 48) return `${h}h${m % 60 ? ` ${m % 60}m` : ""}`;
  return `${Math.floor(h / 24)}d`;
}

export function until(iso: string | null | undefined, now = Date.now()): string {
  if (!iso) return "—";
  const s = Math.floor((Date.parse(iso) - now) / 1000);
  if (s <= 0) return "now";
  return `in ${age(new Date(now - s * 1000).toISOString(), now)}`;
}

export function time(iso: string | null | undefined): string {
  if (!iso) return "—";
  const d = new Date(iso);
  return d.toLocaleTimeString(undefined, { hour12: prefs().clock === "12" });
}

export function dateTime(iso: string | null | undefined): string {
  if (!iso) return "—";
  const d = new Date(iso);
  return `${d.toLocaleDateString(undefined, { year: "numeric", month: "short", day: "2-digit" })} ${d.toLocaleTimeString(undefined, { hour12: prefs().clock === "12" })}`;
}

export function pct(n: number): string {
  if (!isFinite(n)) return "—";
  return `${n < 10 ? n.toFixed(1) : n.toFixed(0)}%`;
}

/** Parse "512MiB", "1.0 GiB", "2G" into bytes. */
export function parseSize(s: string): number | null {
  const m = /^\s*([\d.]+)\s*([KMGTP]?i?B?)?\s*$/i.exec(s);
  if (!m) return null;
  const n = parseFloat(m[1]);
  const u = (m[2] || "B").toUpperCase().replace("IB", "").replace("B", "");
  const pow = { "": 0, K: 1, M: 2, G: 3, T: 4, P: 5 }[u];
  return pow == null ? null : n * 1024 ** pow;
}

/** Why `s` isn't a valid resource name (the daemon's `Name` rules), or undefined. */
export function nameError(s: string): string | undefined {
  if (!s) return undefined;
  if (s.length > 63) return "at most 63 characters";
  if (!/^[a-z]/.test(s)) return "must start with a lowercase letter";
  if (!/^[a-z0-9-]*$/.test(s)) return "only lowercase letters, digits and -";
  if (s.endsWith("-")) return "must not end with -";
  return undefined;
}
