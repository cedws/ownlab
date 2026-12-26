// How this browser shows the console. Kept in localStorage, not by the daemon.

import { useSyncExternalStore } from "react";

export interface Prefs {
  theme: "dark" | "light" | "system";
  clock: "24" | "12";
  /** Text size of terminals and logs, in px. */
  termSize: "11" | "12.5" | "14" | "16";
}

const VALUES: { [K in keyof Prefs]: readonly Prefs[K][] } = {
  theme: ["dark", "light", "system"],
  clock: ["24", "12"],
  termSize: ["12.5", "11", "14", "16"],
};
const KEYS: Record<keyof Prefs, string> = {
  theme: "ownlab.theme", // also read by public/theme.js
  clock: "ownlab.clock",
  termSize: "ownlab.term-size",
};

/** What is stored, or the first of the values. */
function load<K extends keyof Prefs>(k: K): Prefs[K] {
  const v = localStorage.getItem(KEYS[k]);
  return VALUES[k].find((x) => x === v) ?? VALUES[k][0];
}
const loadAll = (): Prefs => ({ theme: load("theme"), clock: load("clock"), termSize: load("termSize") });

let current = loadAll();
const listeners = new Set<() => void>();
const osLight = window.matchMedia("(prefers-color-scheme: light)");

/** The theme in effect, with "system" resolved. */
export function activeTheme(): "dark" | "light" {
  if (current.theme !== "system") return current.theme;
  return osLight.matches ? "light" : "dark";
}

function changed() {
  document.documentElement.dataset.theme = activeTheme();
  listeners.forEach((f) => f());
}

export const prefs = () => current;

export function setPref<K extends keyof Prefs>(k: K, v: Prefs[K]) {
  localStorage.setItem(KEYS[k], v);
  current = { ...current, [k]: v };
  changed();
}

/** Call `f` when a preference, or the system's theme, changes. */
export function onPrefs(f: () => void): () => void {
  listeners.add(f);
  return () => void listeners.delete(f);
}

export const usePrefs = () => useSyncExternalStore(onPrefs, prefs);

osLight.addEventListener("change", changed);
// Changed in another tab.
window.addEventListener("storage", (e) => {
  if (e.key !== null && !Object.values(KEYS).includes(e.key)) return;
  current = loadAll();
  changed();
});
