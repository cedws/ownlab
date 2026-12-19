import { QueryClient } from "@tanstack/react-query";

export class ApiError extends Error {
  status: number;
  problems: string[];
  constructor(status: number, message: string, problems: string[] = []) {
    super(message);
    this.status = status;
    this.problems = problems;
  }
}

/** Called when a request finds the session gone. */
let onUnauthorized: () => void = () => {};
export function setUnauthorizedHandler(f: () => void) {
  onUnauthorized = f;
}

async function errorOf(r: Response): Promise<ApiError> {
  let message = `${r.status} ${r.statusText}`;
  let problems: string[] = [];
  try {
    const body = await r.json();
    if (body?.error) message = body.error;
    if (Array.isArray(body?.problems)) problems = body.problems;
  } catch {
    /* not JSON */
  }
  return new ApiError(r.status, message, problems);
}

export async function request<T>(
  method: string,
  path: string,
  body?: unknown,
  opts: { raw?: boolean; text?: boolean } = {},
): Promise<T> {
  const init: RequestInit = { method, credentials: "same-origin", headers: {} };
  if (body !== undefined) {
    if (typeof body === "string") {
      init.body = body;
      (init.headers as Record<string, string>)["content-type"] = "text/plain";
    } else {
      init.body = JSON.stringify(body);
      (init.headers as Record<string, string>)["content-type"] = "application/json";
    }
  }
  const r = await fetch(path, init);
  if (r.status === 401 && path.startsWith("/api/")) onUnauthorized();
  if (!r.ok) throw await errorOf(r);
  if (opts.raw) return r as unknown as T;
  if (opts.text) return (await r.text()) as unknown as T;
  const t = await r.text();
  return (t ? JSON.parse(t) : undefined) as T;
}

export const api = {
  get: <T>(p: string) => request<T>("GET", `/api/v1${p}`),
  text: (p: string) => request<string>("GET", `/api/v1${p}`, undefined, { text: true }),
  post: <T>(p: string, body?: unknown) => request<T>("POST", `/api/v1${p}`, body ?? {}),
  put: <T>(p: string, body?: unknown) => request<T>("PUT", `/api/v1${p}`, body ?? {}),
  patch: <T>(p: string, body?: unknown) => request<T>("PATCH", `/api/v1${p}`, body ?? {}),
  del: <T>(p: string) => request<T>("DELETE", `/api/v1${p}`),
};

export const proj = (project: string) => `/projects/${encodeURIComponent(project)}`;
export const wl = (project: string, name: string) =>
  `${proj(project)}/workloads/${encodeURIComponent(name)}`;

export const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      staleTime: 5_000,
      refetchOnWindowFocus: true,
      retry: (n, e) => !(e instanceof ApiError && e.status < 500) && n < 2,
    },
  },
});

/**
 * Read a streaming response line by line until it ends or `signal` aborts.
 */
export async function readLines(
  path: string,
  onLine: (line: string) => void,
  signal: AbortSignal,
): Promise<void> {
  const r = await fetch(path, { credentials: "same-origin", signal });
  if (r.status === 401) onUnauthorized();
  if (!r.ok || !r.body) throw await errorOf(r);
  const reader = r.body.pipeThrough(new TextDecoderStream()).getReader();
  let buf = "";
  for (;;) {
    const { value, done } = await reader.read();
    if (done) break;
    buf += value;
    let i;
    while ((i = buf.indexOf("\n")) >= 0) {
      const line = buf.slice(0, i);
      buf = buf.slice(i + 1);
      if (line.trim()) onLine(line);
    }
  }
}

/** Stream raw bytes of a response (logs) until it ends or `signal` aborts. */
export async function readBytes(
  path: string,
  onChunk: (b: Uint8Array) => void,
  signal: AbortSignal,
): Promise<Response> {
  const r = await fetch(path, { credentials: "same-origin", signal });
  if (r.status === 401) onUnauthorized();
  if (!r.ok || !r.body) throw await errorOf(r);
  const reader = r.body.getReader();
  for (;;) {
    const { value, done } = await reader.read();
    if (done) break;
    if (value) onChunk(value);
  }
  return r;
}

export function wsUrl(path: string): string {
  const scheme = location.protocol === "https:" ? "wss:" : "ws:";
  return `${scheme}//${location.host}${path}`;
}
