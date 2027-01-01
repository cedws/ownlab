// A small hand-drawn 16px icon set (1.25px strokes).

import type { SVGProps } from "react";

type P = SVGProps<SVGSVGElement> & { size?: number };

function I({ size = 16, children, ...p }: P & { children: React.ReactNode }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 16 16"
      fill="none"
      stroke="currentColor"
      strokeWidth={1.25}
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden
      {...p}
    >
      {children}
    </svg>
  );
}

export const Icon = {
  Overview: (p: P) => (
    <I {...p}>
      <rect x="2" y="2" width="5" height="5" rx="1" />
      <rect x="9" y="2" width="5" height="5" rx="1" />
      <rect x="2" y="9" width="5" height="5" rx="1" />
      <rect x="9" y="9" width="5" height="5" rx="1" />
    </I>
  ),
  Container: (p: P) => (
    <I {...p}>
      <path d="M8 1.75 13.5 4.75v6.5L8 14.25l-5.5-3v-6.5z" />
      <path d="M2.5 4.75 8 7.75l5.5-3M8 7.75v6.5" />
    </I>
  ),
  Vm: (p: P) => (
    <I {...p}>
      <rect x="2" y="2.5" width="12" height="8.5" rx="1" />
      <path d="M5.5 13.5h5M8 11v2.5" />
    </I>
  ),
  Job: (p: P) => (
    <I {...p}>
      <circle cx="8" cy="8" r="5.75" />
      <path d="M8 4.75V8l2.25 1.5" />
    </I>
  ),
  Network: (p: P) => (
    <I {...p}>
      <circle cx="8" cy="3.25" r="1.5" />
      <circle cx="3.25" cy="12.5" r="1.5" />
      <circle cx="12.75" cy="12.5" r="1.5" />
      <path d="M7.25 4.6 4 11.1M8.75 4.6l3.25 6.5M4.75 12.5h6.5" />
    </I>
  ),
  Volume: (p: P) => (
    <I {...p}>
      <ellipse cx="8" cy="3.75" rx="5.25" ry="1.75" />
      <path d="M2.75 3.75v8.5c0 .97 2.35 1.75 5.25 1.75s5.25-.78 5.25-1.75v-8.5" />
      <path d="M2.75 8c0 .97 2.35 1.75 5.25 1.75S13.25 8.97 13.25 8" />
    </I>
  ),
  Database: (p: P) => (
    <I {...p}>
      <ellipse cx="8" cy="3.5" rx="5" ry="1.75" />
      <path d="M3 3.5v9c0 .97 2.24 1.75 5 1.75s5-.78 5-1.75v-9" />
      <path d="M3 6.5c0 .97 2.24 1.75 5 1.75s5-.78 5-1.75" />
      <path d="M3 9.5c0 .97 2.24 1.75 5 1.75s5-.78 5-1.75" />
    </I>
  ),
  Download: (p: P) => (
    <I {...p}>
      <path d="M8 2.5v8M4.75 7.5 8 10.75l3.25-3.25M3 13.5h10" />
    </I>
  ),
  Bucket: (p: P) => (
    <I {...p}>
      <path d="M2.5 4.5h11l-1.25 9h-8.5z" />
      <path d="M2.5 4.5c0-1.1 2.46-2 5.5-2s5.5.9 5.5 2" />
    </I>
  ),
  Secret: (p: P) => (
    <I {...p}>
      <rect x="3" y="7" width="10" height="7" rx="1" />
      <path d="M5.25 7V5a2.75 2.75 0 0 1 5.5 0v2" />
    </I>
  ),
  Trash: (p: P) => (
    <I {...p}>
      <path d="M2.75 4.25h10.5M6.25 4.25V2.75h3.5v1.5M4.25 4.25l.6 9h6.3l.6-9" />
    </I>
  ),
  Registry: (p: P) => (
    <I {...p}>
      <rect x="2" y="2" width="12" height="3.5" rx=".75" />
      <rect x="2" y="6.25" width="12" height="3.5" rx=".75" />
      <rect x="2" y="10.5" width="12" height="3.5" rx=".75" />
      <path d="M4.25 3.75h.01M4.25 8h.01M4.25 12.25h.01" strokeWidth={2} />
    </I>
  ),
  Tailnet: (p: P) => (
    <I {...p}>
      {[3, 8, 13].flatMap((x) =>
        [3, 8, 13].map((y) => (
          <circle
            key={`${x}${y}`}
            cx={x}
            cy={y}
            r="1.25"
            fill={y === 8 || (x === 8 && y === 13) ? "currentColor" : "none"}
          />
        )),
      )}
    </I>
  ),
  Globe: (p: P) => (
    <I {...p}>
      <circle cx="8" cy="8" r="5.75" />
      <path d="M2.25 8h11.5M8 2.25c1.6 1.6 2.4 3.5 2.4 5.75S9.6 12.15 8 13.75C6.4 12.15 5.6 10.25 5.6 8S6.4 3.85 8 2.25" />
    </I>
  ),
  Events: (p: P) => (
    <I {...p}>
      <path d="M1.75 8h2.5l1.75-4.5 3.5 9 1.75-4.5h2.5" />
    </I>
  ),
  Log: (p: P) => (
    <I {...p}>
      <rect x="2.25" y="2.25" width="11.5" height="11.5" rx="1" />
      <path d="M5 5.5h6M5 8h6M5 10.5h3.5" />
    </I>
  ),
  Settings: (p: P) => (
    <I {...p}>
      <path d="M2.5 4.5h6M11.5 4.5h2M2.5 11.5h2M7.5 11.5h6" />
      <circle cx="10" cy="4.5" r="1.5" />
      <circle cx="6" cy="11.5" r="1.5" />
    </I>
  ),
  Apply: (p: P) => (
    <I {...p}>
      <path d="M4.5 2.5h5l3 3v8h-8z" />
      <path d="M9.5 2.5v3h3M6.5 9.5l1.25 1.25L10 8.25" />
    </I>
  ),
  Plus: (p: P) => (
    <I {...p}>
      <path d="M8 3v10M3 8h10" />
    </I>
  ),
  Play: (p: P) => (
    <I {...p}>
      <path d="M5 3.5v9l7-4.5z" />
    </I>
  ),
  Stop: (p: P) => (
    <I {...p}>
      <rect x="4" y="4" width="8" height="8" rx="1" />
    </I>
  ),
  Restart: (p: P) => (
    <I {...p}>
      <path d="M13 8a5 5 0 1 1-1.46-3.54M13 2.75v2.5h-2.5" />
    </I>
  ),
  Terminal: (p: P) => (
    <I {...p}>
      <rect x="1.75" y="2.5" width="12.5" height="11" rx="1" />
      <path d="m4.5 6 2 2-2 2M8.5 10.5h3" />
    </I>
  ),
  Logs: (p: P) => (
    <I {...p}>
      <path d="M3 4h10M3 7h10M3 10h7M3 13h5" />
    </I>
  ),
  Copy: (p: P) => (
    <I {...p}>
      <rect x="5.25" y="5.25" width="8" height="8" rx="1" />
      <path d="M10.75 5.25V3.5a.75.75 0 0 0-.75-.75H3.5a.75.75 0 0 0-.75.75V10c0 .41.34.75.75.75h1.75" />
    </I>
  ),
  Check: (p: P) => (
    <I {...p}>
      <path d="m3.5 8.5 3 3 6-7" />
    </I>
  ),
  Close: (p: P) => (
    <I {...p}>
      <path d="m4 4 8 8M12 4l-8 8" />
    </I>
  ),
  Chevron: (p: P) => (
    <I {...p}>
      <path d="m6 4 4 4-4 4" />
    </I>
  ),
  ChevronDown: (p: P) => (
    <I {...p}>
      <path d="m4 6 4 4 4-4" />
    </I>
  ),
  More: (p: P) => (
    <I {...p}>
      <circle cx="3.5" cy="8" r=".5" fill="currentColor" />
      <circle cx="8" cy="8" r=".5" fill="currentColor" />
      <circle cx="12.5" cy="8" r=".5" fill="currentColor" />
    </I>
  ),
  Key: (p: P) => (
    <I {...p}>
      <circle cx="5.5" cy="10.5" r="3" />
      <path d="m7.6 8.4 5.65-5.65M11 5l1.75 1.75M9.5 6.5l1.25 1.25" />
    </I>
  ),
  Search: (p: P) => (
    <I {...p}>
      <circle cx="7" cy="7" r="4.25" />
      <path d="m10.25 10.25 3.25 3.25" />
    </I>
  ),
  Warning: (p: P) => (
    <I {...p}>
      <path d="M8 2.25 14.25 13.5H1.75z" />
      <path d="M8 6.5v3M8 11.5h.01" />
    </I>
  ),
  External: (p: P) => (
    <I {...p}>
      <path d="M9.5 2.5h4v4M13.5 2.5 8 8M11.5 9.5v3.25a.75.75 0 0 1-.75.75H3.25a.75.75 0 0 1-.75-.75V5.25c0-.41.34-.75.75-.75H6.5" />
    </I>
  ),
  Logo: (p: P) => (
    <svg width={p.size ?? 18} height={p.size ?? 18} viewBox="0 0 18 18" aria-hidden {...p}>
      <rect x="1" y="1" width="7" height="7" rx="1.25" fill="var(--color-accent)" />
      <rect x="10" y="1" width="7" height="7" rx="1.25" fill="var(--color-accent)" opacity=".45" />
      <rect x="1" y="10" width="7" height="7" rx="1.25" fill="var(--color-accent)" opacity=".45" />
      <rect x="10" y="10" width="7" height="7" rx="1.25" fill="var(--color-accent)" opacity=".18" />
    </svg>
  ),
};
