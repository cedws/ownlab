import { useEffect, useState } from "react";
import { readLines } from "../lib/api";
import { dateTime, time } from "../lib/format";
import type { LogLevel, LogRecord } from "../lib/types";
import { Icon } from "../ui/icons";
import { Badge, Page, PageHeader, Ticks, cx } from "../ui/kit";

const KEEP = 2000;
const LEVELS: LogLevel[] = ["error", "warn", "info", "debug", "trace"];
const TONE: Record<LogLevel, string> = {
  error: "text-err",
  warn: "text-warn",
  info: "text-fg-3",
  debug: "text-fg-4",
  trace: "text-fg-4",
};

type Row = LogRecord & { id: number };

/** ownlab's own log, newest first, while the page is open. */
function useSystemLog() {
  const [rows, setRows] = useState<Row[]>([]);
  const [conn, setConn] = useState<"connecting" | "live" | "down">("connecting");
  useEffect(() => {
    const abort = new AbortController();
    (async () => {
      let id = 0;
      while (!abort.signal.aborted) {
        // Drawn together: the past comes in one burst. What it has replaces
        // what was there before the connection was lost.
        let fresh = true;
        let batch: Row[] = [];
        let timer: number | undefined;
        const flush = () => {
          timer = undefined;
          const [add, replace] = [batch.reverse(), fresh];
          batch = [];
          fresh = false;
          setConn("live");
          setRows((old) => (replace ? add : [...add, ...old]).slice(0, KEEP));
        };
        timer = window.setTimeout(flush, 300);
        try {
          await readLines(
            `/api/v1/system-log?follow=true&tail=${KEEP}`,
            (line) => {
              try {
                batch.push({ ...JSON.parse(line), id: id++ });
              } catch {
                return;
              }
              timer ??= window.setTimeout(flush, 100);
            },
            abort.signal,
          );
        } catch {
          /* connect again below */
        }
        window.clearTimeout(timer);
        if (abort.signal.aborted) return;
        setConn("down");
        await new Promise((r) => setTimeout(r, 2000));
      }
    })();
    return () => abort.abort();
  }, []);
  return { rows, conn };
}

const fieldText = (r: LogRecord) =>
  Object.entries(r.fields ?? {})
    .map(([k, v]) => `${k}=${v}`)
    .join(" ");

export function SystemLogPage() {
  const { rows, conn } = useSystemLog();
  const [filter, setFilter] = useState("");
  const [least, setLeast] = useState<LogLevel>("trace");
  const [open, setOpen] = useState<number | null>(null);
  const wanted = filter.toLowerCase();
  const list = rows.filter(
    (r) =>
      LEVELS.indexOf(r.level) <= LEVELS.indexOf(least) &&
      (!wanted || `${r.target} ${r.message} ${fieldText(r)}`.toLowerCase().includes(wanted)),
  );
  return (
    <>
      <PageHeader
        icon={<Icon.Log size={18} />}
        kicker="Host"
        title={
          <span className="flex items-center gap-3">
            System log
            <Badge tone={conn === "live" ? "green" : conn === "down" ? "red" : "yellow"} dot={conn === "live" ? "pulse" : true}>
              {conn}
            </Badge>
          </span>
        }
        actions={
          <div className="flex items-center gap-2">
            <select className="input w-40" aria-label="Level" value={least} onChange={(e) => setLeast(e.target.value as LogLevel)}>
              <option value="trace">All levels</option>
              <option value="info">Info and worse</option>
              <option value="warn">Warnings and errors</option>
              <option value="error">Errors</option>
            </select>
            <div className="relative">
              <Icon.Search size={13} className="absolute left-2.5 top-1/2 -translate-y-1/2 text-fg-4" />
              <input className="input w-64 pl-8" placeholder="Filter" value={filter} onChange={(e) => setFilter(e.target.value)} />
            </div>
          </div>
        }
      />
      <Page>
        <div className="card overflow-hidden">
          <table className="table table-fixed">
            <thead>
              <tr>
                <th className="w-28">Time</th>
                <th className="w-20">Level</th>
                <th className="w-48">Part</th>
                <th>Message</th>
              </tr>
            </thead>
            <tbody className="font-mono text-[12px]">
              {list.map((r) => (
                <tr key={r.id} className="cursor-pointer align-top" onClick={() => setOpen(open === r.id ? null : r.id)}>
                  <td className="text-fg-3" title={dateTime(r.time)}>
                    {time(r.time)}
                  </td>
                  <td className={TONE[r.level]}>{r.level}</td>
                  <td className="truncate text-fg-4" title={r.target}>
                    {r.target.replace(/^ownlab_/, "")}
                  </td>
                  <td className={cx(open === r.id ? "whitespace-pre-wrap break-words" : "truncate")}>
                    <Ticks text={r.message} /> <span className="text-fg-4">{fieldText(r)}</span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          {list.length === 0 && (
            <div className="px-4 py-8 text-center text-fg-4">{rows.length ? "Nothing matches." : "Nothing was logged yet."}</div>
          )}
        </div>
      </Page>
    </>
  );
}
