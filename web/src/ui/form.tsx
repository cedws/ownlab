// Pieces of forms that edit a spec the daemon has.

import { useState, type ReactNode } from "react";
import { Icon } from "./icons";
import { Field, cx } from "./kit";

/** One line of a list being edited: its columns, as text. */
export type Row = Record<string, string>;

export interface Column {
  key: string;
  placeholder?: string;
  options?: { value: string; label: string }[];
  /** Tailwind width; columns without one share the rest. */
  width?: string;
  /** Values that may have several lines. */
  multiline?: boolean;
}

/** A list edited in place: a line per item, with a button to add one. */
export function Rows({
  label,
  hint,
  columns,
  rows,
  onChange,
  add,
  fresh = {},
}: {
  label: string;
  hint?: ReactNode;
  columns: Column[] | ((row: Row) => Column[]);
  rows: Row[];
  onChange: (rows: Row[]) => void;
  add: string;
  /** What a new line starts with. */
  fresh?: Row;
}) {
  const set = (i: number, key: string, value: string) =>
    onChange(rows.map((r, j) => (j === i ? { ...r, [key]: value } : r)));
  return (
    <Field label={label} hint={hint}>
      {() => (
        <div className="space-y-1.5">
          {rows.map((row, i) => (
            <div key={i} className="flex items-start gap-1.5">
              {(typeof columns === "function" ? columns(row) : columns).map((c) => {
                const props = {
                  "aria-label": `${label} ${i + 1}: ${c.key}`,
                  className: cx("input-mono", c.width ? `${c.width} shrink-0` : "min-w-0 flex-1"),
                  value: row[c.key] ?? "",
                  onChange: (e: { target: { value: string } }) => set(i, c.key, e.target.value),
                };
                if (c.options) {
                  const known = c.options.some((o) => o.value === props.value);
                  return (
                    <select key={c.key} {...props}>
                      {!known && <option value={props.value}>{props.value || c.placeholder || "choose…"}</option>}
                      {c.options.map((o) => (
                        <option key={o.value} value={o.value}>
                          {o.label}
                        </option>
                      ))}
                    </select>
                  );
                }
                if (c.multiline) {
                  return (
                    <textarea
                      key={c.key}
                      {...props}
                      rows={Math.min(6, props.value.split("\n").length)}
                      className={cx(props.className, "h-auto resize-y py-1.5")}
                      placeholder={c.placeholder}
                    />
                  );
                }
                return <input key={c.key} {...props} placeholder={c.placeholder} />;
              })}
              <button
                type="button"
                className="btn-ghost btn-sm shrink-0"
                aria-label={`Remove ${label.toLowerCase()} ${i + 1}`}
                onClick={() => onChange(rows.filter((_, j) => j !== i))}
              >
                <Icon.Close size={11} />
              </button>
            </div>
          ))}
          <button type="button" className="btn-ghost btn-sm" onClick={() => onChange([...rows, { ...fresh }])}>
            <Icon.Plus size={11} /> {add}
          </button>
        </div>
      )}
    </Field>
  );
}

export function Check({ label, checked, onChange }: { label: ReactNode; checked: boolean; onChange: (b: boolean) => void }) {
  return (
    <label className="mb-4 flex items-center gap-2 text-fg-2">
      <input type="checkbox" checked={checked} onChange={(e) => onChange(e.target.checked)} className="accent-[#3ddc97]" />
      {label}
    </label>
  );
}

/** A part of a long form; `open` at first when it has something to show. */
export function Group({ title, open: first, children }: { title: string; open?: boolean; children: ReactNode }) {
  const [open] = useState(first);
  return (
    <details open={open} className="group border-t border-line">
      <summary className="label flex h-10 cursor-pointer list-none items-center gap-2 hover:text-fg">
        <Icon.ChevronDown size={12} className="-rotate-90 transition-transform group-open:rotate-0" />
        {title}
      </summary>
      <div className="pb-1 pt-1">{children}</div>
    </details>
  );
}
