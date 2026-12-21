import { textLabel } from './ui';
import type { ReactNode } from 'react';
import { useEffect, useState } from 'react';
import { api, date } from './api';
import { Field, Empty, Loading, Notice, useLoad } from './ui';
export type Notify = (message: string, error?: boolean) => void;
export type Row = Record<string, string | number | null>;
export const root = '/api/admin/';
export function usePanel<T>(path: string, notify: Notify, interval = 0) {
  const [epoch, update] = useState(0);
  const refresh = () => update((v) => v + 1);
  useEffect(() => {
    if (!interval) return;
    const timer = setInterval(() => {
      if (!document.hidden) refresh();
    }, interval);
    return () => clearInterval(timer);
  }, [interval]);
  const result = useLoad(() => api<T>(root + path), [epoch, path], [path]);
  async function act(action: () => Promise<unknown>, message: string = textLabel('Saved.')) {
    try {
      await action();
      refresh();
      if (message) notify(message);
    } catch (e) {
      notify(e instanceof Error ? e.message : 'Operation failed.', true);
    }
  }
  return { ...result, act, refresh };
}
export function Pending({ error }: { error: string }) {
  return error ? <Notice error>{error}</Notice> : <Loading />;
}
export function Table<T extends object>({
  rows,
  labels,
  actions,
  empty = textLabel('No entries'),
}: {
  rows: T[];
  labels: Record<string, string>;
  actions?: (row: T) => ReactNode;
  empty?: string;
}) {
  if (!rows.length) return <p className="muted">{empty}</p>;
  function display(row: T, k: string) {
    const v = (row as Record<string, unknown>)[k];
    if (v === null || v === undefined || v === '') return '—';
    if (
      typeof v === 'string' &&
      /^\d{4}-\d\d-\d\dT\d\d:/.test(v) &&
      !Number.isNaN(Date.parse(v)) &&
      /(time|_at|after|end|start|latest|expires|next|hour)$/.test(k)
    )
      return date(v);
    return Array.isArray(v) ? v.join(', ') : String(v);
  }
  return (
    <div className="table-wrap ops-table">
      <table>
        <thead>
          <tr>
            {Object.entries(labels).map(([k, label]) => (
              <th key={k}>{label}</th>
            ))}
            {actions && <th>Actions</th>}
          </tr>
        </thead>
        <tbody>
          {rows.map((row, i) => (
            <tr key={i}>
              {Object.keys(labels).map((k) => (
                <td key={k} data-heading={labels[k]}>
                  {display(row, k)}
                </td>
              ))}
              {actions && (
                <td>
                  <div className="inline-actions">{actions(row)}</div>
                </td>
              )}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
export function Title({ children, action }: { children: ReactNode; action?: ReactNode }) {
  return (
    <div className="section-heading">
      <h1>{children}</h1>
      {action}
    </div>
  );
}
export function Check({ name, label, on = false }: { name: string; label: string; on?: boolean }) {
  return (
    <label className="checkbox">
      <input type="checkbox" name={name} defaultChecked={on} />
      {label}
    </label>
  );
}
export function NumberField({
  name,
  label,
  value,
  min = 0,
  max,
  step = 1,
}: {
  name: string;
  label: string;
  value: number;
  min?: number;
  max?: number;
  step?: number | string;
}) {
  return (
    <Field label={label}>
      <input
        type="number"
        step={step}
        required
        min={min}
        max={max}
        name={name}
        defaultValue={value}
      />
    </Field>
  );
}
export function Password({ name, label }: { name: string; label: string }) {
  return (
    <Field label={label}>
      <input type="password" autoComplete="new-password" name={name} placeholder="Unchanged" />
    </Field>
  );
}
export const secret = (f: FormData, k: string) => String(f.get(k) || '');
export function Fields({
  names,
  source,
}: {
  names: Record<string, string>;
  source: Record<string, string | number | undefined>;
}) {
  return (
    <div className="pair">
      {Object.entries(names).map(([k, label]) => (
        <Field label={label} key={k}>
          <input name={k} defaultValue={source[k] ?? ''} />
        </Field>
      ))}
    </div>
  );
}
