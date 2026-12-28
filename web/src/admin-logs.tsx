import { useDomain } from './admin-shell';
import { textLabel } from './ui';
import { useState } from 'react';
import { api, date } from './api';
import { ActionForm, Empty, Field, Loading, Notice, useLoad } from './ui';
interface Policy {
  category: string;
  enabled: boolean;
  min_level: number;
  retention_days: number;
}
interface Settings {
  max_rows: number;
  max_bytes: number;
  categories: Policy[];
}
interface Entry {
  id: number;
  category: string;
  level: number;
  message: string;
  fields: Record<string, unknown>;
  created_at: string;
}
const levels: Record<number, string> = {
  10: textLabel('Debug'),
  20: textLabel('Info'),
  30: textLabel('Warning'),
  40: textLabel('Error'),
};
export function AdminLogs({ notify }: { notify: (message: string, error?: boolean) => void }) {
  const [epoch, setEpoch] = useState(0);
  const domain = useDomain();
  const [category, setCategory] = useState('');
  const [before, setBefore] = useState<number>();
  const [settings, setSettings] = useState(false);
  const logs = useLoad(
    () =>
      api<Entry[]>(
        `/api/admin/logs?${new URLSearchParams({ domain, ...(category ? { category } : {}), ...(before ? { before: String(before) } : {}) })}`,
      ),
    [category, before, epoch],
  );
  const policy = useLoad(() => api<Settings>('/api/admin/logs/settings'), [epoch]);
  return (
    <>
      <div className="section-heading">
        <div>
          <h1>Logs</h1>
          <p>
            Operational events and administrative changes, with bounded storage and automatic
            retention.
          </p>
        </div>
        <div className="form-actions">
          <button
            className="button"
            onClick={() => {
              setBefore(undefined);
              setEpoch((v) => v + 1);
            }}
          >
            Refresh logs
          </button>
          <button className="button" onClick={() => setSettings((v) => !v)}>
            Log settings
          </button>
        </div>
      </div>
      {settings && policy.data && (
        <LogSettings
          initial={policy.data}
          saved={() => {
            notify('Log settings saved.');
            setEpoch((v) => v + 1);
            setSettings(false);
          }}
        />
      )}
      {(logs.error || policy.error) && <Notice error>{logs.error || policy.error}</Notice>}
      <Field label="Log category">
        <select
          value={category}
          onChange={(event) => {
            setCategory(event.target.value);
            setBefore(undefined);
          }}
        >
          <option value="">All categories</option>
          {policy.data?.categories.map((p) => (
            <option key={p.category} value={p.category}>
              {p.category}
            </option>
          ))}
        </select>
      </Field>
      {logs.loading ? (
        <Loading />
      ) : (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Time</th>
                <th>Category</th>
                <th>Level</th>
                <th>Event</th>
              </tr>
            </thead>
            <tbody>
              {logs.data?.map((e) => (
                <tr key={e.id}>
                  <td>{date(e.created_at)}</td>
                  <td>{e.category}</td>
                  <td>{levels[e.level]}</td>
                  <td>
                    <strong>{e.message}</strong>
                    {Object.keys(e.fields).length > 0 && (
                      <pre className="log-context">{JSON.stringify(e.fields)}</pre>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          {!logs.data?.length && <Empty icon="archive" title="No retained events" />}
        </div>
      )}
      {logs.data?.length === 200 && (
        <button className="button" onClick={() => setBefore(logs.data!.at(-1)!.id)}>
          Older events
        </button>
      )}
      <p className="hint">
        Passwords, API tokens, mail bodies and raw protocol traffic are excluded. The oldest events
        are removed when their category expires or the overall limits are reached.
      </p>
    </>
  );
}
function LogSettings({ initial, saved }: { initial: Settings; saved: () => void }) {
  const [categories, setCategories] = useState(initial.categories);
  const update = (index: number, change: Partial<Policy>) =>
    setCategories((values) => values.map((p, i) => (i === index ? { ...p, ...change } : p)));
  return (
    <section className="card">
      <h2>Log settings</h2>
      <ActionForm
        action={async (form) => {
          await api('/api/admin/logs/settings', 'PUT', {
            max_rows: Number(form.get('rows')),
            max_bytes: Number(form.get('mib')) * 1024 * 1024,
            categories,
          });
        }}
        done={saved}
        submit="Save log settings"
      >
        <div className="form-grid">
          <Field label="Maximum retained events">
            <input
              type="number"
              name="rows"
              min={100}
              max={100000}
              defaultValue={initial.max_rows}
              required
            />
          </Field>
          <Field label="Maximum event data (MiB)">
            <input
              type="number"
              name="mib"
              min={1}
              max={256}
              defaultValue={initial.max_bytes / 1024 / 1024}
              required
            />
          </Field>
        </div>
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Category</th>
                <th>Capture</th>
                <th>Minimum level</th>
                <th>Retention (days)</th>
              </tr>
            </thead>
            <tbody>
              {categories.map((p, i) => (
                <tr key={p.category}>
                  <td>{p.category}</td>
                  <td>
                    <input
                      aria-label={`Capture ${p.category}`}
                      type="checkbox"
                      checked={p.enabled}
                      onChange={(e) => update(i, { enabled: e.target.checked })}
                    />
                  </td>
                  <td>
                    <select
                      aria-label={`Minimum level for ${p.category}`}
                      value={p.min_level}
                      onChange={(e) => update(i, { min_level: Number(e.target.value) })}
                    >
                      {Object.entries(levels).map(([v, label]) => (
                        <option key={v} value={v}>
                          {label}
                        </option>
                      ))}
                    </select>
                  </td>
                  <td>
                    <input
                      aria-label={`Retention days for ${p.category}`}
                      type="number"
                      min={1}
                      max={365}
                      value={p.retention_days}
                      onChange={(e) => update(i, { retention_days: Number(e.target.value) })}
                      required
                    />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <p className="hint">
          These limits apply to the panel’s PostgreSQL log store. Database indexes, WAL and
          operating-system journals have separate storage overhead. Disabling a category stops new
          events; retained events expire normally.
        </p>
      </ActionForm>
    </section>
  );
}
