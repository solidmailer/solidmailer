import { useDomain } from './admin-shell';
import { textLabel } from './ui';
import { useState } from 'react';
import { api, bytes, date } from './api';
import { ActionForm, Field, Icon, Notice, text, useLoad } from './ui';
import {
  Check,
  NumberField,
  Password,
  Pending,
  Table,
  Title,
  root,
  secret,
  usePanel,
} from './admin-tools';
import type { Notify, Row } from './admin-tools';
interface MonitorData {
  cpu: number | null;
  memory: number;
  memory_used: number;
  disk: number;
  disk_free: number;
  storage_warning_percent: number;
  volumes: { path: string; total: number; free: number; warning: boolean; available: boolean }[];
  database: number;
  rspamd: boolean | null;
  clamav: boolean | null;
  details: {
    postgres: string;
    connections: number;
    cleanup: { count: number; bytes: number };
    pending: number;
    failed: number;
    quarantine: number;
    analyzed: string | null;
    heartbeat: string | null;
    heartbeat_ok: boolean | null;
  };
  services: { service: string; port: number | null }[];
}
interface Stats {
  hours: ({ hour: string } & Record<
    'incoming' | 'outgoing' | 'spam' | 'deferred' | 'rejected' | 'failed',
    number
  >)[];
  destinations: Row[];
  queue: { pending: number; held: number; due: number; oldest?: string };
}
const channels = ['incoming', 'outgoing', 'rejected', 'deferred', 'spam', 'failed'] as const;
function health(ok: boolean | null) {
  return ok === null ? textLabel('Off') : ok ? textLabel('Ready') : textLabel('Unavailable');
}
export function Monitoring({ notify, compact = false }: { notify: Notify; compact?: boolean }) {
  const monitor = usePanel<MonitorData>('monitor', notify, compact ? 30000 : 8000);
  const stats = usePanel<Stats>(
    'traffic/stats?domain=' + encodeURIComponent(useDomain()),
    notify,
    30000,
  );
  const m = monitor.data,
    s = stats.data;
  if (!m || !s) return <Pending error={monitor.error || stats.error} />;
  return (
    <>
      {!compact && <Title>Monitoring</Title>}
      {(monitor.error || stats.error) && <Notice error>{monitor.error || stats.error}</Notice>}
      <section className="card">
        <div className="card-heading">
          <h2>Server health</h2>
          {compact && <a href="#admin/monitor">Monitoring</a>}
        </div>
        <div className="gauges">
          {[
            ['CPU', m.cpu === null ? '—' : m.cpu.toFixed(1) + '%', m.cpu],
            [
              textLabel('Memory'),
              bytes(m.memory_used) + ' / ' + bytes(m.memory),
              (100 * m.memory_used) / m.memory,
            ],
            [textLabel('Disk'), bytes(m.disk_free) + ' free', 100 - (100 * m.disk_free) / m.disk],
          ].map(([label, display, percent]) => (
            <div key={label}>
              <span>{label}</span> <strong>{display}</strong>
              <meter value={Number(percent) || 0} min="0" max="100" high={90} optimum={20} />
            </div>
          ))}
          <div>
            <span>Database</span>
            <strong>{bytes(m.database)}</strong>
            <small>{m.details.connections} connections</small>
          </div>
        </div>
        {!compact && (
          <>
            <div className="tabline">
              <strong>PostgreSQL {m.details.postgres}</strong>
              <button
                className="text-button"
                onClick={() =>
                  void monitor.act(
                    () => api(root + 'analyze', 'POST'),
                    'Database statistics updated.',
                  )
                }
              >
                Analyze database
              </button>
              {m.details.analyzed && <small>{date(m.details.analyzed)}</small>}
            </div>
            <div className="tabline">
              <span>Rspamd · {health(m.rspamd)}</span>
              <span>ClamAV · {health(m.clamav)}</span>
              <span>
                Heartbeat · {health(m.details.heartbeat_ok)}{' '}
                {m.details.heartbeat && date(m.details.heartbeat)}
              </span>
            </div>
            <details open={m.volumes.some((v) => v.warning)}>
              <summary>Storage · {m.storage_warning_percent}% warning</summary>
              <small>
                Pending cleanup · {m.details.cleanup.count} messages ·{' '}
                {bytes(m.details.cleanup.bytes)}
              </small>
              {m.volumes.map((v) => (
                <div key={v.path} className="device">
                  <code>{v.path}</code>
                  <span className={v.warning ? 'danger-text' : ''}>
                    {v.available ? (
                      <>
                        {bytes(v.free)} free / {bytes(v.total)}
                      </>
                    ) : (
                      textLabel('Unavailable')
                    )}
                  </span>
                </div>
              ))}
            </details>
            <details>
              <summary>Listeners &amp; metrics</summary>
              <div className="inline-actions">
                {m.services.map((r) => (
                  <span className="pill" key={r.service}>
                    {r.service} · {r.port ?? textLabel('Off')}
                  </span>
                ))}
              </div>
              <p className="hint">Health /readyz · Prometheus /metrics (loopback only)</p>
            </details>
          </>
        )}
      </section>
      <section className="card">
        <div className="card-heading">
          <h2>Mail traffic · 24h</h2>
          <a href="#admin/tracking">Track mail</a>
        </div>
        <div className="traffic">
          {channels.map((k) => {
            const peak = Math.max(1, ...s.hours.map((h) => h[k]));
            return (
              <div key={k} className={'series ' + k}>
                <span>{k}</span>
                <strong>{s.hours.reduce((sum, h) => sum + h[k], 0)}</strong>
                <div>
                  {s.hours.map((h) => (
                    <i
                      key={h.hour}
                      title={date(h.hour) + ' · ' + h[k]}
                      style={{ height: Math.max(3, (100 * h[k]) / peak) + '%' }}
                    />
                  ))}
                </div>
              </div>
            );
          })}
        </div>
        <div className="tabline">
          <a href="#admin/queue">Queue · {s.queue.pending}</a>
          <span>{s.queue.due} due</span>
          <span>{s.queue.held} held</span>
          {s.queue.oldest && <small>Oldest {date(s.queue.oldest)}</small>}
        </div>
      </section>
      {!compact && <Reputation rows={s.destinations} />}
    </>
  );
}
export function Reputation({ rows }: { rows: Row[] }) {
  return (
    <section className="card">
      <h2>Outbound reputation · 7 days</h2>
      <Table
        rows={rows}
        labels={{
          domain: 'Destination',
          delivered: 'Delivered',
          deferred: 'Deferred',
          failed: 'Failed',
        }}
      />
    </section>
  );
}
interface Center {
  settings: { provider: string; categories: string[]; email: boolean; heartbeat: boolean };
  items: {
    id: number;
    title: string;
    body: string;
    external_status: string;
    created_at: string;
    seen_at: string | null;
  }[];
}
export function Notifications({ notify, badge = false }: { notify: Notify; badge?: boolean }) {
  const panel = usePanel<Center>('notifications', notify, 30000);
  const data = panel.data;
  if (badge)
    return (
      <a href="#admin/notifications" className="button">
        <Icon name="inbox" size={16} />
        Notifications {data?.items.filter((n) => !n.seen_at).length || ''}
      </a>
    );
  if (!data) return <Pending error={panel.error} />;
  const s = data.settings;
  return (
    <>
      <Title
        action={
          <button
            className="button"
            onClick={() =>
              void panel.act(() => api(root + 'notifications/seen', 'POST'), 'Marked as read.')
            }
          >
            Mark all read
          </button>
        }
      >
        Notifications
      </Title>
      <section className="card">
        <details>
          <summary>Delivery settings</summary>
          <ActionForm
            key={JSON.stringify(s)}
            action={async (f) => {
              await api(root + 'notifications', 'PUT', {
                provider: text(f, 'provider'),
                categories: f.getAll('topic'),
                email: f.has('email'),
                heartbeat: f.has('heartbeat'),
                endpoint: secret(f, 'endpoint'),
                heartbeat_url: secret(f, 'url'),
              });
              panel.refresh();
              notify('Notification settings saved.');
            }}
          >
            <div className="inline-actions">
              {['storage', 'backup', 'certificates', 'delivery', 'services', 'updates'].map((v) => (
                <label key={v} className="checkbox">
                  <input
                    name="topic"
                    value={v}
                    defaultChecked={s.categories.includes(v)}
                    type="checkbox"
                  />
                  {v}
                </label>
              ))}
            </div>
            <Check name="email" label="Email server contact" on={s.email} />
            <div className="pair">
              <Field label="External provider">
                <select name="provider" defaultValue={s.provider}>
                  <option value="off">Off</option>
                  <option value="ntfy">ntfy</option>
                  <option value="slack">Slack</option>
                  <option value="discord">Discord</option>
                  <option value="webhook">JSON webhook</option>
                </select>
              </Field>
              <Password name="endpoint" label="HTTPS endpoint" />
            </div>
            <Check name="heartbeat" label="External health monitoring" on={s.heartbeat} />
            <Password name="url" label="Heartbeat URL" />
          </ActionForm>
        </details>
      </section>
      <section className="card">
        {!data.items.length && <p>No notifications</p>}
        {data.items.map((n) => (
          <details key={n.id}>
            <summary>
              {!n.seen_at && '● '}
              {n.title} · {date(n.created_at)}
            </summary>
            <p>{n.body}</p>
            <small>{n.external_status}</small>
          </details>
        ))}
      </section>
    </>
  );
}
interface EventRow {
  id: number;
  trace_id: string;
  message_ref: string;
  detail: string;
}
export function History({ notify, audit = false }: { notify: Notify; audit?: boolean }) {
  const domain = useDomain();
  const [query, apply] = useState('');
  const [before, paginate] = useState<number[]>([]);
  const [trace, inspect] = useState('');
  const panel = usePanel<EventRow[]>(
    (audit ? 'audit' : 'tracking') +
      '?domain=' +
      encodeURIComponent(domain) +
      '&' +
      (trace ? 'trace=' + trace : query) +
      (before.length ? '&before=' + before.at(-1) : ''),
    notify,
  );
  const rows = panel.data;
  return (
    <>
      <Title
        action={
          <button className="icon-button" aria-label="Refresh" onClick={panel.refresh}>
            <Icon name="refresh" />
          </button>
        }
      >
        {audit ? 'Audit history' : 'Message tracking'}
      </Title>
      <section className="card">
        <form
          className="inline-actions"
          onSubmit={(e) => {
            e.preventDefault();
            const f = new FormData(e.currentTarget),
              params = new URLSearchParams();
            for (const [k, v] of f.entries()) {
              if (v)
                params.set(
                  k,
                  k === 'start' || k === 'end'
                    ? new Date(String(v)).toISOString()
                    : String(v).trim(),
                );
            }
            apply(params.toString());
            inspect('');
            paginate([]);
          }}
        >
          <input
            name="query"
            type="search"
            aria-label="Search"
            placeholder={audit ? 'Action, target or actor' : 'Address or trace ID'}
          />
          {!audit && (
            <>
              <input name="sender" aria-label="Sender" placeholder="Sender" />
              <input name="recipient" aria-label="Recipient" placeholder="Recipient" />
              <input name="message_id" aria-label="Message ID" placeholder="Message ID" />
            </>
          )}
          <Field label="Since">
            <input name="start" type="datetime-local" />
          </Field>
          <Field label="Until">
            <input name="end" type="datetime-local" />
          </Field>
          <button className="button primary">Search</button>
        </form>
      </section>
      <section className="card">
        {trace && (
          <button
            className="text-button"
            onClick={() => {
              inspect('');
              paginate([]);
            }}
          >
            Back to search
          </button>
        )}
        {rows ? (
          <Table
            rows={rows}
            labels={
              audit
                ? { created_at: 'Time', actor: 'Actor', action: 'Action', target: 'Target' }
                : {
                    happened_at: 'Time',
                    sender: 'Sender',
                    recipient: 'Recipient',
                    status: 'Status',
                    ...(trace ? { detail: 'Details', message_ref: 'Message ID' } : {}),
                  }
            }
            actions={
              audit || trace
                ? undefined
                : (r) => (
                    <button
                      className="text-button"
                      onClick={() => {
                        inspect(r.trace_id);
                        paginate([]);
                      }}
                    >
                      History
                    </button>
                  )
            }
          />
        ) : (
          <Pending error={panel.error} />
        )}
        <div className="inline-actions">
          {!!before.length && (
            <button className="button" onClick={() => paginate(before.slice(0, -1))}>
              Previous
            </button>
          )}
          {rows?.length === 100 && (
            <button className="button" onClick={() => paginate([...before, rows.at(-1)!.id])}>
              Next
            </button>
          )}
        </div>
      </section>
    </>
  );
}
interface Policy {
  retry_minutes: number;
  max_retry_minutes: number;
  expire_hours: number;
  recovery_days: number;
  tracking_days: number;
  reserve_mib: number;
  storage_warning_percent: number;
}
interface Limits {
  target: string;
  hourly: number;
  daily: number;
  hour_used: number;
  day_used: number;
}
export function TrafficConfig({ notify }: { notify: Notify }) {
  const panel = usePanel<{ policy: Policy; limits: Limits[] }>('traffic', notify);
  const [edit, pick] = useState<Limits>();
  if (!panel.data) return <Pending error={panel.error} />;
  const p = panel.data.policy;
  return (
    <>
      <section className="card">
        <h2>Sending limits</h2>
        <ActionForm
          key={edit?.target || ''}
          submit="Save limit"
          action={async (f) => {
            await api(root + 'traffic/limits', 'PUT', {
              target: text(f, 'target'),
              hourly: Number(f.get('hourly')),
              daily: Number(f.get('daily')),
            });
            panel.refresh();
            pick(undefined);
            notify('Limit saved.');
          }}
        >
          <div className="form-grid">
            <Field label="Mailbox or domain">
              <input name="target" required placeholder="example.com" defaultValue={edit?.target} />
            </Field>
            <div className="pair">
              <NumberField name="hourly" label="Hourly" value={edit?.hourly ?? 0} />
              <NumberField name="daily" label="Daily" value={edit?.daily ?? 0} />
            </div>
          </div>
          <small>Zero removes a limit. Counters reset on UTC boundaries.</small>
        </ActionForm>
        {!!panel.data.limits.length && (
          <Table
            rows={panel.data.limits}
            labels={{
              target: 'Mailbox or domain',
              hour_used: 'This hour',
              hourly: 'Limit',
              day_used: 'Today',
              daily: 'Limit',
            }}
            actions={(r) => (
              <button className="text-button" onClick={() => pick(r)}>
                Edit
              </button>
            )}
          />
        )}
      </section>
      <section className="card">
        <h2>Delivery &amp; storage</h2>
        <ActionForm
          action={async (f) => {
            await api(
              root + 'traffic',
              'PUT',
              Object.fromEntries(
                Object.keys(p)
                  .filter((k) => k !== 'singleton')
                  .map((k) => [k, Number(f.get(k))]),
              ),
            );
            panel.refresh();
            notify('Policy updated.');
          }}
        >
          <div className="pair">
            <NumberField
              name="retry_minutes"
              label="Initial retry (minutes)"
              value={p.retry_minutes}
              min={1}
              max={1440}
            />
            <NumberField
              name="max_retry_minutes"
              label="Longest retry (minutes)"
              value={p.max_retry_minutes}
              min={1}
              max={1440}
            />
            <NumberField
              name="expire_hours"
              label="Queue lifetime (hours)"
              value={p.expire_hours}
              min={1}
              max={720}
            />
            <NumberField
              name="recovery_days"
              label="Failed mail recovery (days)"
              value={p.recovery_days}
              min={1}
              max={90}
            />
            <NumberField
              name="tracking_days"
              label="Tracking retention (days)"
              value={p.tracking_days}
              min={1}
              max={365}
            />
            <NumberField
              name="storage_warning_percent"
              label="Storage warning (% used)"
              value={p.storage_warning_percent}
              min={1}
              max={100}
            />
            <NumberField name="reserve_mib" label="Disk reserve (MiB)" value={p.reserve_mib} />
          </div>
        </ActionForm>
      </section>
    </>
  );
}
