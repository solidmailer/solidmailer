import { useState } from 'react';
import { api, bytes, date } from './api';
import { ActionForm, Field, Loading, Modal, Notice, text, useLoad } from './ui';

type Notify = (message: string, error?: boolean) => void;
type Settings = { trash_days: number; junk_days: number; recover_days: number; limit_mib: number };
type Deleted = {
  id: string;
  email: string;
  subject: string;
  sender: string;
  deleted_at: string;
  received_at: string;
  expires_at: string;
  size: number;
};

export function Recovery({ notify }: { notify: Notify }) {
  const [epoch, refresh] = useState(0);
  const [search, find] = useState('');
  const [edit, show] = useState(false);
  const [restore, select] = useState<Deleted>();
  const policy = useLoad(() => api<Settings>('/api/admin/retention'), [epoch]);
  const list = useLoad(
    () => api<Deleted[]>('/api/admin/recovery/messages?q=' + encodeURIComponent(search)),
    [search, epoch],
  );
  function done(message: string) {
    notify(message);
    show(false);
    select(undefined);
    refresh(epoch + 1);
  }
  return (
    <>
      <div className="section-heading">
        <h1>Recovery</h1>
        <button className="button" onClick={() => show(true)}>
          Retention settings
        </button>
      </div>
      {policy.error && <Notice error>{policy.error}</Notice>}
      <section className="card">
        <form
          className="operation-row"
          onSubmit={(e) => {
            e.preventDefault();
            find(text(new FormData(e.currentTarget), 'q'));
            refresh(epoch + 1);
          }}
        >
          <input
            aria-label="Search deleted messages"
            name="q"
            maxLength={500}
            placeholder="Mailbox, sender or subject"
            type="search"
          />
          <button className="button">Search</button>
        </form>
        {list.error ? (
          <Notice error>{list.error}</Notice>
        ) : list.loading ? (
          <Loading />
        ) : !list.data?.length ? (
          <p>No recoverable messages.</p>
        ) : (
          list.data.map((m) => (
            <div className="operation-row" key={m.id}>
              <div>
                <strong>{m.subject || 'No subject'}</strong>
                <p>
                  {m.email} · {m.sender} · {bytes(m.size)}
                </p>
                <small>
                  Deleted {date(m.deleted_at)} · Expires {date(m.expires_at)}
                </small>
              </div>
              <button className="button" onClick={() => select(m)}>
                Restore
              </button>
            </div>
          ))
        )}
        {list.data?.length === 100 && (
          <p>Showing the latest 100 matches. Narrow the search for older mail.</p>
        )}
      </section>
      {restore && (
        <Modal title="Restore to Inbox" close={() => select(undefined)}>
          <p>
            {restore.subject} · {date(restore.received_at)}
          </p>
          <strong>{restore.email}</strong>
          <ActionForm
            submit="Restore message"
            action={async () => {
              await api('/api/admin/recovery/messages/' + restore.id + '/restore', 'POST');
            }}
            done={() => done('Message restored.')}
          >
            {null}
          </ActionForm>
        </Modal>
      )}
      {edit && policy.data && (
        <Modal title="Retention settings" close={() => show(false)}>
          <ActionForm
            action={async (d) => {
              const next = Object.fromEntries(
                ['trash_days', 'junk_days', 'recover_days', 'limit_mib'].map((k) => [
                  k,
                  Number(text(d, k)),
                ]),
              );
              if (
                !confirm(
                  'Apply these limits to all mailboxes? Shorter periods or smaller budgets can remove older messages permanently.',
                )
              )
                return;
              await api('/api/admin/retention', 'PUT', next);
              done('Retention updated.');
            }}
          >
            <p>
              Zero disables expiry for a folder. A zero recovery period or budget disables recovery.
            </p>
            <Field label="Trash · days">
              <input
                type="number"
                min="0"
                max="3650"
                required
                name="trash_days"
                defaultValue={policy.data.trash_days}
              />
            </Field>
            <Field label="Junk · days">
              <input
                type="number"
                min="0"
                max="3650"
                required
                name="junk_days"
                defaultValue={policy.data.junk_days}
              />
            </Field>
            <Field label="Recovery · days">
              <input
                type="number"
                min="0"
                max="365"
                required
                name="recover_days"
                defaultValue={policy.data.recover_days}
              />
            </Field>
            <Field label="Recovery per mailbox · MiB">
              <input
                type="number"
                min="0"
                max="1048576"
                required
                name="limit_mib"
                defaultValue={policy.data.limit_mib}
              />
            </Field>
          </ActionForm>
        </Modal>
      )}
    </>
  );
}

type Relay = { host: string; port: number; username?: string; implicit_tls: boolean };
type Route = { domain: string; transactional: boolean; relays: Relay[] };
type Destination = {
  domain: string;
  per_minute: number;
  delivered: number;
  failed: number;
  deferred: number;
  warning: boolean;
  paused_until?: string;
};
export function Routing({ notify }: { notify: Notify }) {
  const [epoch, refresh] = useState(0);
  const [edit, route] = useState<Route>();
  const [limit, pace] = useState<{ domain: string; per_minute: number }>();
  const [count, resize] = useState(1);
  const url = '/api/admin/routing';
  const rules = useLoad(() => api<{ routes: Route[]; destinations: Destination[] }>(url), [epoch]);
  async function save(rule: unknown) {
    await api(url, 'PUT', rule);
    notify('Delivery rules updated.');
    route(undefined);
    pace(undefined);
    refresh(epoch + 1);
  }
  return (
    <>
      <div className="section-heading">
        <h1>Routing</h1>
      </div>
      {rules.error && <Notice error>{rules.error}</Notice>}
      <section className="card">
        <div className="card-heading">
          <h2>Sender domains</h2>
          <button
            className="button"
            onClick={() => {
              route({ domain: '', transactional: false, relays: [] });
              resize(1);
            }}
          >
            Add route
          </button>
        </div>
        {!rules.data?.routes.length && <p>Mail uses the default transport.</p>}
        {rules.data?.routes.map((r) => (
          <div className="operation-row" key={r.domain}>
            <div>
              <strong>{r.domain}</strong>
              <p>
                {r.relays.map((v) => v.host).join(' → ') || 'Default transport'} ·{' '}
                {r.transactional ? 'Transactional' : 'Normal'}
              </p>
            </div>
            <button
              className="button"
              onClick={() => {
                resize(r.relays.length);
                route(r);
              }}
            >
              Edit
            </button>
          </div>
        ))}
      </section>
      <section className="card">
        <div className="card-heading">
          <h2>Destinations · 7 days</h2>
          <button className="button" onClick={() => pace({ domain: '', per_minute: 60 })}>
            Set limit
          </button>
        </div>
        <p>Delivery attempts by recipient domain. Warnings reflect local failures and deferrals.</p>
        {rules.data?.destinations.map((d) => (
          <div className="operation-row" key={d.domain}>
            <div>
              <strong>{d.domain}</strong>{' '}
              {d.warning && <span className="pill">Reputation warning</span>}
              <p>
                {d.delivered} delivered · {d.deferred} deferred · {d.failed} failed
              </p>
              {d.paused_until && <small>Paused until {date(d.paused_until)}</small>}
            </div>
            <button className="button" onClick={() => pace(d)}>
              {d.per_minute ? d.per_minute + ' / min' : 'Unlimited'}
            </button>
          </div>
        ))}
      </section>
      {limit && (
        <Modal title="Destination pacing" close={() => pace(undefined)}>
          <ActionForm
            action={async (d) =>
              save({
                kind: 'destination',
                domain: text(d, 'domain'),
                per_minute: Number(d.get('per_minute')),
              })
            }
          >
            <Field label="Recipient domain">
              <input
                name="domain"
                required
                defaultValue={limit.domain}
                placeholder="gmail.com"
                list="providers"
              />
            </Field>
            <datalist id="providers">
              {['gmail.com', 'outlook.com', 'hotmail.com', 'yahoo.com'].map((d) => (
                <option key={d}>{d}</option>
              ))}
            </datalist>
            <Field
              label="Deliveries per minute"
              help="Zero removes the limit. Temporary rejections still trigger a pause."
            >
              <input
                name="per_minute"
                type="number"
                min="0"
                max="60000"
                required
                defaultValue={limit.per_minute}
              />
            </Field>
          </ActionForm>
        </Modal>
      )}
      {edit && (
        <Modal title="Sender route" close={() => route(undefined)}>
          <ActionForm
            action={async (d) =>
              save({
                kind: 'route',
                domain: text(d, 'domain'),
                transactional: d.has('transactional'),
                relays: Array.from({ length: count }, (_, i) => ({
                  host: text(d, 'host' + i),
                  port: Number(d.get('port' + i)),
                  username: text(d, 'username' + i) || null,
                  password: d.get('password' + i) || null,
                  implicit_tls: d.has('tls' + i),
                })),
              })
            }
          >
            <Field label="Sender domain" help="Use * for all other domains.">
              <input required name="domain" defaultValue={edit.domain} readOnly={!!edit.domain} />
            </Field>
            <label className="checkbox">
              <input type="checkbox" name="transactional" defaultChecked={edit.transactional} />
              Transactional priority
            </label>
            <Field
              label="Relay attempts"
              help="Each fallback is tried only if the previous connection fails before sending."
            >
              <select value={count} onChange={(e) => resize(Number(e.target.value))}>
                <option value="0">Default transport</option>
                {[1, 2, 3, 4].map((n) => (
                  <option key={n}>{n}</option>
                ))}
              </select>
            </Field>
            {Array.from({ length: count }, (_, i) => (
              <div className="operation-relay" key={i}>
                <strong>{i ? 'Fallback' : 'First relay'}</strong>
                <Field label="Host">
                  <input name={'host' + i} required defaultValue={edit.relays[i]?.host} />
                </Field>
                <Field label="Port">
                  <input
                    type="number"
                    name={'port' + i}
                    min="1"
                    max="65535"
                    required
                    defaultValue={edit.relays[i]?.port || 587}
                  />
                </Field>
                <Field label="Username">
                  <input
                    name={'username' + i}
                    autoComplete="off"
                    defaultValue={edit.relays[i]?.username || ''}
                  />
                </Field>
                <Field label="Password">
                  <input
                    name={'password' + i}
                    type="password"
                    autoComplete="new-password"
                    placeholder={edit.relays[i]?.username ? 'Unchanged' : ''}
                  />
                </Field>
                <label className="checkbox">
                  <input
                    type="checkbox"
                    name={'tls' + i}
                    defaultChecked={edit.relays[i]?.implicit_tls}
                  />
                  Implicit TLS instead of STARTTLS
                </label>
              </div>
            ))}
            {edit.domain && (
              <button
                type="button"
                className="text-button"
                onClick={async () => {
                  if (confirm('Remove this route?'))
                    try {
                      await save({ kind: 'remove', domain: edit.domain });
                    } catch (e) {
                      notify(String(e), true);
                    }
                }}
              >
                Remove route
              </button>
            )}
          </ActionForm>
        </Modal>
      )}
    </>
  );
}
type Policy = {
  certificate: string;
  rotation_days: number;
  monitor: boolean;
  checked_at?: string;
  next_rotation?: string;
  problem?: string;
};
export function Automation({ domain, done }: { domain: string; done: () => void }) {
  const url = '/api/admin/domains/' + encodeURIComponent(domain) + '/automation';
  const info = useLoad(() => api<Policy>(url), [domain]);
  const [mode, choose] = useState<string>();
  if (info.error) return <Notice error>{info.error}</Notice>;
  const p = info.data;
  if (!p) return <Loading />;
  return (
    <ActionForm
      action={async (d) => {
        await api(url, 'PUT', {
          certificate: text(d, 'certificate'),
          monitor: d.has('monitor'),
          rotation_days: Number(d.get('rotation_days')),
          accept_acme_terms: d.has('terms'),
        });
      }}
      done={done}
    >
      <strong>{domain}</strong>
      {p.problem && <Notice error>{p.problem}</Notice>}
      <label className="checkbox">
        <input type="checkbox" name="monitor" defaultChecked={p.monitor} />
        Check DNS every six hours and notify me of changes
      </label>
      {p.checked_at && <small>Last check {date(p.checked_at)}</small>}
      <Field
        label="Automatic certificates"
        help="DNS validation and scheduled signing keys require a connected Cloudflare zone."
      >
        <select
          name="certificate"
          value={mode ?? p.certificate}
          onChange={(e) => choose(e.target.value)}
        >
          <option value="off">Keep existing TLS settings</option>
          <option value="services">Service hostnames · DNS-01</option>
          <option value="wildcard">Wildcard · DNS-01</option>
        </select>
      </Field>
      {(mode ?? p.certificate) !== 'off' && (
        <label className="checkbox">
          <input type="checkbox" required name="terms" />I accept the{' '}
          <a href="https://letsencrypt.org/repository/" target="_blank" rel="noreferrer">
            Let’s Encrypt terms
          </a>
        </label>
      )}
      <Field
        label="Rotate DKIM every (days)"
        help="Use 30–730 days or zero for manual rotation. Activation waits for public DNS verification."
      >
        <input
          name="rotation_days"
          type="number"
          required
          min="0"
          max="730"
          defaultValue={p.rotation_days}
        />
      </Field>
      {p.next_rotation && <small>Next rotation {date(p.next_rotation)}</small>}
    </ActionForm>
  );
}

export function ServiceRecords({ domain }: { domain: string }) {
  const records = useLoad(
    () =>
      api<{ name: string; kind: string; content: string }[]>(
        '/api/admin/domains/' + encodeURIComponent(domain) + '/records',
      ),
    [domain],
  );
  if (records.error) return <Notice error>{records.error}</Notice>;
  return (
    <>
      {records.data?.slice(4).map((r) => (
        <div className="dns-record" key={r.name + r.content}>
          <div>
            <span className="pill">{r.kind}</span>
            <strong>{r.name}</strong>
          </div>
          <pre>{r.content}</pre>
        </div>
      ))}
    </>
  );
}
