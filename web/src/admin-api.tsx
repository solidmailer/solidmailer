import { useState } from 'react';
import { api, date } from './api';
import { BasicFields, basicSettings } from './api-access';
import { NumberField, Pending, Title, usePanel, type Notify } from './admin-tools';
import { ActionForm, Field, Modal, Notice, text, textLabel } from './ui';

const endpoint = '/api/admin/api-access';
const permissions = {
  admin_read: textLabel('Administration · Read only'),
  admin_write: textLabel('Administration · Read and write'),
  mail_read: textLabel('Mailbox · Receive only'),
  mail_send: textLabel('Mailbox · Send only'),
  mail_read_send: textLabel('Mailbox · Send and receive'),
  webmail: textLabel('Mailbox · Full webmail'),
};
type Scope = keyof typeof permissions;

interface Key {
  id: string;
  name: string;
  owner: string;
  scope: Scope;
  mailbox: string | null;
  created_at: string;
}
interface Settings {
  enabled: boolean;
  public_https: boolean;
  revision: string;
  basic_username: string;
  allowed_ips: string[];
  requests_per_minute: number;
  keys: Key[];
  webhook: { events: string[]; revision: string; pending: number; failed: number };
}

function Policy({ initial, saved }: { initial: Settings; saved: () => void }) {
  const [enabled, setEnabled] = useState(initial.enabled);
  return (
    <section className="card">
      <div className="card-heading">
        <h2>Access</h2>
        <span className={'pill ' + (initial.enabled ? 'positive' : '')}>
          {initial.enabled ? 'Enabled' : 'Disabled'}
        </span>
      </div>
      <ActionForm
        action={async (form) => {
          await api(endpoint, 'PUT', {
            enabled,
            revision: initial.revision,
            public_https: enabled ? form.has('public_https') : initial.public_https,
            basic: enabled
              ? basicSettings(form)
              : initial.basic_username
                ? { username: initial.basic_username }
                : null,
            allowed_ips: enabled
              ? text(form, 'allowed_ips')
                  .split(/[\s,]+/)
                  .filter(Boolean)
              : initial.allowed_ips,
            requests_per_minute: enabled ? Number(form.get('rate')) : initial.requests_per_minute,
          });
        }}
        done={saved}
        submit="Save API settings"
      >
        <label className="checkbox api-choice">
          <input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} />
          Enable API access
        </label>
        {enabled ? (
          <>
            <div className="form-grid">
              <Field
                label="Allowed IPs"
                help="IPv4, IPv6 or CIDR, separated by commas or lines. Leave empty to allow any IP."
              >
                <textarea
                  rows={3}
                  name="allowed_ips"
                  defaultValue={initial.allowed_ips.join('\n')}
                  placeholder="192.0.2.10, 2001:db8::/48"
                  spellCheck={false}
                />
              </Field>
              <NumberField
                label="Requests per minute per IP"
                name="rate"
                value={initial.requests_per_minute}
                min={1}
                max={6000}
              />
            </div>
            <label className="checkbox">
              <input type="checkbox" name="public_https" defaultChecked={initial.public_https} />
              Allow API access on public HTTPS
            </label>
            <BasicFields username={initial.basic_username} />
          </>
        ) : (
          <p className="hint">Turning off the API pauses all keys and keeps your settings.</p>
        )}
      </ActionForm>
    </section>
  );
}

function Webhook({ hook, saved }: { hook: Settings['webhook']; saved: () => void }) {
  const [enabled, setEnabled] = useState(hook.events.length > 0);
  const names = {
    incoming: textLabel('Incoming'),
    delivered: textLabel('Delivered'),
    deferred: textLabel('Deferred'),
    bounced: textLabel('Bounced'),
  };
  return (
    <section className="card">
      <div className="card-heading">
        <h2>Mail webhook</h2>
        <small>
          {hook.pending} pending · {hook.failed} failed
        </small>
      </div>
      <details>
        <summary>
          {hook.events.length
            ? hook.events.map((e) => names[e as keyof typeof names]).join(', ')
            : textLabel('Disabled')}
        </summary>
        <ActionForm
          submit="Save webhook"
          done={saved}
          action={async (f) => {
            const events = enabled ? f.getAll('events') : [];
            if (enabled && !events.length) throw new Error('Choose at least one event.');
            await api(endpoint + '/webhook', 'PUT', {
              revision: hook.revision,
              events,
              url: text(f, 'url'),
              signing_key: String(f.get('signing_key') || ''),
            });
          }}
        >
          <label className="checkbox">
            <input
              type="checkbox"
              checked={enabled}
              onChange={(e) => setEnabled(e.target.checked)}
            />{' '}
            Send server-wide mail events
          </label>
          {enabled && (
            <>
              <p className="hint">
                Includes envelope addresses for all domains. Message content stays on this server.
              </p>
              <div className="pair">
                {Object.entries(names).map(([id, label]) => (
                  <label key={id} className="checkbox">
                    <input
                      name="events"
                      type="checkbox"
                      value={id}
                      defaultChecked={hook.events.includes(id)}
                    />
                    {label}
                  </label>
                ))}
              </div>
              <Field label="Public HTTPS endpoint">
                <input name="url" type="url" autoComplete="off" maxLength={2048} required />
              </Field>
              <Field label="Signing key" help="Use 32 to 256 random characters without spaces.">
                <input
                  name="signing_key"
                  type="password"
                  autoComplete="new-password"
                  minLength={32}
                  maxLength={256}
                  required
                />
              </Field>
            </>
          )}
          {hook.events.length > 0 && (
            <Notice>Saving replaces the destination and clears pending events.</Notice>
          )}
        </ActionForm>
      </details>
    </section>
  );
}
export function AdminApi({ notify }: { notify: Notify }) {
  const { data, error, refresh } = usePanel<Settings>('api-access', notify);
  const [create, setCreate] = useState(false);
  const [revoke, setRevoke] = useState<Key>();
  const [secret, setSecret] = useState('');
  const [scope, setScope] = useState<Scope>('admin_read');
  const adminKey = scope === 'admin_read' || scope === 'admin_write';
  if (!data) return <Pending error={error} />;
  return (
    <>
      <Title
        action={
          <a
            href="https://github.com/solidmailer/solidmailer/blob/v0.3.2/docs/API.md"
            target="_blank"
            rel="noreferrer"
          >
            API guide
          </a>
        }
      >
        API
      </Title>
      {error && <Notice error>{error}</Notice>}
      <pre className="command">{location.origin + '/api/v1'}</pre>
      <div className="settings-grid">
        <Policy
          key={data.revision}
          initial={data}
          saved={() => {
            refresh();
            notify('API settings saved.');
          }}
        />
        {(data.enabled || data.keys.length > 0) && (
          <section className="card">
            <div className="card-heading">
              <h2>API keys</h2>
              {data.enabled && (
                <button
                  className="button primary"
                  onClick={() => {
                    setScope('admin_read');
                    setCreate(true);
                  }}
                >
                  Create key
                </button>
              )}
            </div>
            <p className="hint">Send the key in the X-API-Key header.</p>
            {!data.keys.length && <p className="muted">Create a key to get started.</p>}
            {data.keys.map((item) => (
              <div className="device api-key-row" key={item.id}>
                <div>
                  <strong>{item.name}</strong>
                  <small>
                    {permissions[item.scope]}
                    {item.mailbox && <> · {item.mailbox}</>}
                  </small>
                  <small>
                    {item.owner} · {date(item.created_at)}
                  </small>
                </div>
                <button className="text-button danger-text" onClick={() => setRevoke(item)}>
                  Revoke
                </button>
              </div>
            ))}
          </section>
        )}
      </div>
      {(data.enabled || data.webhook.events.length > 0) && (
        <Webhook
          key={data.webhook.revision}
          hook={data.webhook}
          saved={() => {
            refresh();
            notify('Webhook saved.');
          }}
        />
      )}
      {create && (
        <Modal title="Create API key" close={() => setCreate(false)}>
          <ActionForm
            submit="Generate key"
            action={async (form) => {
              const issued = await api<{ key: string }>(endpoint + '/keys', 'POST', {
                name: text(form, 'name'),
                scope,
                mailbox: adminKey ? undefined : text(form, 'mailbox'),
              });
              setCreate(false);
              setSecret(issued.key);
              refresh();
            }}
          >
            <Field label="Key name">
              <input name="name" required maxLength={80} autoComplete="off" />
            </Field>
            <Field label="Permissions">
              <select value={scope} onChange={(event) => setScope(event.target.value as Scope)}>
                {Object.entries(permissions).map(([value, label]) => (
                  <option value={value} key={value}>
                    {label}
                  </option>
                ))}
              </select>
            </Field>
            {!adminKey && (
              <Field label="Mailbox address" help="Use the primary address of an active mailbox.">
                <input type="email" name="mailbox" required autoComplete="off" maxLength={254} />
              </Field>
            )}
            {scope === 'admin_read' && (
              <p className="hint">
                Reads server settings, logs and directory data across all domains.
              </p>
            )}
            {scope === 'admin_write' && (
              <Notice>
                Can change server settings, mail routing and accounts across all domains.
              </Notice>
            )}
            {scope === 'webmail' && (
              <Notice>
                Can send, read, change and delete mail, contacts, calendar events and files for this
                mailbox.
              </Notice>
            )}
          </ActionForm>
        </Modal>
      )}
      {secret && (
        <Modal title="Save your API key" close={() => setSecret('')}>
          <Field label="API key" help="This key is shown only once.">
            <input
              readOnly
              value={secret}
              onFocus={(event) => event.currentTarget.select()}
              autoComplete="off"
            />
          </Field>
          <div className="form-actions">
            <button
              className="button"
              onClick={async () => {
                try {
                  await navigator.clipboard.writeText(secret);
                  notify('API key copied.');
                } catch {
                  notify('Select and copy the key manually.', true);
                }
              }}
            >
              Copy key
            </button>
            <button className="button primary" onClick={() => setSecret('')}>
              Done
            </button>
          </div>
        </Modal>
      )}
      {revoke && (
        <Modal title="Revoke API key" close={() => setRevoke(undefined)}>
          <ActionForm
            submit="Revoke key"
            action={async () => {
              await api(endpoint + '/keys/' + revoke.id, 'DELETE');
              setRevoke(undefined);
              refresh();
              notify('API key revoked.');
            }}
          >
            <p>
              Access using <strong>{revoke.name}</strong> will stop immediately.
            </p>
          </ActionForm>
        </Modal>
      )}
    </>
  );
}
