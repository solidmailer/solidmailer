import { useState } from 'react';
import { api, bytes, date } from './api';
import { ActionForm, Field, Modal, Notice, text } from './ui';
import {
  Check,
  Fields,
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

interface Job {
  id: string;
  action: string;
  status: string;
  snapshot: string;
  created_at: string;
  verified_at?: string;
  pruned_at?: string;
  message?: string;
  bytes: number;
}
interface Archives {
  settings: {
    schedule: string;
    hour_utc: number;
    retention: number;
    storage?: Record<string, string>;
  };
  key: string;
  directory: string;
  key_created: boolean;
  jobs: Job[];
}
export function Backups({ notify }: { notify: Notify }) {
  const panel = usePanel<Archives>('backups', notify, 12000);
  const [remote, setRemote] = useState<boolean>();
  const [restore, pick] = useState<Job>();
  if (!panel.data) return <Pending error={panel.error} />;
  const data = panel.data,
    s = data.settings,
    enabled = remote ?? !!s.storage;
  const busy = data.jobs.some((j) => ['pending', 'running'].includes(j.status));
  const run = (action: string, snapshot?: string) =>
    panel.act(() => api(root + 'backups', 'POST', { action, snapshot }), 'Operation queued.');
  return (
    <>
      <Title
        action={
          <button className="button primary" disabled={busy} onClick={() => void run('create')}>
            Back up now
          </button>
        }
      >
        Backups
      </Title>
      {panel.error && <Notice error>{panel.error}</Notice>}
      <section className="card">
        <h2>Encrypted snapshots</h2>
        <p className="muted">{data.directory}</p>
        <Notice>
          Keep an offline copy of the recovery key{' '}
          {data.key_created ? '' : 'after the first backup '}at <code>{data.key}</code>.
        </Notice>
        <details>
          <summary>Schedule &amp; remote storage · {s.schedule}</summary>
          <ActionForm
            key={JSON.stringify(s)}
            action={async (f) => {
              await api(root + 'backups', 'PUT', {
                schedule: text(f, 'schedule'),
                hour_utc: Number(f.get('hour_utc')),
                retention: Number(f.get('retention')),
                storage: enabled
                  ? {
                      endpoint: text(f, 'endpoint'),
                      bucket: text(f, 'bucket'),
                      region: text(f, 'region'),
                      access_key: text(f, 'access_key'),
                      secret: secret(f, 'secret'),
                    }
                  : null,
              });
              notify('Backup schedule saved.');
              panel.refresh();
            }}
          >
            <div className="pair">
              <Field label="Schedule">
                <select name="schedule" defaultValue={s.schedule}>
                  <option value="off">Manual</option>
                  <option value="daily">Daily</option>
                  <option value="weekly">Weekly</option>
                </select>
              </Field>
              <NumberField name="hour_utc" label="Hour (UTC)" value={s.hour_utc} max={23} />
            </div>
            <NumberField
              name="retention"
              label="Copies to keep"
              value={s.retention}
              min={1}
              max={365}
            />
            <label className="checkbox">
              <input
                type="checkbox"
                checked={enabled}
                onChange={(e) => setRemote(e.target.checked)}
              />{' '}
              Also send to S3-compatible storage
            </label>
            {enabled && (
              <>
                <Fields
                  names={{
                    endpoint: 'HTTPS endpoint',
                    bucket: 'Bucket',
                    region: 'Region',
                    access_key: 'Access key ID',
                  }}
                  source={s.storage || {}}
                />
                <Password label="Secret key" name="secret" />
                <small>Retention also removes copies from the configured bucket.</small>
              </>
            )}
          </ActionForm>
        </details>
      </section>
      <section className="card">
        <h2>Backup history</h2>
        <Table
          rows={data.jobs.map((j) => ({
            ...j,
            size: j.bytes ? bytes(j.bytes) : '',
            status: j.pruned_at ? 'Pruned' : j.status,
          }))}
          labels={{
            created_at: 'Time',
            action: 'Action',
            status: 'Status',
            size: 'Size',
            verified_at: 'Verified',
            address: 'Mailbox',
            restored: 'Restored',
            message: 'Result',
            remote: 'Remote',
          }}
          actions={(j) =>
            j.action === 'create' &&
            j.verified_at &&
            !j.pruned_at && (
              <>
                <button
                  className="text-button"
                  disabled={busy}
                  onClick={() => void run('verify', j.snapshot)}
                >
                  Verify
                </button>
                <button className="text-button" disabled={busy} onClick={() => pick(j)}>
                  Restore mailbox
                </button>
                <details>
                  <summary>ID</summary>
                  {j.snapshot}
                </details>
              </>
            )
          }
        />
      </section>
      {restore && (
        <Modal title="Restore mailbox" close={() => pick(undefined)}>
          <p>{date(restore.created_at)}</p>
          <ActionForm
            submit="Restore to separate folder"
            action={async (f) => {
              await api(root + 'backups', 'POST', {
                action: 'restore',
                snapshot: restore.snapshot,
                mailbox: text(f, 'mailbox'),
              });
              pick(undefined);
              panel.refresh();
              notify('Restore queued.');
            }}
          >
            <Field label="Mailbox address">
              <input name="mailbox" required type="email" />
            </Field>
          </ActionForm>
        </Modal>
      )}
    </>
  );
}
export function Migrations({ notify }: { notify: Notify }) {
  const panel = usePanel<Row[]>('migrations', notify, 15000);
  return (
    <>
      <Title>Migrations</Title>
      <section className="card">
        <Table
          rows={panel.data || []}
          labels={{
            started_at: 'Started',
            kind: 'Source',
            label: 'Name',
            mailbox: 'Mailbox',
            status: 'Status',
            processed: 'Imported',
            checkpoint: 'Checkpoint',
            id: 'Job ID',
          }}
        />
        {panel.error && <Notice error>{panel.error}</Notice>}
        <details>
          <summary>Import, export &amp; resume</summary>
          <pre className="command">sudo solidmailer migrate --help</pre>
          <p>Repeat the import with --resume and its job ID to continue.</p>
        </details>
      </section>
    </>
  );
}
interface Catalog {
  installed: string;
  schema: number;
  target: string;
  latest: string;
  newer: boolean;
  compatible: boolean;
  versions: { version: string; published: string; changelog: string }[];
}
export function Updates({ notify, version }: { notify: Notify; version?: string }) {
  const panel = usePanel<Catalog>('updates', notify);
  const c = panel.data;
  return (
    <>
      <Title
        action={
          <button className="button" onClick={panel.refresh}>
            Check again
          </button>
        }
      >
        Updates
      </Title>
      <section className="card">
        <h2>solidMailer {version || c?.installed}</h2>
        {c ? (
          <>
            <div className="inline-actions">
              <strong>
                {c.newer ? 'New release' : 'Latest release'} · {c.latest}
              </strong>
              <span className="pill">
                {c.compatible ? 'Compatible' : 'Different database version'}
              </span>
              <small>
                {c.target} · Schema {c.schema}
              </small>
            </div>
          </>
        ) : (
          <Pending error={panel.error} />
        )}
        <pre className="command">sudo solidmailer update</pre>
        <a
          href="https://github.com/solidmailer/solidmailer/releases"
          rel="noreferrer"
          target="_blank"
        >
          View GitHub releases
        </a>
      </section>
      {!!c?.versions.length && (
        <section className="card">
          <h2>Changelog</h2>
          {c.versions.map((v) => (
            <details key={v.version}>
              <summary>
                {v.version} · {date(v.published)}
              </summary>
              <pre className="command">{v.changelog}</pre>
            </details>
          ))}
        </section>
      )}
    </>
  );
}
interface Host {
  hostname: string;
  domain: string | null;
  title: string;
  logo: string;
  background: string;
}
interface HostSettings {
  console: { hostname: string; public_https: boolean };
  webmail: Host[];
}
async function image(form: FormData, key: string, old?: string) {
  if (form.has('clear_' + key)) return '';
  const file = form.get(key) as File;
  if (!file?.size) return old || '';
  if (file.size > 1024 * 1024) throw new Error('Choose a smaller image.');
  return new Promise<string>((resolve, reject) => {
    const reader = new FileReader();
    reader.onerror = () => reject(new Error('Could not read the image.'));
    reader.onload = () => resolve(String(reader.result));
    reader.readAsDataURL(file);
  });
}
export function Hosts({ notify, consoleOnly = false }: { notify: Notify; consoleOnly?: boolean }) {
  const panel = usePanel<HostSettings>('hosts', notify);
  const [editing, edit] = useState<Host | null>();
  if (!panel.data) return <Pending error={panel.error} />;
  const config = panel.data.console;
  if (consoleOnly)
    return (
      <section className="card">
        <h2>Administration access</h2>
        <ActionForm
          key={JSON.stringify(config)}
          action={async (f) => {
            const host = text(f, 'hostname'),
              enabled = f.has('public_https');
            if (
              (!enabled || host !== config.hostname) &&
              !confirm(
                'Confirm that direct IP management on port 8443 is reachable before continuing.',
              )
            )
              return;
            await api(root + 'hosts', 'PUT', { hostname: host, public_https: enabled });
            notify('Management access saved.');
            panel.refresh();
          }}
        >
          <Field label="Admin hostname" help="Leave empty to use the mail hostname.">
            <input name="hostname" defaultValue={config.hostname} placeholder="admin.example.com" />
          </Field>
          <Check
            name="public_https"
            on={config.public_https}
            label="Allow administration on public HTTPS (443)"
          />
        </ActionForm>
      </section>
    );
  return (
    <>
      <section className="card">
        <div className="card-heading">
          <h2>Additional webmail sites</h2>
          <button className="button" onClick={() => edit(null)}>
            Add hostname
          </button>
        </div>
        <Table
          rows={panel.data.webmail}
          labels={{ hostname: 'Hostname', domain: 'Domain', title: 'Brand' }}
          actions={(r) => (
            <>
              <button
                className="text-button"
                onClick={() =>
                  void panel.act(
                    async () => edit(await api<Host>(root + 'hosts/webmail/' + r.hostname)),
                    '',
                  )
                }
              >
                Edit
              </button>
              <button
                className="text-button danger-text"
                onClick={() => {
                  if (confirm(`Remove ${r.hostname}?`))
                    void panel.act(
                      () => api(root + 'hosts/webmail/' + r.hostname, 'DELETE'),
                      'Hostname removed.',
                    );
                }}
              >
                Remove
              </button>
            </>
          )}
        />
        <a href="#admin/certificates">Manage certificates</a>
      </section>
      {editing !== undefined && (
        <Modal title="Webmail site" close={() => edit(undefined)}>
          <ActionForm
            action={async (f) => {
              await api(root + 'hosts/webmail', 'PUT', {
                hostname: text(f, 'hostname'),
                domain: text(f, 'domain') || null,
                title: text(f, 'title'),
                logo: await image(f, 'logo', editing?.logo),
                background: await image(f, 'background', editing?.background),
              });
              edit(undefined);
              notify('Webmail site saved.');
              panel.refresh();
            }}
          >
            <Field label="Webmail hostname">
              <input
                name="hostname"
                required
                readOnly={!!editing}
                defaultValue={editing?.hostname}
                placeholder="webmail.example.com"
              />
            </Field>
            <Field label="Mail domain" help="Leave empty for a global site.">
              <input name="domain" defaultValue={editing?.domain || ''} />
            </Field>
            <Field label="Brand name">
              <input name="title" defaultValue={editing?.title} />
            </Field>
            <Field label="Logo">
              <input name="logo" type="file" accept="image/png,image/webp,image/jpeg" />
            </Field>
            {editing?.logo && <Check name="clear_logo" label="Remove logo" />}
            <Field label="Login background">
              <input name="background" type="file" accept="image/png,image/webp,image/jpeg" />
            </Field>
            {editing?.background && <Check name="clear_background" label="Remove background" />}
          </ActionForm>
        </Modal>
      )}
    </>
  );
}
interface Site {
  hostname: string;
  mode: string;
  status: string;
  expires?: string;
}
interface Certs {
  hostname: string;
  mode: string;
  status: string;
  primary: { not_after: number };
  sites: Site[];
  history: Row[];
  tlsa: string;
}
export function Certificates({ notify }: { notify: Notify }) {
  const panel = usePanel<Certs>('certificates', notify, 45000);
  const [site, pick] = useState<Site>();
  const [mode, choose] = useState('automatic');
  const c = panel.data;
  if (!c) return <Pending error={panel.error} />;
  const rows = [
    {
      hostname: c.hostname,
      mode: c.mode,
      status: c.status,
      expires: new Date(c.primary.not_after * 1000).toISOString(),
    },
    ...c.sites,
  ];
  return (
    <>
      <Title>Certificates</Title>
      <section className="card">
        <Table
          rows={rows}
          labels={{ hostname: 'Hostname', mode: 'Mode', expires: 'Expires', status: 'Status' }}
          actions={(s) => (
            <>
              {s.hostname === c.hostname ? (
                <a href="#admin/security">Primary TLS</a>
              ) : (
                <button
                  className="text-button"
                  onClick={() => {
                    choose('automatic');
                    pick(s);
                  }}
                >
                  Configure
                </button>
              )}
              {s.mode === 'automatic' && (
                <button
                  className="text-button"
                  onClick={() =>
                    void panel.act(
                      () => api(root + 'certificates/' + s.hostname, 'POST', { action: 'renew' }),
                      'Renewal queued.',
                    )
                  }
                >
                  Renew now
                </button>
              )}
            </>
          )}
        />
        <details>
          <summary>SMTP TLSA record · DNSSEC required</summary>
          <pre className="command">{c.tlsa}</pre>
          <p>Plan a key rollover before switching certificates.</p>
        </details>
      </section>
      <section className="card">
        <h2>Renewal history</h2>
        <Table
          rows={c.history}
          labels={{ created_at: 'Time', hostname: 'Hostname', result: 'Result' }}
        />
      </section>
      {site && (
        <Modal title={site.hostname} close={() => pick(undefined)}>
          <ActionForm
            action={async (f) => {
              await api(root + 'certificates/' + site.hostname, 'POST', {
                action: mode,
                accept_acme_terms: f.has('terms'),
                certificate: secret(f, 'cert'),
                private_key: secret(f, 'key'),
              });
              pick(undefined);
              panel.refresh();
              notify('Certificate settings saved.');
            }}
          >
            <Field label="Certificate">
              <select value={mode} onChange={(e) => choose(e.target.value)}>
                <option value="automatic">Automatic · Let’s Encrypt</option>
                <option value="import">Import PEM</option>
                <option value="default">Use primary certificate</option>
              </select>
            </Field>
            {mode === 'automatic' && (
              <>
                <a href="https://letsencrypt.org/repository/" target="_blank" rel="noreferrer">
                  Subscriber agreement
                </a>
                <Check name="terms" label="Accept the Let’s Encrypt agreement" />
              </>
            )}
            {mode === 'import' && (
              <>
                <Field label="Certificate chain">
                  <textarea name="cert" required rows={6} />
                </Field>
                <Field label="Private key">
                  <textarea name="key" required autoComplete="off" rows={6} />
                </Field>
              </>
            )}
          </ActionForm>
        </Modal>
      )}
    </>
  );
}
