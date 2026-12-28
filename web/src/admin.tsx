import { WebInterfaces } from './admin-interfaces';
import { AdminAI } from './admin-ai';
import { textLabel } from './ui';
import { Monitoring, Notifications, History, TrafficConfig } from './admin-monitor';
import { Diagnostics } from './admin-safety';
import { Spam, Deliverability, Quarantine, Routing } from './admin-delivery';
import { Updates } from './admin-updates';
import { Backups, Certificates, Hosts, Migrations } from './admin-system';
import { Title } from './admin-tools';
import { Antivirus } from './admin-antivirus';
import { Shell, useDomain } from './admin-shell';
import { Dashboard, Policies } from './protection';
import { useEffect, useState } from 'react';
import { api, bytes, date } from './api';
import { ActionForm, Empty, Field, Icon, Loading, Notice, text, useLoad } from './ui';
import { Alerts, TimeZone } from './auth';
import { Administrators, Profile } from './admin-profile';
import type { User } from './api';
import { AdminDirectory } from './admin-users';
import { Routing as OutboundRules, Recovery } from './admin-operations';
import { Teams } from './teams';
import { AdminDomains } from './admin-domains';
import { AdminApi } from './admin-api';
import { ManagementAccess } from './admin-access';
import { WebmailSettings } from './webmail';
import { CloudflareConnection } from './admin-integrations';
import { AdminLogs } from './admin-logs';
import { AdminProtocols } from './admin-protocols';
interface Settings {
  hostname: string;
  primary_domain: string;
  timezone: string;
  notification_email: string;
  tls_mode: string;
  tls_status: string;
  tls_error: string | null;
}
interface Overview {
  checklist: {
    domains: number;
    mailboxes: number;
    dns: boolean;
    service_addresses: boolean;
    first_domain?: string;
  };
  settings: Settings;
  certificate: { names: string[]; issuer: string; not_after: number };
  users: number;
  messages: number;
  queued: number;
  mail_bytes: number;
  version: string;
}
interface QueueItem {
  review: string | null;
  until: string | null;
  restored: boolean;
  recoverable: boolean;
  retryable: boolean;
  retried: string | null;
  id: string;
  from: string;
  recipient: string;
  status: string;
  held: boolean;
  attempts: number;
  error: string | null;
  next_attempt: string;
  created_at: string;
}
const navigation = [
  ['overview', 'grid', textLabel('Overview'), textLabel('Overview')],
  ['notifications', 'inbox', textLabel('Notifications'), textLabel('Overview')],
  ['domains', 'globe', textLabel('Domains'), textLabel('Mail management')],
  ['users', 'users', textLabel('Mailboxes'), textLabel('Mail management')],
  ['aliases', 'link', textLabel('Aliases'), textLabel('Mail management')],
  ['forwarders', 'send', textLabel('Forwarders'), textLabel('Mail management')],
  ['lists', 'users', textLabel('Mailing lists'), textLabel('Mail management')],
  ['teams', 'users', textLabel('Shared mailboxes'), textLabel('Mail management')],
  ['recovery', 'archive', textLabel('Recovery'), textLabel('Mail management')],
  ['protection', 'shield', textLabel('Protection overview'), textLabel('Protection')],
  ['rules', 'settings', textLabel('Policies'), textLabel('Protection')],
  ['spam', 'shield', textLabel('Rspamd'), textLabel('Protection')],
  ['antivirus', 'shield', textLabel('ClamAV'), textLabel('Protection')],
  ['ai', 'shield', textLabel('AI protection'), textLabel('Protection')],
  ['quarantine', 'lock', textLabel('Quarantine'), textLabel('Protection')],
  ['queue', 'send', textLabel('Queue'), textLabel('Delivery')],
  ['routing', 'send', textLabel('Routing'), textLabel('Delivery')],
  ['tracking', 'search', textLabel('Tracking'), textLabel('Delivery')],
  ['diagnostics', 'search', textLabel('Diagnostics'), textLabel('Delivery')],
  ['deliverability', 'check', textLabel('Deliverability'), textLabel('Delivery')],
  ['security', 'shield', textLabel('Authentication'), textLabel('Security')],
  ['administrators', 'users', textLabel('Server admins'), textLabel('Security')],
  ['certificates', 'lock', textLabel('Certificates'), textLabel('Security')],
  ['integrations', 'globe', textLabel('Integrations'), textLabel('Integrations')],
  ['cloudflare', 'globe', textLabel('Cloudflare'), textLabel('Integrations')],
  ['providers', 'grid', textLabel('AI providers'), textLabel('Integrations')],
  ['api', 'link', textLabel('API'), textLabel('Integrations')],
  ['monitor', 'grid', textLabel('Monitoring'), textLabel('System')],
  ['logs', 'archive', textLabel('Logs'), textLabel('System')],
  ['audit', 'search', textLabel('Audit history'), textLabel('System')],
  ['backups', 'archive', textLabel('Backups'), textLabel('System')],
  ['migrations', 'arrow', textLabel('Migrations'), textLabel('System')],
  ['updates', 'refresh', textLabel('Updates'), textLabel('System')],
  ['settings', 'settings', textLabel('Server settings'), textLabel('Settings')],
  ['protocols', 'link', textLabel('Protocols'), textLabel('Settings')],
  ['webmail', 'mail', textLabel('Webmail settings'), textLabel('Settings')],
  ['interfaces', 'grid', textLabel('Web interfaces'), textLabel('Settings')],
  ['profile', 'users', textLabel('My profile'), textLabel('Settings')],
];
export function Admin({
  route,
  url,
  signout,
  user,
  updated,
  server,
  hostname,
  notify,
}: {
  route: string;
  url: string;
  signout: () => void;
  user: User;
  updated: (value: User) => void;
  server: boolean;
  hostname: string;
  notify: (message: string, error?: boolean) => void;
}) {
  const [, rawSection, domain, tab] = route.split('/');
  const visible = server
    ? navigation
    : navigation.filter(([id]) =>
        ['domains', 'users', 'aliases', 'forwarders', 'lists', 'profile', 'rules'].includes(id),
      );
  const section = visible.some(([id]) => id === rawSection)
    ? rawSection
    : server
      ? 'overview'
      : 'domains';
  const [epoch, setEpoch] = useState(0);
  const data = useLoad(
    async () => (server ? api<Overview>('/api/admin/overview') : undefined),
    [epoch, server, section],
    [server],
  );
  useEffect(() => {
    if (!server || section !== 'overview') return;
    const timer = setInterval(() => setEpoch((value) => value + 1), 30000);
    return () => clearInterval(timer);
  }, [section]);
  return (
    <Shell
      visible={visible}
      section={section}
      route={route}
      user={user}
      server={server}
      url={url}
      signout={signout}
    >
      {data.error && <Notice error>{data.error}</Notice>}
      {section === 'protection' ? (
        <Dashboard notify={notify} />
      ) : section === 'rules' ? (
        <Policies user={user} server={server} notify={notify} />
      ) : section === 'providers' || section === 'ai' ? (
        <AdminAI notify={notify} />
      ) : section === 'cloudflare' ? (
        <CloudflareConnection notify={notify} />
      ) : section === 'interfaces' ? (
        <WebInterfaces notify={notify} />
      ) : section === 'routing' ? (
        <OutboundRules notify={notify} />
      ) : section === 'recovery' ? (
        <Recovery notify={notify} />
      ) : section === 'teams' ? (
        <Teams admin notify={notify} />
      ) : section === 'notifications' ? (
        <Notifications notify={notify} />
      ) : section === 'tracking' || section === 'audit' ? (
        <History key={section} audit={section === 'audit'} notify={notify} />
      ) : section === 'diagnostics' ? (
        <Diagnostics notify={notify} />
      ) : section === 'deliverability' ? (
        <Deliverability notify={notify} />
      ) : section === 'spam' ? (
        <Spam notify={notify} />
      ) : section === 'antivirus' ? (
        <Antivirus notify={notify} />
      ) : section === 'quarantine' ? (
        <Quarantine notify={notify} />
      ) : section === 'certificates' ? (
        <Certificates notify={notify} />
      ) : section === 'monitor' ? (
        <Monitoring notify={notify} />
      ) : section === 'backups' ? (
        <Backups notify={notify} />
      ) : section === 'migrations' ? (
        <Migrations notify={notify} />
      ) : section === 'settings' ? (
        <>
          <Title>Server settings</Title>
          <WebInterfaces notify={notify} />
          <Routing notify={notify} />
          <TrafficConfig notify={notify} />
          <a href="#admin/security">Server identity &amp; TLS</a>
        </>
      ) : section === 'api' ? (
        <AdminApi notify={notify} />
      ) : section === 'integrations' && domain === 'ai' ? (
        <AdminAI notify={notify} />
      ) : section === 'integrations' ? (
        <>
          <Title>Integrations</Title>
          <section className="card">
            <div className="card-heading">
              <h2>AI</h2>
              <a className="button secondary" href="#admin/integrations/ai">
                Configure AI
              </a>
            </div>
            <p>Phishing checks, summaries, translations and reply drafts</p>
          </section>
          <CloudflareConnection notify={notify} />
          <a href="#admin/notifications">External notifications &amp; monitoring</a>
        </>
      ) : section === 'profile' ? (
        <Profile user={user} updated={updated} notify={notify} />
      ) : section === 'administrators' ? (
        <Administrators user={user} notify={notify} />
      ) : section === 'domains' && !domain ? (
        <AdminDomains
          server={server}
          hostname={data.data?.settings.hostname || hostname}
          notify={notify}
        />
      ) : ['domains', 'aliases', 'forwarders', 'lists', 'users'].includes(section) ? (
        <AdminDirectory
          key={route}
          server={server}
          domainName={section === 'domains' ? domain : undefined}
          section={section === 'domains' ? tab || 'users' : section}
          notify={notify}
        />
      ) : section === 'queue' ? (
        <Queue key={route} notify={notify} review={domain === 'review'} />
      ) : section === 'logs' ? (
        <AdminLogs notify={notify} />
      ) : section === 'protocols' ? (
        <AdminProtocols />
      ) : section === 'webmail' ? (
        data.data && (
          <>
            <WebmailSettings
              server={data.data.settings.hostname}
              tls={data.data.settings.tls_status}
              mode={data.data.settings.tls_mode}
              saved={() => {
                setEpoch((value) => value + 1);
                window.dispatchEvent(new Event('solidmailer:interfaces'));
                notify('Webmail settings saved.');
              }}
            />
            <Hosts notify={notify} />
          </>
        )
      ) : section === 'security' ? (
        data.data && (
          <Security
            key={data.data.settings.tls_mode}
            settings={data.data.settings}
            certificate={data.data.certificate}
            notify={notify}
            saved={() => {
              setEpoch(epoch + 1);
              notify('Security settings saved.');
            }}
          />
        )
      ) : section === 'updates' ? (
        <Updates notify={notify} version={data.data?.version} />
      ) : data.loading && !data.data ? (
        <Loading />
      ) : (
        data.data && <OverviewPanel data={data.data} notify={notify} />
      )}
    </Shell>
  );
}
function Checklist({ data }: { data: Overview }) {
  const c = data.checklist;
  const steps: [string, boolean, string][] = [
    [textLabel('Install a trusted certificate'), data.settings.tls_status === 'ready', 'security'],
    [textLabel('Add a mail domain'), c.domains > 0, 'domains'],
    [
      textLabel('Create a mailbox'),
      c.mailboxes > 0,
      c.first_domain ? 'domains/' + c.first_domain + '/add' : 'domains',
    ],
    [
      textLabel('Route postmaster and abuse'),
      c.service_addresses,
      c.domains ? 'aliases' : 'domains',
    ],
    [textLabel('Check DNS for all domains'), c.dns, 'domains'],
  ];
  const count = steps.filter(([, done]) => done).length;
  return (
    <section className="card setup-checklist">
      <div className="card-heading">
        <Icon name="check" />
        <h2>Setup checklist</h2>
        <span className="pill">
          {count} of {steps.length}
        </span>
      </div>
      <div className="checklist-items">
        {steps.map(([name, done, target]) => (
          <a key={name} href={'#admin/' + target} className={done ? 'done' : ''}>
            <span aria-label={done ? 'Completed' : 'Pending'}>
              {done && <Icon name="check" size={14} />}
            </span>
            {name}
            <Icon name="chevron" size={15} />
          </a>
        ))}
      </div>
      <p className="hint">
        DNS checks stay current for 24 hours.{' '}
        <a href="#admin/profile">Set up optional recovery and two-factor authentication</a>
      </p>
    </section>
  );
}
function OverviewPanel({
  data,
  notify,
}: {
  data: Overview;
  notify: (message: string, error?: boolean) => void;
}) {
  return (
    <>
      <div className="section-heading">
        <div>
          <h1>Server overview</h1>
          <p>{data.settings.hostname}</p>
        </div>
        <Notifications notify={notify} badge />
      </div>
      <div className="stats-grid">
        {[
          ['users', textLabel('Accounts'), data.users],
          ['mail', textLabel('Messages'), data.messages],
          ['send', textLabel('Queued'), data.queued],
          ['archive', textLabel('Mail stored'), bytes(data.mail_bytes)],
        ].map(([icon, label, value]) => (
          <section className="stat card" key={label}>
            <Icon name={String(icon)} />
            <span>{label}</span>
            <strong>{value}</strong>
          </section>
        ))}
      </div>
      <Checklist data={data} />
      <Monitoring notify={notify} compact />
      <div className="overview-grid">
        <section className="card">
          <div className="card-heading">
            <Icon name="shield" />
            <h2>Certificate</h2>
            <span className={`pill ${data.settings.tls_status === 'ready' ? 'positive' : ''}`}>
              {data.settings.tls_status}
            </span>
          </div>
          <dl className="details">
            <dt>Hostname</dt>
            <dd>{data.settings.hostname}</dd>
            <dt>Mode</dt>
            <dd>
              {data.settings.tls_mode === 'automatic'
                ? 'Automatic renewal'
                : data.settings.tls_mode === 'later'
                  ? 'Deferred'
                  : 'Manual certificate'}
            </dd>
            <dt>Expires</dt>
            <dd>{date(new Date(data.certificate.not_after * 1000).toISOString())}</dd>
            <dt>Issuer</dt>
            <dd>{data.certificate.issuer}</dd>
          </dl>
          {data.settings.tls_error && <Notice error>{data.settings.tls_error}</Notice>}
          <a className="text-button" href="#admin/security">
            Manage security
            <Icon name="chevron" size={15} />
          </a>
        </section>
        <section className="card">
          <div className="card-heading">
            <Icon name="globe" />
            <h2>Your server identity</h2>
          </div>
          <dl className="details">
            <dt>Mail domain</dt>
            <dd>{data.settings.primary_domain || 'None yet'}</dd>
            <dt>Time zone</dt>
            <dd>{data.settings.timezone}</dd>
            <dt>Alerts</dt>
            <dd>{data.settings.notification_email || 'Off'}</dd>
            <dt>Version</dt>
            <dd>{data.version}</dd>
          </dl>
          <a className="text-button" href="#admin/domains">
            View domains and DNS
            <Icon name="chevron" size={15} />
          </a>
        </section>
      </div>
      <CloudflareConnection notify={notify} />
    </>
  );
}
function Security({
  settings,
  certificate,
  notify,
  saved,
}: {
  settings: Settings;
  certificate: Overview['certificate'];
  saved: () => void;
  notify: (message: string, error?: boolean) => void;
}) {
  const [mode, setMode] = useState(settings.tls_mode);
  const automatic = mode === 'automatic';
  return (
    <>
      <div className="section-heading">
        <div>
          <h1>Security</h1>
          <p>Management access, server identity and trusted TLS.</p>
        </div>
      </div>
      {settings.tls_error && <Notice error>{settings.tls_error}</Notice>}
      <ManagementAccess saved={saved} />
      <div className="settings-grid">
        <section className="card">
          <h2>Identity & renewal</h2>
          <ActionForm
            action={async (data) => {
              await api('/api/admin/identity', 'PUT', {
                hostname: text(data, 'hostname'),
                timezone: text(data, 'timezone'),
                notification_email: text(data, 'notification_email'),
                tls_mode: mode,
                accept_acme_terms: data.get('terms') === 'on',
              });
            }}
            done={saved}
          >
            <Field label="Server hostname">
              <input name="hostname" defaultValue={settings.hostname} required />
            </Field>
            <TimeZone value={settings.timezone} />
            <Alerts value={settings.notification_email} />
            <Field label="Certificate mode">
              <select value={mode} onChange={(event) => setMode(event.target.value)}>
                <option value="automatic">Automatic · Let’s Encrypt</option>
                <option value="manual">Manual</option>
                <option value="later">Configure later</option>
              </select>
            </Field>
            {automatic && (
              <>
                <p className="hint">
                  Point the server and any separate webmail hostname here. Automatic HTTP validation
                  needs public TCP port 80.
                </p>
                <label className="checkbox">
                  <input
                    name="terms"
                    type="checkbox"
                    required
                    defaultChecked={settings.tls_mode === 'automatic'}
                  />
                  I accept the{' '}
                  <a href="https://letsencrypt.org/repository/" target="_blank" rel="noreferrer">
                    Let’s Encrypt terms
                  </a>
                  .
                </label>
              </>
            )}
          </ActionForm>
          {settings.notification_email && (
            <button
              className="text-button"
              onClick={async () => {
                try {
                  await api('/api/admin/alerts/test', 'POST');
                  notify('Test notification queued for ' + settings.notification_email);
                } catch (error) {
                  notify(error instanceof Error ? error.message : 'Could not send test.', true);
                }
              }}
            >
              Send test to {settings.notification_email}
            </button>
          )}
        </section>
        <section className="card">
          <h2>Current certificate</h2>
          <dl className="details">
            <dt>Status</dt>
            <dd>{settings.tls_status}</dd>
            <dt>Names</dt>
            <dd>{certificate.names.join(', ')}</dd>
            <dt>Expires</dt>
            <dd>{date(new Date(certificate.not_after * 1000).toISOString())}</dd>
            <dt>Issuer</dt>
            <dd>{certificate.issuer}</dd>
          </dl>
          <p className="hint">
            Clients must trust the certificate issuer and its names must include the hostname they
            connect to.
          </p>
        </section>
      </div>
      <section className="card">
        <h2>Install a certificate</h2>
        <p className="muted">
          Upload a PEM certificate chain covering the server and any separate webmail hostname, plus
          its matching private key. This switches certificate management to manual mode.
        </p>
        <ActionForm
          action={async (data) => {
            await api('/api/admin/tls', 'POST', {
              certificate: String(data.get('certificate') || ''),
              private_key: String(data.get('key') || ''),
            });
          }}
          done={saved}
          submit="Install certificate"
        >
          <div className="form-grid">
            <Field label="Certificate chain (PEM)">
              <textarea
                name="certificate"
                required
                rows={7}
                spellCheck={false}
                autoComplete="off"
              />
            </Field>
            <Field label="Private key (PEM)">
              <textarea name="key" required rows={7} spellCheck={false} autoComplete="off" />
            </Field>
          </div>
        </ActionForm>
      </section>
    </>
  );
}
function Queue({
  notify,
  review,
}: {
  notify: (message: string, error?: boolean) => void;
  review: boolean;
}) {
  const [epoch, setEpoch] = useState(0);
  const domain = useDomain();
  const [view, setView] = useState(review ? 'review' : 'all');
  const [offset, setOffset] = useState(0);
  const data = useLoad(
    () =>
      api<QueueItem[]>(
        `/api/admin/queue?domain=${encodeURIComponent(domain)}&view=${view}&offset=${offset}`,
      ),
    [epoch, view, offset],
  );
  async function action(item: QueueItem, kind: 'retry' | 'restore') {
    if (
      kind === 'restore' &&
      !confirm(textLabel('Restore the original message to the responsible inbox?'))
    )
      return;
    if (
      kind === 'retry' &&
      item.retryable &&
      !item.held &&
      !confirm(textLabel('Start a new delivery attempt to this recipient?'))
    )
      return;
    try {
      await api(`/api/admin/queue/${item.id}/${kind}`, 'POST');
      setEpoch((e) => e + 1);
      notify(kind === 'restore' ? textLabel('Message restored.') : textLabel('Retry scheduled.'));
    } catch (reason) {
      notify(
        reason instanceof Error ? reason.message : textLabel('Could not update the delivery.'),
        true,
      );
    }
  }

  return (
    <>
      <div className="section-heading">
        <div>
          <h1>Delivery queue</h1>
          <div className="tabline">
            {(
              [
                ['all', textLabel('Recent')],
                ['active', textLabel('Pending')],
                ['review', textLabel('Outbound review')],
                ['failed', textLabel('Failed deliveries')],
                ['expired', textLabel('Expired')],
              ] as const
            ).map(([v, label]) => (
              <button
                key={v}
                className={view === v ? 'button' : 'text-button'}
                aria-pressed={view === v}
                onClick={() => {
                  setView(v);
                  setOffset(0);
                }}
              >
                {label}
              </button>
            ))}
          </div>
        </div>
        <button className="button" onClick={() => setEpoch(epoch + 1)}>
          <Icon name="refresh" size={17} />
          Refresh
        </button>
      </div>
      {data.error && <Notice error>{data.error}</Notice>}
      {data.loading ? (
        <Loading />
      ) : (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Recipient</th>
                <th>Status</th>
                <th>Attempts</th>
                <th>Next attempt / detail</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {data.data?.map((item) => (
                <tr key={item.id}>
                  <td>
                    <strong>{item.recipient}</strong>
                    <small>From {item.from || '(return address empty)'}</small>
                  </td>
                  <td>
                    <span
                      className={`pill ${item.status === 'delivered' ? 'positive' : item.status !== 'pending' ? 'negative' : ''}`}
                    >
                      {item.review ??
                        (item.held
                          ? item.status !== 'pending'
                            ? 'failure notice held'
                            : 'held'
                          : item.status)}
                    </span>
                  </td>
                  <td>{item.attempts}</td>
                  <td>
                    <span>
                      {item.status === 'pending' && !item.review
                        ? date(item.next_attempt)
                        : date(item.created_at)}
                    </span>
                    {item.until && item.recoverable && (
                      <small>Recover until {date(item.until)}</small>
                    )}
                    {item.error && <small className="queue-error">{item.error}</small>}
                  </td>
                  <td>
                    {item.review && item.review !== 'cancelling' && (
                      <a href="#admin/spam">Review</a>
                    )}
                    {!item.review && (item.status === 'pending' || item.held || item.retryable) && (
                      <button className="text-button" onClick={() => action(item, 'retry')}>
                        {item.held
                          ? item.status !== 'pending'
                            ? 'Release failure notice'
                            : 'Release hold and retry'
                          : 'Retry now'}
                      </button>
                    )}
                    {item.recoverable && !item.restored && (
                      <button className="text-button" onClick={() => action(item, 'restore')}>
                        Restore to inbox
                      </button>
                    )}
                    {item.restored && <small>Restored</small>}
                    {item.retried && <small>Retried</small>}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          <div className="tabline">
            {offset > 0 && (
              <button className="text-button" onClick={() => setOffset(offset - 1000)}>
                Previous
              </button>
            )}
            {data.data?.length === 1000 && (
              <button className="text-button" onClick={() => setOffset(offset + 1000)}>
                Next
              </button>
            )}
          </div>
          {!data.data?.length && <Empty icon="send" title="Nothing waiting here." />}
        </div>
      )}
    </>
  );
}
