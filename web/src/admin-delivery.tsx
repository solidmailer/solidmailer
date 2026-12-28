import { useDomain } from './admin-shell';
import { Managed, Presets, TestScanner, Entries, lines } from './protection';
import { Protection } from './admin-safety';
import { useState } from 'react';
import { api, date } from './api';
import { ActionForm, Field, Modal, Notice, text, useLoad } from './ui';
import { ListFields, lists } from './personal';
import type { Lists } from './personal';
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
import { DomainDnsCheck } from './admin-domain-check';
import type { Domain } from './admin-domains';
import { Reputation } from './admin-monitor';
interface Screening extends Lists {
  lock_scores: boolean;
  disabled_groups: string[];
  trusted_ips: string[];
  denied_ips: string[];
  rspamd: boolean;
  rspamd_port: number;
  dmarc: string;
  defer_on_error: boolean;
  reject_spf: boolean;
  reject_dkim: boolean;
  retention_days: number;
  hold_score: number;
  reject_score: number;
}
export function Spam({ notify }: { notify: Notify }) {
  const panel = usePanel<Screening>('spam', notify);
  const reports = usePanel<Row[]>('spam/reports', notify);
  const data = panel.data;
  if (!data) return <Pending error={panel.error} />;
  return (
    <>
      <Title action={<a href="#admin/rules">Domain and mailbox policies</a>}>Rspamd</Title>
      <section className="card">
        <a href="#admin/protection">Scanner health and activity</a>
      </section>
      <Protection notify={notify} />
      <section className="card">
        <ActionForm
          action={async (f) => {
            await api(root + 'spam', 'PUT', {
              lock_scores: f.has('lock'),
              trusted_ips: lines(f, 'trusted_ips'),
              denied_ips: lines(f, 'denied_ips'),
              disabled_groups: ['bayes', 'fuzzy', 'rbl', 'surbl'].filter((g) => !f.has(g)),
              dmarc: text(f, 'dmarc'),
              rspamd: f.has('rspamd'),
              defer_on_error: f.has('defer'),
              reject_spf: f.has('spf'),
              reject_dkim: f.has('dkim'),
              rspamd_port: Number(f.get('port')),
              retention_days: Number(f.get('retention')),
              hold_score: Number(f.get('hold')),
              reject_score: Number(f.get('reject')),
              ...lists(f),
            });
            panel.refresh();
            notify('Filtering settings saved.');
          }}
        >
          <h2>Authentication</h2>
          <Field label="DMARC">
            <select name="dmarc" defaultValue={data.dmarc}>
              <option value="monitor">Monitor</option>
              <option value="enforce">Apply sender policy</option>
            </select>
          </Field>
          <div className="inline-actions">
            <Check name="spf" label="Reject SPF failures" on={data.reject_spf} />
            <Check name="dkim" label="Reject DKIM failures" on={data.reject_dkim} />
          </div>
          <h2>Optional scanners</h2>
          <div className="inline-actions">
            <Check name="rspamd" label="Local Rspamd" on={data.rspamd} />
            <Check name="defer" label="Defer on scanner error" on={data.defer_on_error} />
          </div>
          <p className="hint">
            Install scanners before enabling them. <a href="#admin/monitor">Check status</a>
          </p>
          <details>
            <summary>Thresholds &amp; exceptions</summary>
            <div className="pair">
              <NumberField
                name="port"
                label="Rspamd port"
                value={data.rspamd_port}
                min={1024}
                max={65535}
              />
              <NumberField
                name="retention"
                label="Quarantine days"
                value={data.retention_days}
                min={1}
                max={90}
              />
            </div>
            <Presets />
            <small>Junk / quarantine / reject. Explicit engine rejections take priority.</small>
            <ListFields data={data} />
            <Check
              name="lock"
              label="Lock spam thresholds for all recipients"
              on={data.lock_scores}
            />
            <div className="pair">
              <Entries
                name="trusted_ips"
                label="Trust IPs for spam scores"
                values={data.trusted_ips}
              />
              <Entries name="denied_ips" label="Block IPs" values={data.denied_ips} />
            </div>
            <div className="pair">
              <NumberField
                name="hold"
                label="Quarantine score"
                value={data.hold_score}
                step="any"
              />
              <NumberField
                name="reject"
                label="Reject score"
                value={data.reject_score}
                step="any"
              />
            </div>
          </details>
          <details>
            <summary>Rspamd groups</summary>
            <p className="hint">
              Use the enabled groups available in your local Rspamd installation.
            </p>
            {['bayes', 'fuzzy', 'rbl', 'surbl'].map((g, i) => (
              <Check
                key={g}
                name={g}
                label={
                  ['Bayesian classification', 'Fuzzy matching', 'DNS reputation', 'URL reputation'][
                    i
                  ]
                }
                on={!data.disabled_groups?.includes(g)}
              />
            ))}
          </details>
        </ActionForm>
      </section>
      <Managed engine="rspamd" notify={notify} />
      <TestScanner engine="rspamd" target={{ domain: '' }} />
      <section className="card">
        <h2>Mailbox feedback</h2>
        {reports.data ? (
          <Table
            rows={reports.data}
            labels={{ sender: 'Sender', spam: 'Spam', legitimate: 'Safe', latest: 'Last report' }}
          />
        ) : (
          <Pending error={reports.error} />
        )}
      </section>
    </>
  );
}
interface Held {
  antivirus_hold: boolean;
  id: string;
  subject: string;
  sender: string;
}
export function Quarantine({ notify }: { notify: Notify }) {
  const [query, apply] = useState('');
  const panel = usePanel<Held[]>(
    'quarantine?domain=' + encodeURIComponent(useDomain()) + '&query=' + encodeURIComponent(query),
    notify,
  );
  function review(r: Held, release: boolean) {
    if (
      !confirm(
        release
          ? `Deliver “${r.subject}” to its local recipients?`
          : `Permanently remove “${r.subject}”?`,
      )
    )
      return;
    void panel.act(
      () => api(root + 'quarantine/' + r.id, 'POST', { release }),
      release ? 'Released.' : 'Removed.',
    );
  }
  return (
    <>
      <Title>Quarantine</Title>
      <section className="card">
        <form
          className="inline-actions"
          onSubmit={(e) => {
            e.preventDefault();
            apply(text(new FormData(e.currentTarget), 'q'));
            panel.refresh();
          }}
        >
          <input
            aria-label="Search quarantine"
            name="q"
            placeholder="Address, subject or ID"
            type="search"
          />
          <button className="button">Search</button>
        </form>
        {panel.data ? (
          <Table
            rows={panel.data}
            empty="Quarantine is empty."
            labels={{
              created_at: 'Time',
              sender: 'Sender',
              recipients: 'Recipients',
              subject: 'Subject',
              message_id: 'Message ID',
              score: 'Score',
              reason: 'Reason',
            }}
            actions={(r) => (
              <>
                <button className="text-button" onClick={() => review(r, true)}>
                  {r.antivirus_hold ? 'Rescan and release' : 'Release'}
                </button>
                <button className="text-button danger-text" onClick={() => review(r, false)}>
                  Delete
                </button>
              </>
            )}
          />
        ) : (
          <Pending error={panel.error} />
        )}
      </section>
    </>
  );
}
interface Relay {
  host: string;
  port: number;
  username?: string;
  implicit_tls: boolean;
}
interface Transport {
  settings: {
    sts: boolean;
    dane: boolean;
    send_reports: boolean;
    strict_tls: boolean;
    relay?: Relay;
  };
  file_relay: boolean;
  file_strict: boolean;
  published: {
    domain: string;
    mode: string;
    max_age: number;
    reports: boolean;
    revision: string;
  }[];
  tls: Row[];
  received: Row[];
}
export function Routing({ notify }: { notify: Notify }) {
  const panel = usePanel<Transport>('transport', notify);
  const [relay, choose] = useState<boolean>();
  if (!panel.data) return <Pending error={panel.error} />;
  const s = panel.data.settings,
    r = s.relay,
    on = relay ?? !!r;
  return (
    <section className="card">
      <h2>Outbound transport</h2>
      {(panel.data.file_relay || panel.data.file_strict) && (
        <Notice>Server configuration also sets an outbound policy.</Notice>
      )}
      <ActionForm
        key={JSON.stringify(s)}
        action={async (f) => {
          await api(root + 'transport', 'PUT', {
            sts: f.has('sts'),
            dane: f.has('dane'),
            send_reports: f.has('send_reports'),
            strict_tls: f.has('strict_tls'),
            relay: on
              ? {
                  host: text(f, 'host'),
                  port: Number(f.get('port')),
                  username: text(f, 'username') || null,
                  password: secret(f, 'password') || null,
                  implicit_tls: f.has('implicit_tls'),
                }
              : null,
          });
          panel.refresh();
          notify('Outbound transport saved.');
        }}
      >
        <div className="inline-actions">
          <Check name="sts" label="Honor MTA-STS" on={s.sts} />
          <Check name="dane" label="Check DANE" on={s.dane} />
          <Check name="strict_tls" label="Require TLS" on={s.strict_tls} />
          <Check name="send_reports" label="Send daily TLS reports" on={s.send_reports} />
        </div>
        <label className="checkbox">
          <input type="checkbox" checked={on} onChange={(e) => choose(e.target.checked)} /> Use an
          outbound relay
        </label>
        {on && (
          <>
            <div className="pair">
              <Field label="Relay host">
                <input name="host" required defaultValue={r?.host} />
              </Field>
              <NumberField name="port" label="Port" value={r?.port ?? 587} min={1} max={65535} />
              <Field label="Username">
                <input name="username" autoComplete="off" defaultValue={r?.username || ''} />
              </Field>
              <Password name="password" label="Relay password" />
            </div>
            <Check name="implicit_tls" on={r?.implicit_tls} label="Implicit TLS" />
          </>
        )}
      </ActionForm>
    </section>
  );
}
interface Report {
  rotation: { active: string; selector?: string; public_key: string; retire_at?: string };
  reports: Row[];
}
function DomainPolicy({
  domain,
  notify,
  t,
  refresh,
}: {
  domain: string;
  notify: Notify;
  t: Transport;
  refresh: () => void;
}) {
  const reputation = usePanel<Report>('reputation/' + domain, notify);
  const [checkDns, check] = useState(false);
  const d = t.published.find((p) => p.domain === domain);
  const r = reputation.data?.rotation;
  const rotate = (action: string) =>
    reputation.act(
      () => api(root + 'reputation/' + domain + '/dkim/' + action, 'POST'),
      'DKIM updated.',
    );
  return (
    <>
      <section className="card">
        <div className="card-heading">
          <h2>{domain}</h2>
          <button className="button" onClick={() => check(true)}>
            Check DNS &amp; PTR
          </button>
          <a href="#admin/certificates">TLS</a>
        </div>
        {checkDns && (
          <Modal wide title={domain} close={() => check(false)}>
            <DomainDnsCheck notify={notify} domain={domain} cloudflare={false} />
          </Modal>
        )}
        <details>
          <summary>Publish MTA-STS &amp; TLS-RPT</summary>
          <ActionForm
            key={d?.revision}
            action={async (f) => {
              await api(root + 'transport/' + domain, 'PUT', {
                mode: text(f, 'mode'),
                max_age: Number(f.get('max_age')),
                reports: f.has('reports'),
              });
              notify('Policy saved. Review certificates and DNS.');
              refresh();
            }}
          >
            <div className="pair">
              <Field label="MTA-STS">
                <select name="mode" defaultValue={d?.mode || 'testing'}>
                  <option value="none">None</option>
                  <option value="testing">Testing</option>
                  <option value="enforce">Enforce</option>
                </select>
              </Field>
              <NumberField
                name="max_age"
                label="Lifetime (seconds)"
                value={d?.max_age ?? 86400}
                max={31557600}
              />
            </div>
            <Check name="reports" on={d?.reports} label="Request TLS reports" />
            <p>Configure DNS and a trusted certificate for mta-sts.{domain} before enforcement.</p>
          </ActionForm>
        </details>
        {r ? (
          <details>
            <summary>DKIM rotation · {r.active}</summary>
            {!r.selector || (r.retire_at && Date.parse(r.retire_at) < Date.now()) ? (
              <button className="button" onClick={() => void rotate('stage')}>
                Stage new key
              </button>
            ) : (
              <>
                <pre className="command">
                  {r.selector}._domainkey.{domain}
                  {'\n'}v=DKIM1; k=rsa; p={r.public_key}
                </pre>
                {r.retire_at ? (
                  <p>Keep this record until {date(r.retire_at)}.</p>
                ) : (
                  <div className="inline-actions">
                    <button className="button" onClick={() => void rotate('activate')}>
                      Verify DNS and activate
                    </button>
                    <button className="text-button" onClick={() => void rotate('cancel')}>
                      Cancel rotation
                    </button>
                  </div>
                )}
              </>
            )}
          </details>
        ) : (
          <Pending error={reputation.error} />
        )}
        <details>
          <summary>DMARC aggregate reports</summary>
          <label className="button attachment-picker">
            Import report
            <input
              type="file"
              accept=".xml,.gz,.zip"
              onChange={(e) => {
                const file = e.target.files?.[0];
                if (file)
                  void reputation.act(
                    () => api(root + 'reputation/' + domain + '/report', 'POST', file),
                    'Report imported.',
                  );
                e.target.value = '';
              }}
            />
          </label>
          <Table
            rows={reputation.data?.reports || []}
            labels={{
              reporter: 'Reporter',
              period_end: 'Period end',
              total: 'Messages',
              passed: 'Passed',
            }}
          />
        </details>
      </section>
    </>
  );
}
export function Deliverability({ notify }: { notify: Notify }) {
  const transport = usePanel<Transport>('transport', notify);
  const stats = usePanel<{ destinations: Row[] }>(
    'traffic/stats?domain=' + encodeURIComponent(useDomain()),
    notify,
  );
  const domains = useLoad(() => api<Domain[]>(root + 'domains'), []);
  const [name, pick] = useState(useDomain());
  const domain = name || domains.data?.[0]?.name;
  const t = transport.data;
  if (!t || !domains.data) return <Pending error={transport.error || domains.error} />;
  return (
    <>
      <Title
        action={
          domain && (
            <select value={domain} aria-label="Domain" onChange={(e) => pick(e.target.value)}>
              {domains.data.map((d) => (
                <option key={d.name}>{d.name}</option>
              ))}
            </select>
          )
        }
      >
        Deliverability
      </Title>
      {domain ? (
        <DomainPolicy
          key={domain}
          domain={domain}
          notify={notify}
          t={t}
          refresh={transport.refresh}
        />
      ) : (
        <section className="card">
          <a href="#admin/domains">Add a mail domain</a>
        </section>
      )}
      <section className="card">
        <h2>External delivery test</h2>
        <ActionForm
          submit="Send test email"
          action={async (f) => {
            await api(root + 'delivery-test', 'POST', { email: text(f, 'email') });
            notify('Test queued. Check message tracking.');
          }}
        >
          <Field label="External recipient">
            <input name="email" required type="email" />
          </Field>
        </ActionForm>
      </section>
      {stats.data && <Reputation rows={stats.data.destinations} />}
      <section className="card">
        <details>
          <summary>Outbound TLS results</summary>
          <Table
            rows={t.tls}
            labels={{
              day: 'Day',
              domain: 'Domain',
              mx: 'MX',
              policy: 'Policy',
              result: 'Result',
              count: 'Count',
            }}
          />
        </details>
        <details>
          <summary>Received TLS reports</summary>
          <Table
            rows={t.received}
            labels={{
              received_at: 'Received',
              domain: 'Domain',
              reporter: 'Reporter',
              successes: 'Successful',
              failures: 'Failed',
            }}
          />
        </details>
        <a href="#admin/settings">Configure outbound transport</a>
      </section>
    </>
  );
}
