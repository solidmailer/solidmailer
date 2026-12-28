import { useDomain } from './admin-shell';
import { useState } from 'react';
import { api, type User } from './api';
import { bytes } from './api';
import { ActionForm, Empty, Field, Icon, Loading, Modal, Notice, text, useLoad } from './ui';
import { DnsIdentity } from './admin-integrations';
import { Automation, ServiceRecords } from './admin-operations';
import { DomainDnsCheck } from './admin-domain-check';
export interface Domain {
  name: string;
  active: boolean;
  dkim_selector: string;
  dkim_public_key: string;
  aliases: number;
  mailboxes: number;
  forwarders: number;
  quota_bytes: number;
  used_bytes: number;
  catch_all: string | null;
  plus_addressing: boolean;
  service_addresses: boolean;
}
export function AdminDomains({
  server,
  hostname,
  notify,
}: {
  server: boolean;
  hostname: string;
  notify: (message: string, error?: boolean) => void;
}) {
  const [automation, automate] = useState('');
  const [epoch, setEpoch] = useState(0);
  const scope = useDomain();
  const [adding, setAdding] = useState(location.hash === '#admin/domains//new');
  function closeAdd() {
    setAdding(false);
    if (location.hash === '#admin/domains//new') location.hash = 'admin/domains';
  }
  const [removing, setRemoving] = useState<Domain>();
  const targets = useLoad(async () => (adding ? api<User[]>('/api/admin/users') : []), [adding]);
  const [dns, setDns] = useState<Domain>();
  const [check, setCheck] = useState<{ domain: string; cloudflare: boolean }>();
  const [identity, setIdentity] = useState(false);
  const domains = useLoad(() => api<Domain[]>('/api/admin/domains'), [epoch]);
  return (
    <>
      <div className="section-heading">
        <div>
          <h1>Domains</h1>
          <p>Your mail domains and their signing records.</p>
        </div>
        {server && (
          <div className="form-actions">
            <button className="button" onClick={() => setIdentity(true)}>
              DNS settings
            </button>
            <button className="button primary" onClick={() => setAdding(true)}>
              <Icon name="plus" size={17} />
              Add domain
            </button>
          </div>
        )}
      </div>
      {domains.error && <Notice error>{domains.error}</Notice>}
      {domains.loading ? (
        <Loading />
      ) : domains.data?.length === 0 ? (
        <section className="card">
          <Empty icon="globe" title="No mail domains yet" />
          <p className="muted">
            {server
              ? 'Choose Add domain to start hosting mail. Your administrator username stays the same when you add or remove a domain.'
              : 'A server administrator can grant you access to a domain.'}
          </p>
        </section>
      ) : (
        <div className="domain-grid">
          {domains.data
            ?.filter((d) => !scope || d.name === scope)
            .map((domain) => (
              <section className="card domain-card" key={domain.name}>
                <div className="domain-icon">
                  <Icon name="globe" size={25} />
                </div>
                <h2>{domain.name}</h2>
                <span className={`pill ${domain.active ? 'positive' : ''}`}>
                  {domain.active ? 'Active' : 'Inactive'}
                </span>
                <div className="domain-summary">
                  <strong>
                    {domain.mailboxes} {domain.mailboxes === 1 ? 'mailbox' : 'mailboxes'} ·{' '}
                    {domain.aliases} {domain.aliases === 1 ? 'alias' : 'aliases'} ·{' '}
                    {domain.forwarders} {domain.forwarders === 1 ? 'forwarder' : 'forwarders'}
                  </strong>
                  <span>
                    {bytes(domain.used_bytes)} of {bytes(domain.quota_bytes)} used
                  </span>
                  <progress
                    aria-label="Domain storage"
                    value={domain.used_bytes}
                    max={Math.max(domain.quota_bytes, 1)}
                  />
                  <span>
                    Catch-all {domain.catch_all ? 'on' : 'off'} · Plus addressing{' '}
                    {domain.plus_addressing ? 'on' : 'off'}
                  </span>
                </div>
                {!domain.service_addresses && (
                  <p className="hint">
                    {domain.mailboxes
                      ? 'Review postmaster and abuse routing in Aliases.'
                      : 'The first mailbox will receive unassigned postmaster and abuse mail.'}
                  </p>
                )}
                <div className="domain-buttons">
                  <a className="button primary" href={'#admin/domains/' + domain.name}>
                    Manage domain
                  </a>
                  <a className="button" href={'#admin/domains/' + domain.name + '/add'}>
                    <Icon name="plus" size={15} />
                    Add email
                  </a>
                </div>
                <div className="domain-buttons">
                  <button className="button" onClick={() => setDns(domain)}>
                    View DNS records
                    <Icon name="chevron" size={16} />
                  </button>
                  {server && (
                    <>
                      {' '}
                      <button
                        className="button"
                        onClick={() => setCheck({ domain: domain.name, cloudflare: false })}
                      >
                        Check DNS
                      </button>
                      <button
                        className="button"
                        onClick={() => setCheck({ domain: domain.name, cloudflare: true })}
                      >
                        Check Cloudflare
                      </button>
                      <button className="button" onClick={() => automate(domain.name)}>
                        Automation
                      </button>
                      {!domain.mailboxes && !domain.aliases && !domain.forwarders && (
                        <button className="text-button" onClick={() => setRemoving(domain)}>
                          Remove empty domain
                        </button>
                      )}
                    </>
                  )}{' '}
                </div>
              </section>
            ))}
        </div>
      )}
      {removing && (
        <Modal title="Remove empty domain" close={() => setRemoving(undefined)}>
          <p>
            Server administrators will retain access. The domain’s signing key and delegated
            permissions will be removed.
          </p>
          <ActionForm
            submit="Remove domain"
            action={async (form) => {
              await api('/api/admin/domains/' + removing.name, 'DELETE', {
                confirm: text(form, 'confirm'),
              });
            }}
            done={() => {
              setRemoving(undefined);
              window.dispatchEvent(new Event('solidmailer:domains'));
              setEpoch(epoch + 1);
              notify('Domain removed.');
            }}
          >
            <Field label={'Type ' + removing.name + ' to confirm'}>
              <input required name="confirm" autoComplete="off" />
            </Field>
          </ActionForm>
        </Modal>
      )}
      {automation && (
        <Modal title="Domain automation" close={() => automate('')}>
          <Automation
            domain={automation}
            done={() => {
              automate('');
              notify('Automation updated.');
            }}
          />
        </Modal>
      )}
      {identity && (
        <Modal title="DNS settings" close={() => setIdentity(false)}>
          <DnsIdentity
            saved={() => {
              setIdentity(false);
              notify('DNS settings saved.');
            }}
          />
        </Modal>
      )}
      {check && (
        <Modal
          title={`${check.cloudflare ? 'Cloudflare' : 'DNS check'} for ${check.domain}`}
          wide
          close={() => setCheck(undefined)}
        >
          <DomainDnsCheck domain={check.domain} cloudflare={check.cloudflare} notify={notify} />
        </Modal>
      )}
      {adding && (
        <Modal title="Add mail domain" close={closeAdd}>
          <p className="muted">solidMailer will generate a DKIM signing key for this domain.</p>
          <ActionForm
            action={async (data) => {
              await api('/api/admin/domains', 'POST', {
                name: text(data, 'name'),
                deliver_to: text(data, 'deliver_to') || null,
              });
            }}
            done={() => {
              notify('Domain added. Publish its DNS records before using it for public mail.');
              closeAdd();
              window.dispatchEvent(new Event('solidmailer:domains'));
              setEpoch(epoch + 1);
            }}
          >
            <Field label="Domain name">
              <input name="name" placeholder="example.com" required autoFocus />
            </Field>
            {targets.error && <Notice error>{targets.error}</Notice>}
            <Field
              label="Deliver postmaster and abuse to"
              help="Change these destinations later under Aliases."
            >
              <select name="deliver_to">
                <option value="">First mailbox created on this domain</option>
                {targets.data
                  ?.filter((u) => u.active)
                  .map((u) => (
                    <option key={u.id} value={u.id}>
                      {u.email}
                    </option>
                  ))}
              </select>
            </Field>
          </ActionForm>
        </Modal>
      )}
      {dns && (
        <Modal title={`DNS for ${dns.name}`} wide close={() => setDns(undefined)}>
          <p className="muted">
            Add these records at your DNS provider when this domain is ready for mail. The mail
            hostname must point directly to your server and use DNS-only mode.
          </p>
          <div className="dns-records">
            {[
              {
                type: 'MX',
                name: dns.name,
                value: hostname,
                detail: 'Priority 10 · Activate when incoming SMTP is ready.',
              },
              {
                type: 'TXT',
                name: dns.name,
                value: 'v=spf1 mx ~all',
                detail:
                  'For a domain whose MX hosts are its only senders. Include any additional sending services in the same SPF record.',
              },
              {
                type: 'TXT',
                name: `${dns.dkim_selector}._domainkey.${dns.name}`,
                value: `v=DKIM1; k=rsa; p=${dns.dkim_public_key}`,
                detail: 'DKIM · Public signing key.',
              },
              {
                type: 'TXT',
                name: `_dmarc.${dns.name}`,
                value: 'v=DMARC1; p=none',
                detail: 'Initial monitoring policy. Tighten this after validating your senders.',
              },
            ].map((record) => (
              <div className="dns-record" key={record.name + record.value}>
                <div>
                  <span className="pill">{record.type}</span>
                  <strong>{record.name}</strong>
                </div>
                <pre>{record.value}</pre>
                <small>{record.detail}</small>
                <button
                  className="text-button"
                  onClick={async () => {
                    try {
                      await navigator.clipboard.writeText(record.value);
                      notify('Record copied.');
                    } catch {
                      notify('Select the record text to copy it.', true);
                    }
                  }}
                >
                  Copy value
                </button>
              </div>
            ))}
            {server && dns.active && <ServiceRecords domain={dns.name} />}
          </div>
          <p className="hint">
            Set the server IP’s reverse DNS at your hosting provider to {hostname}. Check that the
            hostname resolves back to that IP.
          </p>
        </Modal>
      )}
    </>
  );
}
