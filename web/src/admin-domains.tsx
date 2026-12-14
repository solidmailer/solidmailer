import { useState } from 'react';
import { api } from './api';
import { bytes } from './api';
import { ActionForm, Empty, Field, Icon, Loading, Modal, Notice, text, useLoad } from './ui';
import { DnsIdentity } from './admin-integrations';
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
  const [epoch, setEpoch] = useState(0);
  const [adding, setAdding] = useState(false);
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
      ) : (
        <div className="domain-grid">
          {domains.data?.map((domain) => (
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
                  </>
                )}{' '}
              </div>
            </section>
          ))}
        </div>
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
        <Modal title="Add mail domain" close={() => setAdding(false)}>
          <p className="muted">
            solidMailer will generate a signing key and create default addresses for this domain.
          </p>
          <ActionForm
            action={async (data) => {
              await api('/api/admin/domains', 'POST', { name: text(data, 'name') });
            }}
            done={() => {
              notify('Domain added. Publish its DNS records before using it for public mail.');
              setAdding(false);
              setEpoch(epoch + 1);
            }}
          >
            <Field label="Domain name">
              <input name="name" placeholder="example.com" required autoFocus />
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
