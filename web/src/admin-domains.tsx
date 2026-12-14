import { useState } from 'react';
import { api } from './api';
import type { User } from './api';
import { ActionForm, Empty, Field, Icon, Loading, Modal, Notice, text, useLoad } from './ui';
import { DnsIdentity } from './admin-integrations';
import { DomainDnsCheck } from './admin-domain-check';
export interface Domain {
  name: string;
  active: boolean;
  dkim_selector: string;
  dkim_public_key: string;
}
export function AdminDomains({
  hostname,
  notify,
}: {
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
        <div className="form-actions">
          <button className="button" onClick={() => setIdentity(true)}>
            DNS settings
          </button>
          <button className="button primary" onClick={() => setAdding(true)}>
            <Icon name="plus" size={17} />
            Add domain
          </button>
        </div>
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
              <p className="muted">DKIM signing key ready</p>
              <button className="button" onClick={() => setDns(domain)}>
                View DNS records
                <Icon name="chevron" size={16} />
              </button>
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
interface Alias {
  address: string;
  owner_id: string;
  email: string;
}
export function AdminAliases({ notify }: { notify: (message: string, error?: boolean) => void }) {
  const [epoch, setEpoch] = useState(0);
  const [adding, setAdding] = useState(false);
  const data = useLoad(
    async () => ({
      aliases: await api<Alias[]>('/api/admin/aliases'),
      users: await api<User[]>('/api/admin/users'),
    }),
    [epoch],
  );
  return (
    <>
      <div className="section-heading">
        <div>
          <h1>Aliases</h1>
          <p>Additional addresses that deliver to an existing account.</p>
        </div>
        <button className="button primary" onClick={() => setAdding(true)}>
          <Icon name="plus" size={17} />
          Add alias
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
                <th>Alias address</th>
                <th>Delivers to</th>
                <th>
                  <span className="sr-only">Actions</span>
                </th>
              </tr>
            </thead>
            <tbody>
              {data.data?.aliases.map((alias) => (
                <tr key={alias.address}>
                  <td>
                    <strong>{alias.address}</strong>
                  </td>
                  <td>{alias.email}</td>
                  <td>
                    <button
                      className="text-button danger-text"
                      onClick={async () => {
                        if (
                          !window.confirm(
                            `Remove ${alias.address}? Mail to this address will no longer be delivered.`,
                          )
                        )
                          return;
                        try {
                          await api(
                            `/api/admin/aliases/${encodeURIComponent(alias.address)}`,
                            'DELETE',
                          );
                          setEpoch(epoch + 1);
                          notify('Alias removed.');
                        } catch (reason) {
                          notify(
                            reason instanceof Error
                              ? reason.message
                              : 'The alias could not be removed.',
                            true,
                          );
                        }
                      }}
                    >
                      Remove
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          {!data.data?.aliases.length && <Empty icon="link" title="No aliases yet" />}
        </div>
      )}
      {adding && (
        <Modal title="Add alias" close={() => setAdding(false)}>
          <ActionForm
            action={async (form) => {
              await api('/api/admin/aliases', 'POST', {
                address: text(form, 'address'),
                owner_id: text(form, 'owner'),
              });
            }}
            done={() => {
              setAdding(false);
              setEpoch(epoch + 1);
              notify('Alias created.');
            }}
          >
            <Field label="Alias address">
              <input name="address" type="email" required autoFocus />
            </Field>
            <Field label="Deliver to">
              <select name="owner" required>
                {data.data?.users
                  .filter((user) => user.active)
                  .map((user) => (
                    <option key={user.id} value={user.id}>
                      {user.email}
                    </option>
                  ))}
              </select>
            </Field>
          </ActionForm>
        </Modal>
      )}
    </>
  );
}
