import { useState } from 'react';
import { api, type User } from './api';
import { ActionForm, Field } from './ui';
import {
  ProtocolChoices,
  CredentialInfo,
  type Credential,
  type ClientPolicy,
} from './client-access';
import { Loading, Notice, useLoad } from './ui';
interface Protocol {
  name: string;
  enabled: boolean;
  port?: number;
  ports?: number[];
  bind?: string;
  security: string;
  purpose: string;
  path?: string;
}
interface Info {
  hostname: string;
  webmail: string;
  protocols: Protocol[];
  username: string;
  password: string;
  exchange_enabled: boolean;
}
export function AdminProtocols() {
  const data = useLoad(() => api<Info>('/api/admin/protocols'), []);
  return (
    <>
      <div className="section-heading">
        <div>
          <h1>Protocols</h1>
          <p>Connection details from this server’s configured listeners.</p>
        </div>
      </div>
      {data.error && <Notice error>{data.error}</Notice>}
      {data.loading ? (
        <Loading />
      ) : (
        data.data && (
          <>
            <Access />
            <section className="card">
              <h2>Connect an email client</h2>
              <dl className="details">
                <dt>Server</dt>
                <dd>{data.data.hostname}</dd>
                <dt>Username</dt>
                <dd>{data.data.username}</dd>
                <dt>Password</dt>
                <dd>{data.data.password}</dd>
              </dl>
              <p>
                Choose IMAP with implicit TLS for incoming mail and SMTP submission with implicit
                TLS or STARTTLS for outgoing mail. Use the actual ports listed below.
              </p>
              <a href={data.data.webmail + '#settings'} target="_blank" rel="noopener noreferrer">
                Open webmail settings
              </a>
            </section>
            <div className="domain-grid">
              {data.data.protocols.map((p) => (
                <section className="card" key={p.name}>
                  <div className="card-heading">
                    <h2>{p.name}</h2>
                    <span className={`pill ${p.enabled ? 'positive' : ''}`}>
                      {p.enabled ? 'Configured' : 'Disabled'}
                    </span>
                  </div>
                  <p>{p.purpose}</p>
                  <dl className="details">
                    <dt>Security</dt>
                    <dd>{p.security}</dd>
                    <dt>TCP port</dt>
                    <dd>{p.port ?? p.ports?.join(', ') ?? 'Disabled'}</dd>
                    {p.bind && (
                      <>
                        <dt>Bind address</dt>
                        <dd>{p.bind}</dd>
                      </>
                    )}
                  </dl>
                  {p.path && (
                    <pre className="command">{`https://${data.data!.hostname}${p.ports?.[0] && p.ports[0] !== 443 ? ':' + p.ports[0] : ''}${p.path}`}</pre>
                  )}
                </section>
              ))}
            </div>
            <p className="hint">
              Configured ports must also be allowed in the VPS and provider firewalls. This page
              does not test external reachability. Start with the discovery URLs for CalDAV and
              CardDAV; clients discover their own collections after login.
            </p>
            {!data.data.exchange_enabled && (
              <p className="hint">Microsoft Exchange compatibility is not enabled in this build.</p>
            )}
          </>
        )
      )}
    </>
  );
}

type AccessInfo = { policy: ClientPolicy; credentials: Credential[] };
function Access() {
  const [owner, setOwner] = useState('');
  const [version, setVersion] = useState(0);
  const [notice, setNotice] = useState('');
  const [error, setError] = useState('');
  const users = useLoad(() => api<User[]>('/api/admin/users'), []);
  const path = '/api/admin/protocols/access' + (owner ? '?mailbox=' + owner : '');
  const data = useLoad(() => api<AccessInfo>(path), [path, version]);
  const policy = data.data?.policy;
  const credentials = data.data?.credentials || [];
  const name = users.data?.find((u) => u.id === owner)?.email;
  async function revoke(item?: Credential) {
    if (
      !owner ||
      !name ||
      !window.confirm(
        item ? `Revoke “${item.label}” for ${name}?` : `Revoke every app password for ${name}?`,
      )
    )
      return;
    setError('');
    setNotice('');
    try {
      await api('/api/admin/protocols/credentials/' + owner + '/' + (item?.id ?? 'all'), 'DELETE');
      setVersion((v) => v + 1);
      setNotice(item ? 'App password revoked.' : 'App passwords revoked.');
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'Unable to revoke app passwords.');
    }
  }
  return (
    <section className="card client-policy">
      <h2>Client access</h2>
      <p className="muted">
        Server limits apply to all mailboxes. Webmail and incoming delivery stay available.
      </p>
      <Field label="Apply to">
        <select
          value={owner}
          onChange={(e) => {
            setOwner(e.target.value);
            setNotice('');
            setError('');
          }}
        >
          <option value="">Entire server</option>
          {users.data?.map((user) => (
            <option key={user.id} value={user.id}>
              {user.email}
            </option>
          ))}
        </select>
      </Field>
      {(data.error || users.error || error) && (
        <Notice error>{data.error || users.error || error}</Notice>
      )}
      {data.loading ? (
        <Loading />
      ) : (
        policy && (
          <ActionForm
            key={path + version}
            submit="Save client access"
            action={async (form) => {
              setError('');
              setNotice('');
              const protocols = form.getAll('protocol');
              const app_only = form.has('app_only');
              if (
                !protocols.length &&
                !window.confirm('Block all native clients for this selection?')
              )
                throw new Error('Access unchanged.');
              await api(path, 'PUT', { protocols, app_only });
            }}
            done={() => {
              setNotice(
                !owner
                  ? 'Client access saved. Review discovery DNS records if you changed protocols.'
                  : 'Client access saved.',
              );
              setVersion((v) => v + 1);
            }}
          >
            <ProtocolChoices selected={policy.protocols} />
            <label className="checkbox">
              <input type="checkbox" name="app_only" defaultChecked={policy.app_only} />
              Require app passwords
            </label>
          </ActionForm>
        )
      )}
      {notice && <Notice>{notice}</Notice>}
      {owner && !!credentials.length && (
        <details>
          <summary>App passwords ({credentials.length})</summary>
          <div className="credential-list">
            {credentials.map((item) => (
              <div key={item.id}>
                <CredentialInfo item={item} />
                <button className="text-button danger-text" onClick={() => void revoke(item)}>
                  Revoke
                </button>
              </div>
            ))}
          </div>
          <button className="button danger-text" onClick={() => void revoke()}>
            Revoke all app passwords
          </button>
        </details>
      )}
    </section>
  );
}
