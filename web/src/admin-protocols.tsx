import { api } from './api';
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
              <a href="/#settings">Open your profile to create an application password</a>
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
