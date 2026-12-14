import { useState } from 'react';
import { api } from './api';
import { ActionForm, Field, Loading, Notice, useLoad } from './ui';

export function CloudflareConnection({
  notify,
}: {
  notify: (message: string, error?: boolean) => void;
}) {
  const [epoch, setEpoch] = useState(0);
  const [token, setToken] = useState('');
  const status = useLoad(
    () =>
      api<{ connected: boolean; updated_at: string | null }>('/api/admin/integrations/cloudflare'),
    [epoch],
  );
  return (
    <section className="card">
      <h2>Connect external APIs</h2>
      <div className="card-heading">
        <h3>Cloudflare</h3>
        <span className={`pill ${status.data?.connected ? 'positive' : ''}`}>
          {status.data?.connected ? 'Connected' : 'Not connected'}
        </span>
      </div>
      <p>Connect an API token to check DNS and add missing mail records for your domains.</p>
      <p className="hint">
        Create a token with Zone Read and DNS Edit permissions, limited to the zones for your mail
        domains and server hostname.
      </p>
      <a href="https://dash.cloudflare.com/profile/api-tokens" target="_blank" rel="noreferrer">
        Create a Cloudflare API token
      </a>
      {status.error && <Notice error>{status.error}</Notice>}
      {status.loading ? (
        <Loading />
      ) : (
        <ActionForm
          action={async () => {
            await api('/api/admin/integrations/cloudflare', 'PUT', { token });
            setToken('');
            setEpoch((v) => v + 1);
          }}
          done={() => notify('Cloudflare connection saved.')}
          submit={status.data?.connected ? 'Replace Cloudflare token' : 'Connect Cloudflare'}
        >
          <Field label="Cloudflare API token">
            <input
              type="password"
              value={token}
              onChange={(event) => setToken(event.target.value)}
              autoComplete="new-password"
              maxLength={4096}
              required
            />
          </Field>
          <p className="hint">
            The token is encrypted on the server and is never returned to the browser. Review DNS
            changes in Domains before applying them.
          </p>
        </ActionForm>
      )}
      {status.data?.connected && (
        <button
          className="text-button danger-text"
          onClick={async () => {
            try {
              await api('/api/admin/integrations/cloudflare', 'DELETE');
              setToken('');
              setEpoch((v) => v + 1);
              notify('Cloudflare disconnected.');
            } catch (error) {
              notify(error instanceof Error ? error.message : 'Disconnect failed.', true);
            }
          }}
        >
          Disconnect Cloudflare
        </button>
      )}
    </section>
  );
}

export function DnsIdentity({ saved }: { saved: () => void }) {
  const settings = useLoad(
    () => api<{ ipv4: string | null; ipv6: string | null }>('/api/admin/dns-identity'),
    [],
  );
  return (
    <>
      <p>
        Enter the public VPS addresses that your mail hostname should use. IPv6 is optional and
        needs its own reverse DNS before use.
      </p>
      {settings.error && <Notice error>{settings.error}</Notice>}
      {settings.loading ? (
        <Loading />
      ) : (
        settings.data && (
          <ActionForm
            action={async (form) => {
              await api('/api/admin/dns-identity', 'PUT', {
                ipv4: String(form.get('ipv4') || '').trim() || null,
                ipv6: String(form.get('ipv6') || '').trim() || null,
              });
            }}
            done={saved}
            submit="Save DNS settings"
          >
            <Field label="Public server IPv4">
              <input
                name="ipv4"
                defaultValue={settings.data.ipv4 || ''}
                placeholder="203.0.113.10"
                autoComplete="off"
              />
            </Field>
            <Field label="Public server IPv6 (optional)">
              <input
                name="ipv6"
                defaultValue={settings.data.ipv6 || ''}
                placeholder="2001:db8::10"
                autoComplete="off"
              />
            </Field>
          </ActionForm>
        )
      )}
    </>
  );
}
