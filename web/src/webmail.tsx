import { useState } from 'react';
import { api } from './api';
import { ActionForm, Field, Loading, Notice, text, useLoad } from './ui';

interface Settings {
  hostname: string;
  url: string;
  enabled: boolean;
  webmail_enabled: boolean;
  username: string;
}

export function webmailSettings(data: FormData, server: string) {
  const dedicated = data.has('standalone');
  const hostname = dedicated
    ? text(data, 'webmail_hostname').toLowerCase().replace(/\.+$/, '')
    : '';
  const enabled = dedicated && data.has('webmail_gate');
  if (dedicated && !hostname) throw new Error('Enter your webmail hostname.');
  if (dedicated && hostname === server.trim().toLowerCase().replace(/\.+$/, ''))
    throw new Error('Use a different hostname for webmail and the server.');
  if (dedicated && hostname === location.hostname.toLowerCase().replace(/\.+$/, ''))
    throw new Error(
      'Open setup or administration on your server hostname or VPS IP before assigning this name to webmail.',
    );
  const password = enabled ? String(data.get('webmail_password') || '') : '';
  if (enabled && password !== data.get('webmail_confirm'))
    throw new Error('The webmail browser passwords do not match.');
  return {
    hostname,
    enabled,
    username: enabled ? text(data, 'webmail_username') : '',
    password: password || undefined,
  };
}

export function WebmailFields({ server, initial }: { server: string; initial?: Settings }) {
  const [standalone, setStandalone] = useState(Boolean(initial?.hostname));
  const [enabled, setEnabled] = useState(Boolean(initial?.enabled));
  const proposed = /^(mail|mx\d*|smtp)\.[^.]+\..+/i.test(server)
    ? server.replace(/^[^.]+\./, 'webmail.')
    : '';
  return (
    <>
      <label className="checkbox webmail-choice">
        <input
          type="checkbox"
          name="standalone"
          checked={standalone}
          onChange={(e) => setStandalone(e.target.checked)}
        />
        Use a separate webmail hostname
      </label>
      {standalone ? (
        <>
          <Field
            label="Webmail hostname"
            help="Point this name to the same VPS. All hosted domains share this webmail address."
          >
            <input
              name="webmail_hostname"
              defaultValue={initial?.hostname || proposed}
              placeholder="webmail.example.com"
              required
              maxLength={253}
              autoComplete="off"
              autoCapitalize="none"
              spellCheck={false}
              pattern="[^@\s\/:*]+\.[^@\s\/:*]+"
              title="Enter a hostname without a protocol, wildcard, port or path."
            />
          </Field>
          <label className="checkbox webmail-choice">
            <input
              type="checkbox"
              name="webmail_gate"
              checked={enabled}
              onChange={(e) => setEnabled(e.target.checked)}
            />
            Require an extra webmail password (Basic Auth)
          </label>
          {enabled && (
            <>
              <p className="hint">
                Everyone using webmail shares this browser password. Each person still signs in with
                their own mailbox. Choose different credentials from administration.
              </p>
              <Field label="Webmail browser username">
                <input
                  name="webmail_username"
                  defaultValue={initial?.username}
                  maxLength={128}
                  pattern="[A-Za-z0-9._\-]{1,128}"
                  required
                  autoComplete="off"
                  autoCapitalize="none"
                />
              </Field>
              <div className="setup-pair">
                <Field
                  label={initial?.enabled ? 'New browser password' : 'Webmail browser password'}
                >
                  <input
                    name="webmail_password"
                    type="password"
                    autoComplete="new-password"
                    minLength={12}
                    maxLength={1024}
                    required={!initial?.enabled}
                  />
                </Field>
                <Field label="Confirm browser password">
                  <input
                    name="webmail_confirm"
                    type="password"
                    autoComplete="new-password"
                    minLength={12}
                    maxLength={1024}
                    required={!initial?.enabled}
                  />
                </Field>
              </div>
              <p className="hint">
                Use at least 12 characters.
                {initial?.enabled &&
                  ' Leave both password fields blank to keep your current password.'}
              </p>
            </>
          )}
          {initial?.enabled && !enabled && (
            <p className="hint">Saving removes the shared browser password.</p>
          )}
        </>
      ) : (
        <p className="hint">
          {initial?.hostname
            ? 'Saving returns webmail to the server address and removes its extra browser password.'
            : 'Webmail opens at the server address. You can move it to a subdomain later.'}
        </p>
      )}
    </>
  );
}

export function WebmailSettings({
  server,
  mode,
  tls,
  saved,
}: {
  server: string;
  mode: string;
  tls: string;
  saved: () => void;
}) {
  const [revision, setRevision] = useState(0);
  const state = useLoad(() => api<Settings>('/api/admin/webmail'), [revision]);
  const current = state.data;
  return (
    <>
      <div className="section-heading">
        <div>
          <h1>Webmail settings</h1>
          <p>Choose where everyone signs in to their mailbox.</p>
        </div>
      </div>
      {state.error && <Notice error>{state.error}</Notice>}
      {state.loading && !current ? (
        <Loading />
      ) : (
        current && (
          <>
            <section className="card">
              <div className="card-heading">
                <h2>Webmail address</h2>
                <span className={current.webmail_enabled ? 'pill positive' : 'pill'}>
                  {!current.webmail_enabled
                    ? 'Disabled'
                    : current.hostname
                      ? 'Standalone'
                      : 'Server address'}
                </span>
              </div>
              <dl className="details">
                <dt>Sign in</dt>
                <dd>
                  {current.webmail_enabled ? (
                    <a href={current.url} target="_blank" rel="noreferrer">
                      {current.url}
                    </a>
                  ) : (
                    <a href="#admin/settings">Enable in Server settings</a>
                  )}
                </dd>
                <dt>Basic Auth</dt>
                <dd>{current.enabled ? 'Enabled' : 'Off'}</dd>
                <dt>Certificate</dt>
                <dd>
                  <a href="#admin/security">{tls}</a>
                </dd>
              </dl>
            </section>
            <div className="settings-grid">
              <section className="card">
                <h2>Browser access</h2>
                <ActionForm
                  key={revision}
                  submit="Save webmail settings"
                  action={async (data) => {
                    await api('/api/admin/webmail', 'PUT', webmailSettings(data, server));
                    setRevision((v) => v + 1);
                    saved();
                  }}
                >
                  <WebmailFields initial={current} server={server} />
                </ActionForm>
              </section>
              <section className="card">
                <h2>Using a subdomain</h2>
                <p>
                  Publish an A record for the VPS IPv4 address. Add AAAA only if the VPS also serves
                  IPv6. Use DNS only and allow HTTPS on TCP 443.
                </p>
                <p>
                  {mode === 'automatic'
                    ? 'Let’s Encrypt checks both hostnames on TCP 80. Changing the webmail name starts a new certificate request.'
                    : 'Install a certificate that covers both hostnames, or enable automatic renewal in Security.'}
                </p>
                <p>
                  The server root redirects to webmail. Administration remains at{' '}
                  <a href="/admin/">/admin/</a> on the server hostname and VPS IP. Mail apps keep
                  using {server}.
                </p>
                <p>
                  Saving these settings requires browsers to unlock webmail again if the extra
                  password is enabled. The administration password stays separate.
                </p>
                <a className="text-button" href="#admin/domains">
                  Check domain DNS
                </a>
              </section>
            </div>
          </>
        )
      )}
    </>
  );
}
