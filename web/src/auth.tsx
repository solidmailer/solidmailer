import { useState } from 'react';
import { api } from './api';
import type { User } from './api';
import { ActionForm, Brand, Field, Icon, Notice, text } from './ui';

export function Authentication({ setup, ready }: { setup: boolean; ready: (user: User) => void }) {
  const [step, setStep] = useState(0);
  const host =
    location.hostname.includes('.') && !/^[\d.]+$/.test(location.hostname) ? location.hostname : '';
  const [domain, setDomain] = useState(host.replace(/^mail\./, ''));
  const [automatic, setAutomatic] = useState(true);
  const secure = location.protocol === 'https:';
  return (
    <main className="auth-page">
      <section className="auth-story">
        <Brand />
        <div>
          <span className="eyebrow">YOUR MAIL. YOUR SERVER.</span>
          <h1>
            A solid home
            <br />
            for every message.
          </h1>
          <p>Private mail and collaboration, with everything you need to run it in one place.</p>
        </div>
        <footer>Open source · Built with Rust · solidmailer.dev</footer>
      </section>
      <section className="auth-content">
        <div className={`auth-card ${setup ? 'setup-card' : ''}`}>
          <span className="label-badge">
            <Icon name={setup ? 'shield' : 'lock'} size={15} />
            {setup ? 'First-run setup' : 'Secure access'}
          </span>
          <h2>{setup ? 'Make it your mail server.' : 'Welcome back.'}</h2>
          <p className="muted">
            {setup
              ? 'Set your server identity and create its first administrator.'
              : 'Sign in to your solidMailer account.'}
          </p>
          {!secure && (
            <Notice error>Open this panel using HTTPS before entering credentials.</Notice>
          )}
          {!setup ? (
            <ActionForm
              submit="Sign in"
              action={async (data) => {
                if (!secure) throw new Error('HTTPS is required.');
                ready(
                  (
                    await api<{ user: User }>('/api/login', 'POST', {
                      email: text(data, 'email'),
                      password: String(data.get('password') || ''),
                    })
                  ).user,
                );
              }}
            >
              <Field label="Email address">
                <input type="email" name="email" autoComplete="username" required autoFocus />
              </Field>
              <Field label="Password">
                <input
                  type="password"
                  name="password"
                  autoComplete="current-password"
                  required
                  maxLength={1024}
                />
              </Field>
            </ActionForm>
          ) : (
            <ActionForm
              submit={step < 2 ? 'Continue' : 'Create my server'}
              action={async (data) => {
                if (!secure) throw new Error('HTTPS is required.');
                if (step < 2) {
                  setStep(step + 1);
                  return;
                }
                const password = String(data.get('password') || '');
                if (password !== data.get('confirm'))
                  throw new Error('The passwords do not match.');
                ready(
                  (
                    await api<{ user: User }>('/api/setup', 'POST', {
                      claim_token: text(data, 'claim_token'),
                      hostname: text(data, 'hostname'),
                      domain: text(data, 'domain'),
                      admin_email: text(data, 'admin_email'),
                      admin_name: text(data, 'admin_name'),
                      password,
                      tls_mode: automatic ? 'automatic' : 'manual',
                      acme_email: text(data, 'acme_email'),
                      accept_acme_terms: data.get('accept_acme_terms') === 'on',
                    })
                  ).user,
                );
              }}
            >
              <div className="steps" aria-label="Setup progress">
                {['Identity', 'Administrator', 'Security'].map((name, index) => (
                  <button
                    key={name}
                    type="button"
                    className={index === step ? 'active' : ''}
                    disabled={index > step}
                    onClick={() => setStep(index)}
                  >
                    <span>{index + 1}</span>
                    {name}
                  </button>
                ))}
              </div>
              <div hidden={step !== 0}>
                <Field
                  label="Setup token"
                  help="The installer printed this one-time token on your server."
                >
                  <input
                    name="claim_token"
                    autoComplete="off"
                    required={step === 0}
                    maxLength={256}
                  />
                </Field>
                <Field
                  label="Server hostname"
                  help="A DNS hostname pointing directly to this server."
                >
                  <input
                    name="hostname"
                    defaultValue={host}
                    placeholder="mail.example.com"
                    required={step === 0}
                  />
                </Field>
                <Field label="Mail domain">
                  <input
                    name="domain"
                    value={domain}
                    onChange={(event) => setDomain(event.target.value)}
                    placeholder="example.com"
                    required={step === 0}
                  />
                </Field>
              </div>
              <div hidden={step !== 1}>
                <Field label="Administrator name">
                  <input
                    name="admin_name"
                    autoComplete="name"
                    required={step === 1}
                    maxLength={256}
                  />
                </Field>
                <Field label="Administrator email">
                  <input
                    name="admin_email"
                    type="email"
                    defaultValue={domain ? `admin@${domain}` : ''}
                    required={step === 1}
                    autoComplete="username"
                  />
                </Field>
                <Field label="Password" help="Use at least 12 characters.">
                  <input
                    name="password"
                    type="password"
                    minLength={12}
                    maxLength={1024}
                    autoComplete="new-password"
                    required={step === 1}
                  />
                </Field>
                <Field label="Confirm password">
                  <input
                    name="confirm"
                    type="password"
                    minLength={12}
                    autoComplete="new-password"
                    required={step === 1}
                  />
                </Field>
                <p className="hint">
                  The postmaster and abuse addresses will be created automatically.
                </p>
              </div>
              <div hidden={step !== 2}>
                <Field label="TLS certificates">
                  <select
                    value={automatic ? 'automatic' : 'manual'}
                    onChange={(event) => setAutomatic(event.target.value === 'automatic')}
                  >
                    <option value="automatic">Automatic · Let’s Encrypt</option>
                    <option value="manual">Install my own certificate</option>
                  </select>
                </Field>
                <Field label="Certificate contact email">
                  <input
                    name="acme_email"
                    type="email"
                    defaultValue={domain ? `postmaster@${domain}` : ''}
                    required={step === 2}
                  />
                </Field>
                {automatic ? (
                  <>
                    <p className="hint">
                      Automatic validation requires this hostname to point to the server and public
                      HTTP access on port 80. The panel will show certificate progress after setup.
                    </p>
                    <label className="checkbox">
                      <input name="accept_acme_terms" type="checkbox" required={step === 2} />I
                      accept the{' '}
                      <a
                        href="https://letsencrypt.org/repository/"
                        target="_blank"
                        rel="noreferrer"
                      >
                        Let’s Encrypt terms of service
                      </a>
                      .
                    </label>
                  </>
                ) : (
                  <p className="hint">
                    Install your certificate and private key in Administration → Security after
                    setup.
                  </p>
                )}
                <p className="hint">
                  Your server will generate DKIM signing keys. DNS records will be available in
                  Administration → Domains.
                </p>
              </div>
            </ActionForm>
          )}
          <p className="auth-footer">
            solidMailer <span>·</span>{' '}
            <a href="https://github.com/solidmailer/solidmailer" target="_blank" rel="noreferrer">
              Source code
            </a>
          </p>
        </div>
      </section>
    </main>
  );
}
