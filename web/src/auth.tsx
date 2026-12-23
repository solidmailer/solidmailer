import { BackupFields, backupSettings } from './backup-fields';
import { textLabel } from './ui';
import { useState } from 'react';
import { SetupApi, basicSettings } from './api-access';
import { WebmailFields, webmailSettings } from './webmail';
const webmailOnly = import.meta.env.MODE === 'webmail';
import { api, RequestError } from './api';
import type { User } from './api';
import { ActionForm, Brand, Field, Icon, Notice, text } from './ui';

type Ready = (user: User) => void;
const zone = Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC';
export function TimeZone({ value = zone }: { value?: string }) {
  const zones = Array.from(
    new Set(['UTC', value, ...(Intl.supportedValuesOf?.('timeZone') || [])]),
  );
  return (
    <Field label="Server time zone" help="Used for server notifications.">
      <select name="timezone" defaultValue={value}>
        {zones.map((z) => (
          <option key={z}>{z}</option>
        ))}
      </select>
    </Field>
  );
}
export function AdminName({ required = true }: { required?: boolean }) {
  return (
    <Field label="Administrator username" help="Use this name to sign in at /admin/.">
      <input
        name="admin_username"
        placeholder="operator"
        autoCapitalize="none"
        autoComplete="username"
        required={required}
        maxLength={64}
        pattern="[a-zA-Z0-9][a-zA-Z0-9._\-]{0,63}"
        title="Start with a letter or number. Letters, digits, dots, underscores and hyphens are allowed."
      />
    </Field>
  );
}
export function RecoveryEmail({ value = '' }: { value?: string }) {
  return (
    <Field
      label="Recovery email (optional)"
      help="Use an address hosted elsewhere. Verify it in My profile to enable password resets."
    >
      <input
        type="email"
        name="recovery_email"
        defaultValue={value}
        autoComplete="off"
        placeholder="you@another-provider.com"
      />
    </Field>
  );
}
export function Alerts({ value = '' }: { value?: string }) {
  return (
    <Field
      label="Alert email (optional)"
      help="Receive certificate, delivery and storage warnings. An external inbox works even if your mail domain is unavailable."
    >
      <input type="email" name="notification_email" defaultValue={value} autoComplete="off" />
    </Field>
  );
}
export function Code() {
  return (
    <Field label="Authenticator code" help="Enter the current six-digit code.">
      <input
        name="code"
        inputMode="numeric"
        pattern="[0-9]{6}"
        autoComplete="one-time-code"
        maxLength={6}
        required
        autoFocus
      />
    </Field>
  );
}
export function Login({
  portal: admin,
  webmailEnabled = true,
  ready,
  add = false,
}: {
  portal: boolean;
  ready: Ready;
  add?: boolean;
  webmailEnabled?: boolean;
}) {
  const portal = !webmailOnly && admin;
  const [factor, setFactor] = useState(false);
  const [reset, setReset] = useState<'off' | 'request' | 'reset'>('off');
  const [changed, setChanged] = useState(false);
  const [login, setLogin] = useState('');
  const recovery = portal && reset !== 'off';
  return (
    <>
      <h2>{recovery ? 'Recover access' : portal ? 'Administration' : 'Welcome back.'}</h2>
      <p className="muted">
        {recovery
          ? 'Use your server administrator username and verified recovery email.'
          : portal
            ? 'Sign in with a server username or a delegated mailbox address.'
            : 'Sign in to your solidMailer mailbox.'}
      </p>
      {changed && <Notice>Password updated. Sign in with your new password.</Notice>}
      <ActionForm
        key={reset}
        submit={
          reset === 'request' ? 'Send recovery code' : recovery ? 'Reset password' : 'Sign in'
        }
        action={async (data) => {
          const password = String(data.get('password') || '');
          const username = text(data, portal ? 'username' : 'email');
          if (recovery) {
            await api(
              '/api/admin/recovery',
              'POST',
              reset === 'request' ? { username } : { username, password, code: text(data, 'code') },
            );
            if (reset === 'request') setReset('reset');
            else {
              setChanged(true);
              setReset('off');
            }
            return;
          }
          try {
            if (portal) {
              const result = await api<User & { second_factor?: boolean }>(
                '/api/admin/login',
                'POST',
                { username, password, code: text(data, 'code') },
              );
              if (result.second_factor) {
                setFactor(true);
                return;
              }
              ready(result);
            } else {
              const result = await api<{ user: User; challenge?: string }>('/api/login', 'POST', {
                email: username,
                password,
                code: text(data, 'code'),
                add,
              });
              if (result.challenge) {
                setFactor(true);
                return;
              }
              ready(result.user);
            }
          } catch (error) {
            if (error instanceof RequestError && error.status === 401)
              throw new Error(
                factor
                  ? 'Check your password and enter a fresh authenticator code.'
                  : 'Check your sign-in details and try again.',
              );
            throw error;
          }
        }}
      >
        <Field
          label={
            portal
              ? recovery
                ? 'Administrator username'
                : 'Username or delegated email'
              : 'Email address'
          }
        >
          <input
            name={portal ? 'username' : 'email'}
            type={portal ? 'text' : 'email'}
            value={login}
            onChange={(e) => {
              setLogin(e.target.value);
              setFactor(false);
            }}
            autoCapitalize="none"
            autoComplete="username"
            required
            autoFocus
          />
        </Field>
        {reset === 'reset' && (
          <>
            <Notice>
              If a verified address is available, a code is on its way. It expires in 15 minutes.
            </Notice>
            <Field label="Recovery code">
              <input name="code" autoComplete="one-time-code" required />
            </Field>
          </>
        )}
        {reset !== 'request' && (
          <Field
            label={recovery ? 'New password' : 'Password'}
            help={recovery ? 'Use at least 12 characters.' : undefined}
          >
            <input
              name="password"
              type="password"
              autoComplete={recovery ? 'new-password' : 'current-password'}
              minLength={recovery ? 12 : undefined}
              maxLength={1024}
              required
            />
          </Field>
        )}
        {factor && <Code />}
      </ActionForm>
      <div className="login-links">
        {portal && (
          <button
            className="text-button"
            onClick={() => {
              setFactor(false);
              setChanged(false);
              setReset(recovery ? 'off' : 'request');
            }}
          >
            {recovery ? 'Back to sign in' : 'Forgot password?'}
          </button>
        )}
        {!webmailOnly && (!portal || webmailEnabled) && (
          <a className="text-button" href={portal ? '/' : '/admin/'}>
            {portal ? 'Open webmail' : 'Administration'} <Icon name="chevron" size={14} />
          </a>
        )}
      </div>
      {recovery && (
        <p className="hint">
          No verified email or lost authenticator? Use the local server command{' '}
          <code>solidmailer admin recover USERNAME</code>.
        </p>
      )}
    </>
  );
}

function SetupWizard() {
  const [step, setStep] = useState(0);
  const [mode, setMode] = useState('automatic');
  const [createDomain, setCreateDomain] = useState(false);
  const [mailbox, setMailbox] = useState(false);
  const [domain, setDomain] = useState('');
  const host =
    location.hostname.includes('.') && !/^[\d.]+$/.test(location.hostname) ? location.hostname : '';
  const [server, setServer] = useState(host);
  const steps = [
    textLabel('Identity'),
    textLabel('Administrator'),
    textLabel('Security'),
    textLabel('Mail domain'),
  ];
  const titles = [
    textLabel('Name your server'),
    textLabel('Create an administrator'),
    textLabel('Set up security'),
    textLabel('Start receiving mail'),
  ];
  const hints = [
    textLabel('One hostname can serve many unrelated mail domains.'),
    textLabel('Your administrator can manage the server without a mailbox.'),
    textLabel('You can enable two-factor authentication in My profile after setup.'),
    textLabel('This step is optional. Add domains and mailboxes here or later in Administration.'),
  ];
  return (
    <>
      <h2>{titles[step]}</h2>
      <p className="muted">{hints[step]}</p>
      <ActionForm
        currentStepOnly
        submit={
          step < 3 ? 'Continue' : createDomain ? 'Create my server' : 'Finish without a mail domain'
        }
        action={async (data) => {
          const password = String(data.get('password') || '');
          if (step === 0) webmailSettings(data, server);
          if (step === 1 && password !== data.get('confirm'))
            throw new Error('The passwords do not match.');
          if (step < 3) {
            setStep(step + 1);
            return;
          }
          const includeMailbox = createDomain && mailbox;
          const local = text(data, 'mailbox_email');
          await api('/api/setup', 'POST', {
            claim_token: text(data, 'claim_token'),
            hostname: text(data, 'hostname'),
            webmail: webmailSettings(data, server),
            backups: backupSettings(data),
            api: data.has('api_enabled')
              ? { enabled: true, basic: basicSettings(data) }
              : undefined,
            timezone: text(data, 'timezone'),
            admin_username: text(data, 'admin_username'),
            admin_name: text(data, 'admin_name'),
            password,
            recovery_email: text(data, 'recovery_email'),
            tls_mode: mode,
            notification_email: text(data, 'notification_email'),
            accept_acme_terms: data.has('accept_acme_terms'),
            domain: createDomain ? domain.trim() : '',
            ...(includeMailbox
              ? {
                  mailbox_email: local.includes('@') ? local : local + '@' + domain.trim(),
                  mailbox_name: text(data, 'mailbox_name'),
                  mailbox_password: String(data.get('mailbox_password') || ''),
                }
              : {}),
          });
          location.replace('/admin/#admin/overview');
        }}
      >
        <div className="steps" aria-label="Setup progress">
          {steps.map((name, i) => (
            <button
              key={name}
              type="button"
              className={i === step ? 'active' : i < step ? 'complete' : ''}
              aria-current={i === step ? 'step' : undefined}
              disabled={i > step}
              onClick={() => setStep(i)}
            >
              <span>{i < step ? <Icon name="check" size={13} /> : i + 1}</span>
              {name}
            </button>
          ))}
        </div>
        <div hidden={step !== 0}>
          <Field
            label="Setup token"
            help="The installer printed this one-time token on your server."
          >
            <input name="claim_token" autoComplete="off" required={step === 0} maxLength={256} />
          </Field>
          <Field label="Server hostname" help="Point this DNS name directly to your server.">
            <input
              name="hostname"
              value={server}
              onChange={(event) => setServer(event.target.value)}
              placeholder="mail.example.net"
              required={step === 0}
              autoCapitalize="none"
              pattern="[^@\s\/]+\.[^@\s\/]+"
            />
          </Field>
          <TimeZone />
          <WebmailFields server={server} />
        </div>
        <div hidden={step !== 1}>
          <AdminName required={step === 1} />
          <Field label="Display name (optional)">
            <input name="admin_name" autoComplete="name" maxLength={256} />
          </Field>
          <div className="setup-pair">
            <Field label="Password" help="At least 12 characters.">
              <input
                name="password"
                type="password"
                minLength={12}
                maxLength={1024}
                required={step === 1}
                autoComplete="new-password"
              />
            </Field>
            <Field label="Confirm password">
              <input
                name="confirm"
                type="password"
                minLength={12}
                maxLength={1024}
                required={step === 1}
                autoComplete="new-password"
              />
            </Field>
          </div>
          <RecoveryEmail />
        </div>
        <div hidden={step !== 2}>
          <Field label="TLS certificates">
            <select value={mode} onChange={(e) => setMode(e.target.value)}>
              <option value="automatic">Automatic · Let’s Encrypt</option>
              <option value="manual">Install my own certificate</option>
              <option value="later">Configure later</option>
            </select>
          </Field>
          {mode === 'automatic' ? (
            <>
              <p className="hint">
                Let’s Encrypt checks the server and any separate webmail hostname over public TCP
                port 80. No mailbox is required.
              </p>
              <label className="checkbox">
                <input type="checkbox" name="accept_acme_terms" required={step === 2} />I accept the{' '}
                <a href="https://letsencrypt.org/repository/" target="_blank" rel="noreferrer">
                  Let’s Encrypt terms of service
                </a>
                .
              </label>
            </>
          ) : (
            <p className="hint">
              {mode === 'manual' ? 'Upload your certificate and key in Security after setup. ' : ''}
              The temporary self-signed certificate stays in use until you install a trusted
              certificate.
            </p>
          )}
          <Alerts />
          <SetupApi />
          <details>
            <summary>Encrypted backups</summary>
            <BackupFields />
            <small>Save a separate copy of the recovery key after your first backup.</small>
          </details>
        </div>
        <div hidden={step !== 3}>
          <label className="checkbox">
            <input
              type="checkbox"
              checked={createDomain}
              onChange={(e) => setCreateDomain(e.target.checked)}
            />
            Add a mail domain now
          </label>
          {createDomain ? (
            <>
              <Field
                label="Mail domain"
                help="We’ll generate a DKIM key and prepare your DNS records."
              >
                <input
                  name="domain"
                  placeholder="example.com"
                  value={domain}
                  onChange={(e) => setDomain(e.target.value)}
                  required={step === 3}
                />
              </Field>
              <label className="checkbox">
                <input
                  type="checkbox"
                  checked={mailbox}
                  onChange={(e) => setMailbox(e.target.checked)}
                />
                Create the first mailbox
              </label>
              {mailbox && (
                <>
                  <Field
                    label="Mailbox address"
                    help={
                      'Enter the name before @' +
                      (domain || 'example.com') +
                      ' or the full address.'
                    }
                  >
                    <input
                      name="mailbox_email"
                      placeholder="hello"
                      autoComplete="off"
                      required={step === 3}
                    />
                  </Field>
                  <Field label="Mailbox display name (optional)">
                    <input name="mailbox_name" maxLength={256} />
                  </Field>
                  <Field
                    label="Mailbox password"
                    help="Use a separate password of at least 12 characters."
                  >
                    <input
                      type="password"
                      name="mailbox_password"
                      minLength={12}
                      maxLength={1024}
                      autoComplete="new-password"
                      required={step === 3}
                    />
                  </Field>
                </>
              )}
              <p className="hint">
                The first mailbox will receive postmaster and abuse mail. Change these addresses
                under Aliases.
              </p>
            </>
          ) : (
            <Notice>
              You can open the administration panel immediately. Mail delivery starts once you add a
              domain, a mailbox and the required DNS records.
            </Notice>
          )}
        </div>
        {step > 0 && (
          <button type="button" className="text-button" onClick={() => setStep(step - 1)}>
            <Icon name="arrow" size={14} /> Back
          </button>
        )}
      </ActionForm>
    </>
  );
}

export function Authentication({
  setup,
  webmailEnabled,
  brand,
  portal,
  ready,
}: {
  setup: boolean;
  webmailEnabled: boolean;
  brand?: { title?: string; logo?: string; background?: string };
  portal: boolean;
  ready: Ready;
}) {
  return (
    <main className="auth-page">
      <section
        className="auth-story"
        style={
          brand?.background
            ? {
                backgroundImage: `linear-gradient(#10372dc4,#10372d90),url("${brand.background}")`,
                backgroundSize: 'cover',
                backgroundPosition: 'center',
              }
            : undefined
        }
      >
        <Brand site={brand} />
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
        <div className={'auth-card ' + (setup ? 'setup-card' : '')}>
          {brand?.title && <h1 className="brand-mobile">{brand.title}</h1>}
          <span className="label-badge">
            <Icon name={setup ? 'shield' : 'lock'} size={15} />
            {setup ? 'First-run setup' : portal ? 'Administrator access' : 'Webmail'}
          </span>
          {location.protocol !== 'https:' ? (
            <Notice error>Open this panel using HTTPS before entering credentials.</Notice>
          ) : !webmailOnly && setup ? (
            <SetupWizard />
          ) : (
            <Login portal={!webmailOnly && portal} ready={ready} webmailEnabled={webmailEnabled} />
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
