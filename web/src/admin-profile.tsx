import { textLabel } from './ui';
import { useState } from 'react';
import { api, type User } from './api';
import { AdminName, Code, RecoveryEmail } from './auth';
import { ActionForm, Field, Icon, Loading, Modal, Notice, text, useLoad } from './ui';

type Notify = (message: string, error?: boolean) => void;
interface Administrator {
  id: string;
  username: string;
  display_name: string;
  active: boolean;
  recovery_verified: boolean;
  two_factor: boolean;
}
const path = '/api/admin/administrators';

export function Administrators({ user, notify }: { user: User; notify: Notify }) {
  const [adding, setAdding] = useState(false);
  const [epoch, setEpoch] = useState(0);
  const [selected, setSelected] = useState<Administrator>();
  const list = useLoad(() => api<Administrator[]>(path), [epoch]);
  function done(message: string) {
    setEpoch(epoch + 1);
    setAdding(false);
    setSelected(undefined);
    notify(message);
  }
  return (
    <>
      <div className="section-heading">
        <div>
          <h1>Server administrators</h1>
          <p>Each username has full access to the server and its mail domains.</p>
        </div>
        <button className="button primary" onClick={() => setAdding(true)}>
          <Icon name="plus" size={16} /> Add administrator
        </button>
      </div>
      <p className="hint">
        For access to selected domains, open a domain and choose Administrators.
      </p>
      {list.error && <Notice error>{list.error}</Notice>}
      {list.loading ? (
        <Loading />
      ) : (
        list.data?.map((admin) => (
          <section className="card admin-entry" key={admin.id}>
            <div>
              <h2>
                {admin.display_name || admin.username}{' '}
                {user.id === admin.id && <small>· You</small>}
              </h2>
              <p>
                {admin.username} · {admin.active ? 'Active' : 'Suspended'} · Two-factor{' '}
                {admin.two_factor ? 'on' : 'off'} ·{' '}
                {admin.recovery_verified ? 'Recovery verified' : 'No verified recovery address'}
              </p>
            </div>
            {user.id === admin.id ? (
              <a className="button" href="#admin/profile">
                My profile
              </a>
            ) : (
              <button className="button" onClick={() => setSelected(admin)}>
                {admin.active ? 'Suspend' : 'Enable'}
              </button>
            )}
          </section>
        ))
      )}
      {adding && (
        <Modal title="Add server administrator" close={() => setAdding(false)}>
          <ActionForm
            submit="Create administrator"
            action={async (data) => {
              await api(path, 'POST', {
                username: text(data, 'admin_username'),
                display_name: text(data, 'display_name'),
                password: String(data.get('password')),
                recovery_email: text(data, 'recovery_email'),
              });
            }}
            done={() => done(textLabel('Administrator created.'))}
          >
            <AdminName />
            <Field label="Display name (optional)">
              <input name="display_name" maxLength={256} />
            </Field>
            <Field label="Password" help="At least 12 characters.">
              <input
                type="password"
                autoComplete="new-password"
                name="password"
                required
                minLength={12}
                maxLength={1024}
              />
            </Field>
            <RecoveryEmail />
            <label className="checkbox">
              <input type="checkbox" required />
              Grant full server administration access.
            </label>
          </ActionForm>
        </Modal>
      )}
      {selected && (
        <Modal
          title={
            (selected.active ? textLabel('Suspend ') : textLabel('Enable ')) +
            selected.username +
            '?'
          }
          close={() => setSelected(undefined)}
        >
          <ActionForm
            submit={selected.active ? 'Suspend administrator' : 'Enable administrator'}
            action={async () => {
              await api(path + '/' + selected.id, 'PUT', { active: !selected.active });
            }}
            done={() => done(textLabel('Administrator access updated.'))}
          >
            <p>
              {selected.active
                ? 'This ends all active administration sessions for this username.'
                : 'This restores full administration access for this username.'}
            </p>
          </ActionForm>
        </Modal>
      )}
    </>
  );
}

export function Profile({
  user,
  updated,
  notify,
}: {
  user: User;
  updated: (value: User) => void;
  notify: Notify;
}) {
  const [epoch, setEpoch] = useState(0);
  const [enrolling, setEnrolling] = useState<{ secret: string; qr: string }>();
  const [sent, setSent] = useState(false);
  const server = user.role === 'admin';
  async function refresh(message: string) {
    updated(await api<User>('/api/admin/me'));
    setEpoch((value) => value + 1);
    setSent(false);
    setEnrolling(undefined);
    notify(message);
  }
  async function requestCode() {
    try {
      await api('/api/admin/recovery/verify', 'POST', {});
      setSent(true);
      notify('Verification email queued. The code expires in 15 minutes.');
    } catch (e) {
      notify(e instanceof Error ? e.message : 'Could not queue the verification email.', true);
    }
  }
  return (
    <>
      <div className="section-heading">
        <div>
          <h1>My profile</h1>
          <p>
            {server ? 'Server administrator' : textLabel('Domain administrator')} · {user.username}
          </p>
        </div>
      </div>
      <div className="settings-grid" key={epoch}>
        {server ? (
          <section className="card">
            <h2>Administrator details</h2>
            <ActionForm
              submit="Save profile"
              action={async (data) => {
                const password = String(data.get('password') || '');
                if (password !== data.get('confirm'))
                  throw new Error('The new passwords do not match.');
                await api('/api/admin/me', 'PUT', {
                  display_name: text(data, 'display_name'),
                  recovery_email: text(data, 'recovery_email'),
                  current_password: String(data.get('current_password')),
                  password,
                });
                if (password) location.reload();
                else await refresh(textLabel('Profile saved.'));
              }}
            >
              <Field label="Display name">
                <input name="display_name" maxLength={256} defaultValue={user.display_name} />
              </Field>
              <RecoveryEmail value={user.recovery_email} />
              <details>
                <summary>Change password</summary>
                <Field
                  label="New password"
                  help="At least 12 characters. Changing your password ends all administration sessions."
                >
                  <input
                    name="password"
                    type="password"
                    autoComplete="new-password"
                    minLength={12}
                    maxLength={1024}
                  />
                </Field>
                <Field label="Confirm new password">
                  <input name="confirm" type="password" autoComplete="new-password" />
                </Field>
              </details>
              <Field label="Current password">
                <input
                  name="current_password"
                  type="password"
                  autoComplete="current-password"
                  required
                />
              </Field>
            </ActionForm>
            {user.recovery_email && (
              <div className="verify-email">
                <h3>Recovery address</h3>
                <p>{user.recovery_email}</p>
                {user.recovery_verified ? (
                  <span className="pill positive">Verified</span>
                ) : (
                  <>
                    <button className="text-button" onClick={requestCode}>
                      {sent ? 'Resend verification code' : 'Send verification code'}
                    </button>
                    <ActionForm
                      submit="Verify address"
                      action={async (data) => {
                        await api('/api/admin/recovery/verify', 'POST', {
                          code: text(data, 'code'),
                        });
                        await refresh(textLabel('Recovery address verified.'));
                      }}
                    >
                      <Field label="Verification code">
                        <input
                          name="code"
                          autoComplete="one-time-code"
                          required
                          minLength={32}
                          maxLength={32}
                        />
                      </Field>
                    </ActionForm>
                  </>
                )}
              </div>
            )}
          </section>
        ) : (
          <section className="card">
            <h2>Domain access</h2>
            <p>{user.managed_domains.join(', ')}</p>
            <p>Your mailbox password also signs you in to the administration panel.</p>
            <a className="text-button" href="/#settings">
              Open mailbox settings
            </a>
          </section>
        )}
        <section className="card">
          <div className="card-heading">
            <Icon name="shield" />
            <h2>Two-factor authentication</h2>
            <span className={'pill ' + (user.two_factor ? 'positive' : '')}>
              {user.two_factor ? 'On' : textLabel('Off')}
            </span>
          </div>
          <p>
            Add an optional six-digit code from an authenticator app to your administration sign-in.
            Webmail and mail clients keep their own sign-in methods.
          </p>
          {enrolling ? (
            <ActionForm
              submit="Enable two-factor authentication"
              action={async (data) => {
                await api('/api/admin/factor', 'PUT', { code: text(data, 'code') });
                await refresh(
                  'Two-factor authentication enabled. Use a new code on your next sign-in.',
                );
              }}
            >
              <p>
                Scan this code in your authenticator app, or enter the setup key manually. Complete
                enrollment within 10 minutes.
              </p>
              <img className="totp-qr" src={enrolling.qr} alt="Authenticator setup QR code" />
              <code className="totp-key">{enrolling.secret}</code>
              <Code />
              <button type="button" className="text-button" onClick={() => setEnrolling(undefined)}>
                Cancel enrollment
              </button>
            </ActionForm>
          ) : (
            <ActionForm
              submit={
                user.two_factor ? 'Disable two-factor authentication' : 'Set up authenticator'
              }
              action={async (data) => {
                const password = String(data.get('password'));
                if (user.two_factor) {
                  await api('/api/admin/factor', 'DELETE', { password, code: text(data, 'code') });
                  await refresh('Two-factor authentication disabled.');
                } else
                  setEnrolling(
                    await api<{ secret: string; qr: string }>('/api/admin/factor', 'POST', {
                      password,
                    }),
                  );
              }}
            >
              <Field label="Confirm your password">
                <input type="password" name="password" autoComplete="current-password" required />
              </Field>
              {user.two_factor && <Code />}
            </ActionForm>
          )}
          <p className="hint">
            Lost your device? A server operator can clear the authenticator using the local CLI.
          </p>
          <pre className="command">sudo solidmailer admin reset-factor {user.username}</pre>
        </section>
      </div>
    </>
  );
}
