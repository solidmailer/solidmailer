import { MailPrivacy } from './mail-ai';
import { Teams, Devices } from './teams';
import { Personal } from './personal';
import { clean } from './rich-editor';
import { useState } from 'react';
import { api, bytes, checkSet, jmap } from './api';
import type { Get, Identity, SetResult, User } from './api';
import { ActionForm, Field, Icon, Loading, Modal, Notice, text, useLoad } from './ui';
import {
  ProtocolChoices,
  CredentialInfo,
  type Credential,
  type ClientPolicy,
} from './client-access';
export function AccountSettings({
  user,
  notify,
  signedOut,
  switched,
  updated,
}: {
  user: User;
  notify: (message: string, error?: boolean) => void;
  signedOut: () => void;
  switched: (user: User) => void;
  updated: (user: User) => void;
}) {
  const [epoch, setEpoch] = useState(0);
  const [adding, setAdding] = useState(false);
  const [secret, setSecret] = useState('');
  const data = useLoad(
    async () => ({
      credentials: await api<Credential[]>('/api/credentials'),
      policy: await api<ClientPolicy>('/api/mail/client-access'),
      identities: (await jmap<Get<Identity>>(user.id, 'Identity/get')).list,
    }),
    [user.id, epoch],
  );
  return (
    <div className="standalone-content">
      <div className="section-heading">
        <div>
          <span className="eyebrow">YOUR ACCOUNT</span>
          <h1>Make yourself at home.</h1>
          <p>
            {user.email} · {bytes(user.used_bytes)} of {bytes(user.quota_bytes)} used
          </p>
        </div>
      </div>
      <MailPrivacy />
      <Devices />
      <Teams notify={notify} />
      <Personal switched={switched} user={user} notify={notify} />
      {data.error && <Notice error>{data.error}</Notice>}
      <div className="settings-grid">
        <section className="card">
          <h2>Change password</h2>
          <p className="muted">
            Changing your password signs out all devices and revokes app passwords.
          </p>
          <ActionForm
            action={async (form) => {
              const password = String(form.get('password') || '');
              if (password !== form.get('confirm')) throw new Error('The passwords do not match.');
              await api('/api/password', 'PUT', {
                current_password: String(form.get('current') || ''),
                password,
              });
            }}
            done={() => {
              notify('Password changed. Please sign in again.');
              signedOut();
            }}
            submit="Change password"
          >
            <Field label="Current password">
              <input name="current" type="password" autoComplete="current-password" required />
            </Field>
            <Field label="New password">
              <input
                name="password"
                type="password"
                autoComplete="new-password"
                minLength={12}
                maxLength={1024}
                required
              />
            </Field>
            <Field label="Confirm new password">
              <input
                name="confirm"
                type="password"
                autoComplete="new-password"
                minLength={12}
                required
              />
            </Field>
          </ActionForm>
        </section>
        <section className="card">
          <div className="card-heading">
            <Icon name="lock" />
            <h2>App passwords</h2>
          </div>
          <p className="muted">
            {data.data?.policy.app_only
              ? 'Use an app password for each client.'
              : 'Use a separate password for each device.'}
          </p>
          {data.loading ? (
            <Loading />
          ) : (
            <div className="credential-list">
              {data.data?.credentials.map((item) => (
                <div key={item.id}>
                  <CredentialInfo item={item} />
                  <button
                    className="text-button danger-text"
                    onClick={async () => {
                      if (
                        !window.confirm(
                          `Revoke “${item.label}”? That client will need a new app password.`,
                        )
                      )
                        return;
                      try {
                        await api(`/api/credentials/${item.id}`, 'DELETE');
                        setEpoch(epoch + 1);
                        notify('App password revoked.');
                      } catch (reason) {
                        notify(
                          reason instanceof Error
                            ? reason.message
                            : 'The credential could not be revoked.',
                          true,
                        );
                      }
                    }}
                  >
                    Revoke
                  </button>
                </div>
              ))}
              {!data.data?.credentials.length && <p className="muted">No app passwords yet.</p>}
            </div>
          )}
          {data.data?.policy.protocols.length === 0 && (
            <p className="muted">Client access is disabled.</p>
          )}
          <button
            className="button"
            disabled={!data.data?.policy.protocols.length}
            onClick={() => setAdding(true)}
          >
            <Icon name="plus" size={17} />
            Create app password
          </button>
        </section>
      </div>
      <section className="card">
        <h2>Sender identities</h2>
        {data.data && (
          <ActionForm
            submit="Save default sender"
            action={async (form) => {
              const address = text(form, 'sender');
              await api('/api/sender', 'PUT', { address });
              updated({ ...user, default_sender: address });
              notify('Default sender saved.');
            }}
          >
            <Field
              label="Default sender for new messages"
              help="Replies use the address the original message was sent to when possible."
            >
              <select name="sender" defaultValue={user.default_sender || user.email}>
                {data.data.identities.map((i) => (
                  <option key={i.id} value={i.email}>
                    {i.email}
                  </option>
                ))}
              </select>
            </Field>
          </ActionForm>
        )}
        <p className="muted">
          These addresses are assigned by your administrator. Your display name, signature and
          default Bcc are shared with JMAP clients.
        </p>
        {data.loading ? (
          <Loading />
        ) : (
          data.data?.identities.map((identity) => (
            <details className="identity-settings" key={identity.id}>
              <summary>
                <strong>{identity.email}</strong>
                <span>{identity.name}</span>
              </summary>
              <ActionForm
                action={async (form) => {
                  const bcc = text(form, 'bcc')
                    .split(/[,;\n]/)
                    .map((value) => value.trim())
                    .filter(Boolean)
                    .map((email) => ({ name: null, email }));
                  checkSet(
                    await jmap<SetResult>(user.id, 'Identity/set', {
                      update: {
                        [identity.id]: {
                          name: text(form, 'name'),
                          htmlSignature: clean(String(form.get('html') || '')),
                          textSignature: String(form.get('signature') || ''),
                          bcc: bcc.length ? bcc : null,
                        },
                      },
                    }),
                  );
                }}
                done={() => {
                  notify('Sender preferences saved.');
                  setEpoch(epoch + 1);
                }}
              >
                <Field label="Sender display name">
                  <input name="name" defaultValue={identity.name} maxLength={256} />
                </Field>
                <Field label="Text signature">
                  <textarea
                    name="signature"
                    defaultValue={identity.textSignature}
                    rows={4}
                    maxLength={32768}
                  />
                </Field>
                <details>
                  <summary>HTML signature</summary>
                  <Field label="HTML">
                    <textarea
                      name="html"
                      rows={3}
                      defaultValue={identity.htmlSignature}
                      maxLength={32768}
                    />
                  </Field>
                </details>
                <Field label="Default Bcc" help="Separate email addresses with commas.">
                  <input
                    name="bcc"
                    defaultValue={identity.bcc?.map((item) => item.email).join(', ') || ''}
                  />
                </Field>
              </ActionForm>
            </details>
          ))
        )}
      </section>
      {adding && (
        <Modal title="Create app password" close={() => setAdding(false)}>
          <ActionForm
            submit="Create app password"
            action={async (form) => {
              const protocols = form.getAll('protocol');
              if (!protocols.length) throw new Error('Choose at least one protocol.');
              const result = await api<{ password: string }>('/api/credentials', 'POST', {
                protocols,
                days: Number(form.get('days')) || null,
                label: text(form, 'label'),
              });
              setSecret(result.password);
            }}
            done={() => {
              setAdding(false);
              setEpoch(epoch + 1);
            }}
          >
            <Field label="Client name">
              <input
                name="label"
                placeholder="Laptop mail client"
                required
                maxLength={128}
                autoFocus
              />
            </Field>
            <ProtocolChoices selected={['imap', 'smtp']} available={data.data?.policy.protocols} />
            <Field label="Expires">
              <select name="days" defaultValue="0">
                <option value="0">Never</option>
                <option value="7">After 7 days</option>
                <option value="30">After 30 days</option>
                <option value="90">After 90 days</option>
                <option value="365">After 1 year</option>
              </select>
            </Field>
          </ActionForm>
        </Modal>
      )}
      {secret && (
        <Modal title="Your new app password" close={() => setSecret('')}>
          <Notice>Copy this password now. It will only be shown once.</Notice>
          <Field label="Username">
            <input readOnly value={user.email} />
          </Field>
          <Field label="App password">
            <textarea readOnly value={secret} rows={3} spellCheck={false} autoComplete="off" />
          </Field>
          <div className="form-actions">
            <button
              className="button primary"
              onClick={async () => {
                try {
                  await navigator.clipboard.writeText(secret);
                  notify('App password copied.');
                } catch {
                  notify('Select the password text to copy it.', true);
                }
              }}
            >
              Copy password
            </button>
            <button className="button" onClick={() => setSecret('')}>
              Done
            </button>
          </div>
        </Modal>
      )}
    </div>
  );
}
