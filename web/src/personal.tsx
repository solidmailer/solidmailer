import { useState } from 'react';
import { api, date, mailboxes } from './api';
import type { User } from './api';
import { ActionForm, Field, Loading, Modal, Notice, text, useLoad } from './ui';
import { Login } from './auth';
import { localDate, iso, preference, storePreference } from './preferences';

type Notify = (msg: string, error?: boolean) => void;
interface Devices {
  totp: boolean;
  active: { current: boolean; id: string; peer: string; agent: string; last_seen: string }[];
  history: { login: string; peer: string; agent: string }[];
}
export function Personal({
  switched,
  user,
  notify,
}: {
  user: User;
  switched: (user: User) => void;
  notify: Notify;
}) {
  const [adding, add] = useState(false);
  const [factor, enroll] = useState<{ secret: string; qr: string }>();
  const [epoch, reload] = useState(0);
  const [notifications, enable] = useState(preference('notify') === 'yes');
  const [section, show] = useState('');
  const accounts = useLoad(
    () => api<{ id: string; email: string }[]>('/api/mail/accounts'),
    [user.id],
  );
  const devices = useLoad(() => api<Devices>('/api/mail/devices'), [user.id, epoch]);
  const d = devices.data;
  async function act(action: () => Promise<void>) {
    try {
      await action();
    } catch (e) {
      notify(e instanceof Error ? e.message : 'Operation failed.', true);
    }
  }
  return (
    <>
      <div className="card">
        <div className="inline-actions">
          <button className="button" onClick={() => add(true)}>
            Add mailbox
          </button>
          {accounts.data?.map((a) => (
            <button
              key={a.id}
              className="button"
              onClick={() =>
                void act(async () =>
                  switched((await api<{ user: User }>('/api/mail/accounts/' + a.id, 'POST')).user),
                )
              }
            >
              {a.email}
            </button>
          ))}
          <select
            aria-label="Theme"
            defaultValue={preference('theme', 'system')}
            onChange={(e) => storePreference('theme', e.target.value)}
          >
            <option value="system">System theme</option>
            <option value="light">Light</option>
            <option value="dark">Dark</option>
          </select>
          <select
            aria-label="Undo send"
            defaultValue={preference('delay', '0')}
            onChange={(e) => storePreference('delay', e.target.value)}
          >
            <option value="0">Send immediately</option>
            <option value="10">Undo for 10s</option>
            <option value="30">Undo for 30s</option>
          </select>
          {'Notification' in window && (
            <label className="check">
              <input
                type="checkbox"
                checked={notifications}
                onChange={(e) =>
                  void act(async () => {
                    const yes = e.target.checked;
                    if (yes && (await Notification.requestPermission()) !== 'granted')
                      throw new Error('Allow notifications in this browser first.');
                    storePreference('notify', yes ? 'yes' : 'no');
                    enable(yes);
                  })
                }
              />{' '}
              Notifications
            </label>
          )}
        </div>
        <div className="inline-actions tabline">
          <button className="text-button" onClick={() => show(section === 'rules' ? '' : 'rules')}>
            Filters &amp; vacation
          </button>
          <button className="text-button" onClick={() => show(section === 'spam' ? '' : 'spam')}>
            Spam preferences
          </button>
          <button
            className="text-button"
            onClick={() => show(section === 'devices' ? '' : 'devices')}
          >
            Devices &amp; two-factor authentication
          </button>
          {d && <small>Last sign-in {d.history[0] ? date(d.history[0].login) : '—'}</small>}
        </div>
        {(accounts.error || devices.error) && (
          <Notice error>{accounts.error || devices.error}</Notice>
        )}
        {section === 'spam' && <PersonalSpam notify={notify} />}
        {section === 'rules' && <Filters user={user} notify={notify} />}
        {section === 'devices' && d && (
          <>
            <div className="settings-grid">
              <div>
                <h2>Two-factor authentication</h2>
                <p className="muted">
                  {d.totp ? 'Enabled' : 'Optional'} · Use app passwords for other mail clients when
                  enabled.
                </p>
                {factor && (
                  <>
                    <img alt="Authenticator QR code" width="180" src={factor.qr} />
                    <pre className="command">{factor.secret}</pre>
                  </>
                )}
                <ActionForm
                  key={String(d.totp) + !!factor}
                  submit={
                    d.totp ? 'Disable' : factor ? 'Verify and enable' : 'Set up authenticator'
                  }
                  action={async (form) => {
                    const data = {
                      password: String(form.get('password') || ''),
                      code: text(form, 'code'),
                    };
                    if (!d.totp && !factor) {
                      enroll(await api('/api/mail/factor/start', 'POST', data));
                      return;
                    }
                    await api('/api/mail/factor/' + (d.totp ? 'disable' : 'finish'), 'POST', data);
                    enroll(undefined);
                    reload(epoch + 1);
                    notify('Updated. Other devices signed out.');
                  }}
                >
                  {!factor && (
                    <Field label="Mailbox password">
                      <input
                        name="password"
                        type="password"
                        autoComplete="current-password"
                        required
                      />
                    </Field>
                  )}
                  {(factor || d.totp) && (
                    <Field label="Authenticator code">
                      <input
                        name="code"
                        autoComplete="one-time-code"
                        inputMode="numeric"
                        pattern="[0-9]{6}"
                        required
                      />
                    </Field>
                  )}
                </ActionForm>
              </div>
              <div>
                <h2>Signed-in devices</h2>
                {d.active.map((a) => (
                  <div className="device" key={a.id}>
                    <strong>{a.current ? 'This device' : a.peer}</strong> · {date(a.last_seen)}{' '}
                    <small>{a.agent}</small>
                    {!a.current && (
                      <button
                        className="text-button"
                        onClick={() =>
                          void act(async () => {
                            await api('/api/mail/devices/' + a.id, 'DELETE');
                            reload(epoch + 1);
                          })
                        }
                      >
                        Sign out device
                      </button>
                    )}
                  </div>
                ))}
                <details>
                  <summary>Recent sign-ins</summary>
                  {d.history.map((a, i) => (
                    <div className="device" key={i}>
                      {a.peer} · {date(a.login)}
                      <small>{a.agent}</small>
                    </div>
                  ))}
                </details>
              </div>
            </div>
          </>
        )}
      </div>
      {adding && (
        <Modal title="Add mailbox" close={() => add(false)}>
          <Login portal={false} add ready={switched} />
        </Modal>
      )}
    </>
  );
}
interface Rules {
  sieve: string;
  vacation: string;
  subject: string;
  starts_at: string;
  ends_at: string;
  days: number;
}
function Filters({ user, notify }: { user: User; notify: Notify }) {
  const rules = useLoad(
    async () => ({ rules: await api<Rules>('/api/mail/rules'), folders: await mailboxes(user.id) }),
    [user.id],
  );
  const [script, edit] = useState<string>();
  const [header, choose] = useState('From');
  const [value, setValue] = useState('');
  const [target, move] = useState('');
  if (!rules.data) return rules.error ? <Notice error>{rules.error}</Notice> : <Loading />;
  const r = rules.data.rules;
  const sieve = script ?? r.sieve;
  function add() {
    const statement =
      target === '*'
        ? 'addflag "\\\\Seen"'
        : target === '!'
          ? 'addflag "\\\\Flagged"'
          : 'fileinto ' + JSON.stringify(target);
    const require = target === '*' || target === '!' ? 'imap4flags' : 'fileinto';
    edit(
      (sieve.includes('"' + require + '"') ? '' : 'require ["' + require + '"];\n') +
        sieve.trim() +
        '\nif header :contains "' +
        header +
        '" ' +
        JSON.stringify(value.trim()) +
        ' { ' +
        statement +
        '; stop; }\n',
    );
    setValue('');
  }
  return (
    <ActionForm
      submit="Save rules"
      action={async (f) => {
        await api('/api/mail/rules', 'PUT', {
          sieve,
          vacation: text(f, 'vacation'),
          subject: text(f, 'subject'),
          starts_at: iso(text(f, 'starts_at')),
          ends_at: iso(text(f, 'ends_at')),
          days: Number(text(f, 'days')),
        });
        notify('Rules saved.');
      }}
    >
      <div className="settings-grid">
        <div>
          <h2>Incoming mail</h2>
          <div className="inline-actions">
            <select
              aria-label="Match header"
              value={header}
              onChange={(e) => choose(e.target.value)}
            >
              <option value="From">Sender</option>
              <option value="Subject">Subject</option>
              <option value="To">Recipient</option>
            </select>
            <input
              aria-label="Contains"
              placeholder="Contains"
              value={value}
              onChange={(e) => setValue(e.target.value)}
            />
            <select aria-label="Action" value={target} onChange={(e) => move(e.target.value)}>
              <option value="">Action…</option>
              <option value="*">Mark read</option>
              <option value="!">Star</option>
              {rules.data.folders
                .filter((f) => !f.parentId)
                .map((f) => (
                  <option value={f.name} key={f.id}>
                    Move to {f.name}
                  </option>
                ))}
            </select>
            <button
              type="button"
              className="button"
              disabled={!target || !value.trim()}
              onClick={add}
            >
              Add rule
            </button>
          </div>
          {sieve.split('\n').map((line, i) => {
            const parts = /^if header :contains "(\w+)" "([^"]+)" \{ (.*); stop; \}$/.exec(line);
            return (
              parts && (
                <div className="device" key={i}>
                  {parts[1]} · {parts[2]} → {parts[3]}{' '}
                  <button
                    type="button"
                    className="text-button"
                    onClick={() =>
                      edit(
                        sieve
                          .split('\n')
                          .filter((_, j) => i !== j)
                          .join('\n'),
                      )
                    }
                  >
                    Remove
                  </button>
                </div>
              )
            );
          })}
          <details>
            <summary>Sieve script</summary>
            <textarea
              aria-label="Sieve script"
              rows={10}
              value={sieve}
              onChange={(e) => edit(e.target.value)}
            />
          </details>
        </div>
        <div>
          <h2>Vacation reply</h2>
          <Field label="Subject">
            <input name="subject" defaultValue={r.subject} />
          </Field>
          <Field label="Reply" help="Leave empty to turn off.">
            <textarea name="vacation" rows={3} defaultValue={r.vacation} />
          </Field>
          <div className="pair">
            <Field label="From">
              <input type="datetime-local" name="starts_at" defaultValue={localDate(r.starts_at)} />
            </Field>
            <Field label="Until">
              <input type="datetime-local" name="ends_at" defaultValue={localDate(r.ends_at)} />
            </Field>
          </div>
          <Field label="Days between replies">
            <input name="days" type="number" min="1" max="30" required defaultValue={r.days} />
          </Field>
        </div>
      </div>
    </ActionForm>
  );
}
export interface Lists {
  allow_list: string[];
  block_list: string[];
  junk_score: number | null;
}
export function lists(form: FormData) {
  const entries = (key: string) =>
    text(form, key)
      .split(/[\s,]+/)
      .filter(Boolean);
  return {
    allow_list: entries('allow_list'),
    block_list: entries('block_list'),
    junk_score: text(form, 'junk_score') ? Number(text(form, 'junk_score')) : null,
  };
}
export function ListFields({ data }: { data: Lists }) {
  return (
    <>
      <div className="pair">
        <Field label="Allow senders or domains">
          <textarea name="allow_list" rows={4} defaultValue={data.allow_list.join('\n')} />
        </Field>
        <Field label="Block senders or domains">
          <textarea name="block_list" rows={4} defaultValue={data.block_list.join('\n')} />
        </Field>
      </div>
      <Field label="Junk score">
        <input
          name="junk_score"
          type="number"
          step="any"
          min="0.01"
          max="1000"
          placeholder="Server default"
          defaultValue={data.junk_score ?? ''}
        />
      </Field>
    </>
  );
}
function PersonalSpam({ notify }: { notify: Notify }) {
  const spam = useLoad(() => api<Lists>('/api/mail/spam'), []);
  if (!spam.data) return spam.error ? <Notice error>{spam.error}</Notice> : <Loading />;
  return (
    <ActionForm
      action={async (form) => {
        await api('/api/mail/spam', 'PUT', lists(form));
        notify('Preferences saved.');
      }}
    >
      <ListFields data={spam.data} />
    </ActionForm>
  );
}
