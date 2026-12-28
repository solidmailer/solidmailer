import { useDomain } from './admin-shell';
import { Fragment, useState } from 'react';
import { currentProfile, api } from './api';
import { ActionForm, Field, Loading, Modal, Notice, text, textLabel, useLoad } from './ui';

interface Member {
  email: string;
  rights: string;
}
export interface Team extends Member {
  owner: string;
  members: Member[] | null;
}
const options = [
  ['sw', textLabel('Mark read and change flags')],
  ['p', textLabel('Send as this mailbox')],
  ['i', textLabel('Add and move messages')],
  ['te', textLabel('Delete messages permanently')],
  ['kx', textLabel('Manage folders')],
  ['a', textLabel('Manage access')],
];
export function Teams({
  admin = false,
  notify,
}: {
  admin?: boolean;
  notify: (msg: string, error?: boolean) => void;
}) {
  const [epoch, refresh] = useState(0);
  const [enabling, enable] = useState(false);
  const [editing, edit] = useState<{ team: Team; member?: Member }>();
  const scope = useDomain();
  const url = admin ? '/api/admin/teams' : '/api/mail/teams';
  const teams = useLoad(() => api<Team[]>(url), [epoch]);
  async function save(change: object) {
    await api(url, 'PUT', change);
    edit(undefined);
    enable(false);
    refresh(epoch + 1);
    notify('Sharing updated.');
  }
  if (!admin && !teams.data?.some((t) => t.members)) return null;
  return (
    <>
      <div className="section-heading">
        <h2>Shared mailboxes</h2>
        {admin && (
          <button className="button primary" onClick={() => enable(true)}>
            Share mailbox
          </button>
        )}
      </div>
      {teams.error && <Notice error>{teams.error}</Notice>}
      {teams.loading ? (
        <Loading />
      ) : admin && !teams.data?.length ? (
        <section className="card">
          Choose an existing mailbox or create one in <a href="#admin/users">Mailboxes</a>.
        </section>
      ) : (
        teams.data
          ?.filter((t) => t.members && (!scope || t.email.endsWith('@' + scope)))
          .map((t) => (
            <section className="card" key={t.owner}>
              <div className="card-heading">
                <h3>{t.email}</h3>
                <button className="button" onClick={() => edit({ team: t })}>
                  Add member
                </button>
              </div>
              {t.members?.map((m) => (
                <div className="operation-row" key={m.email}>
                  <div>
                    <strong>{m.email}</strong>
                    <p>
                      {[
                        textLabel('Read'),
                        ...options
                          .filter(([key]) => m.rights.includes(key))
                          .map(([, label]) => label),
                      ].join(' · ')}
                    </p>
                  </div>
                  <button className="button" onClick={() => edit({ team: t, member: m })}>
                    Edit
                  </button>
                </div>
              ))}
              {admin && (
                <button
                  className="text-button danger-text"
                  onClick={async () => {
                    if (confirm('Stop sharing and remove all member permissions?'))
                      try {
                        await save({ mailbox: t.email, enabled: false });
                      } catch (e) {
                        notify(String(e), true);
                      }
                  }}
                >
                  Stop sharing
                </button>
              )}
            </section>
          ))
      )}
      {enabling && (
        <Modal title="Share mailbox" close={() => enable(false)}>
          <ActionForm
            submit="Enable sharing"
            action={async (d) => save({ mailbox: text(d, 'mailbox'), enabled: true })}
          >
            <Field
              label="Mailbox address"
              help="Members will see every mail folder, including existing messages and Sent."
            >
              <input type="email" name="mailbox" required placeholder="support@example.com" />
            </Field>
          </ActionForm>
        </Modal>
      )}
      {editing && (
        <Modal title={editing.team.email} close={() => edit(undefined)}>
          <ActionForm
            action={async (d) =>
              save({
                mailbox: editing.team.email,
                member: text(d, 'member'),
                rights: 'lr' + d.getAll('right').join(''),
              })
            }
          >
            <Field label="Member email" help="Use a personal login on the same mail domain.">
              <input
                name="member"
                type="email"
                required
                readOnly={!!editing.member}
                defaultValue={editing.member?.email}
              />
            </Field>
            <label className="checkbox">
              <input type="checkbox" checked disabled />
              Read all mail
            </label>
            {options.map(([key, label]) => (
              <label className="checkbox" key={key}>
                <input
                  type="checkbox"
                  name="right"
                  value={key}
                  defaultChecked={editing.member?.rights.includes(key)}
                />
                {label}
              </label>
            ))}
            {editing.member && (
              <button
                type="button"
                className="text-button danger-text"
                onClick={async () => {
                  if (confirm('Remove this member?'))
                    try {
                      await save({
                        mailbox: editing.team.email,
                        member: editing.member?.email,
                        rights: '',
                      });
                    } catch (e) {
                      notify(String(e), true);
                    }
                }}
              >
                Remove member
              </button>
            )}
          </ActionForm>
        </Modal>
      )}
    </>
  );
}

export function Devices() {
  const result = useLoad(
    () =>
      api<{
        hostname: string;
        email: string;
        ports: Record<string, number>;
        app_only: boolean;
        retention: {
          trash_days: number;
          junk_days: number;
          recover_days: number;
          limit_mib: number;
        };
      }>('/api/mail/device'),
    [],
  );
  if (result.error) return <Notice error>{result.error}</Notice>;
  if (!result.data) return <Loading />;
  const { hostname, email, ports, retention: p } = result.data;
  return (
    <section className="card">
      <h2>Connect your device</h2>
      <p>
        {result.data.app_only
          ? 'Use your email address and a separate app password.'
          : 'Use your email address and the settings below.'}
      </p>
      {ports.imaps && ports.submissions && (
        <a
          href={'/api/mail/device/apple.mobileconfig?profile=' + currentProfile()}
          className="button"
          download
        >
          Download Apple Mail profile
        </a>
      )}
      <details>
        <summary>Manual settings</summary>
        <dl className="details">
          <dt>Username</dt>
          <dd>{email}</dd>
          <dt>Server</dt>
          <dd>{hostname}</dd>
          {ports.imaps && (
            <>
              <dt>IMAP · TLS</dt>
              <dd>{ports.imaps}</dd>
            </>
          )}
          {ports.pop3s && (
            <>
              <dt>POP3 · TLS</dt>
              <dd>{ports.pop3s}</dd>
            </>
          )}
          {ports.submissions && (
            <>
              <dt>SMTP · TLS</dt>
              <dd>{ports.submissions}</dd>
            </>
          )}
          {ports.submission && (
            <>
              <dt>SMTP · STARTTLS</dt>
              <dd>{ports.submission}</dd>
            </>
          )}
          {ports.imap && !ports.imaps && (
            <>
              <dt>IMAP · STARTTLS</dt>
              <dd>{ports.imap}</dd>
            </>
          )}
          {ports.pop3 && !ports.pop3s && (
            <>
              <dt>POP3 · STARTTLS</dt>
              <dd>{ports.pop3}</dd>
            </>
          )}
          {[
            ['jmap', 'JMAP', '/.well-known/jmap'],
            ['caldavs', 'CalDAV', '/.well-known/caldav'],
            ['carddavs', 'CardDAV', '/.well-known/carddav'],
            ['webdav', 'WebDAV', '/dav/'],
          ].map(([key, title, path]) =>
            ports[key] ? (
              <Fragment key={key}>
                <dt>{title}</dt>
                <dd>
                  https://{hostname}
                  {ports[key] === 443 ? '' : ':' + ports[key]}
                  {path}
                </dd>
              </Fragment>
            ) : null,
          )}
        </dl>
      </details>
      <h3>Message retention</h3>
      <p>
        Trash · {p.trash_days ? p.trash_days + ' days' : 'No expiry'} · Junk ·{' '}
        {p.junk_days ? p.junk_days + ' days' : 'No expiry'}
      </p>
      {p.recover_days && p.limit_mib ? (
        <p>
          After permanent deletion an administrator can restore messages for up to {p.recover_days}{' '}
          days, within {p.limit_mib} MiB per mailbox. Older copies expire first.
        </p>
      ) : (
        <p>Recovery after permanent deletion is disabled.</p>
      )}
    </section>
  );
}
