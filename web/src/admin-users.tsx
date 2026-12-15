import { textLabel } from './ui';
import { useState } from 'react';
import { api, bytes, date } from './api';
import type { User } from './api';
import type { Domain } from './admin-domains';
import { ActionForm, Empty, Field, Icon, Loading, Modal, Notice, text, useLoad } from './ui';
import { admin, userPath, AccountForm, AliasForm, ForwardForm, RulesForm } from './admin-addresses';
import type { DirectoryData, Alias, Forwarder } from './admin-addresses';
import './directory.css';

type Props = {
  server: boolean;
  domainName?: string;
  section: string;
  notify: (message: string, error?: boolean) => void;
};
type Editor = {
  type:
    | 'mailbox'
    | 'alias'
    | 'forwarder'
    | 'rename'
    | 'password'
    | 'delete'
    | 'filters'
    | 'vacation'
    | 'verify'
    | 'removeAlias'
    | 'testRoute'
    | 'removeRoute';
  alias?: Alias;
  route?: Forwarder;
  destination?: string;
};
const names: Record<string, string> = {
  users: textLabel('Accounts'),
  aliases: textLabel('Aliases'),
  forwarders: textLabel('Forwarders'),
  routing: textLabel('Routing'),
  delegates: textLabel('Administrators'),
};
const role = (user: User) =>
  user.managed_domains.length ? textLabel('Domain administrator') : textLabel('User');
const member = (email: string, domain: string) => !domain || email.endsWith('@' + domain);
function Usage({ user }: { user: User }) {
  return (
    <div className="quota-usage">
      <span>
        {bytes(user.used_bytes)} / {bytes(user.quota_bytes)}
      </span>
      <progress
        aria-label={'Space used by ' + user.email}
        value={user.used_bytes}
        max={user.quota_bytes}
      />
    </div>
  );
}
async function load(): Promise<DirectoryData> {
  const [domains, users, aliases, forwarders] = await Promise.all([
    api<Domain[]>(admin + 'domains'),
    api<User[]>(admin + 'users'),
    api<Alias[]>(admin + 'aliases'),
    api<Forwarder[]>(admin + 'forwarders'),
  ]);
  return { domains, users, aliases, forwarders };
}
export function AdminDirectory({ server, domainName, section, notify }: Props) {
  const [epoch, refresh] = useState(0);
  const [search, query] = useState('');
  const [filter, choose] = useState(domainName || '');
  const [id, select] = useState<string>();
  const [editor, edit] = useState<Editor | undefined>(
    section === 'add' ? { type: 'mailbox' } : undefined,
  );
  const result = useLoad(load, [epoch]);
  const data = result.data;
  if (result.error) return <Notice error>{result.error}</Notice>;
  if (!data) return <Loading />;
  if (!data.domains.length)
    return (
      <section className="card">
        <h1>Set up a mail domain</h1>
        <p>Add a domain before creating mailboxes, aliases or forwarding addresses.</p>
        <a className="button primary" href="#admin/domains">
          Open Domains
        </a>
      </section>
    );
  const domain = data.domains.find((d) => d.name === domainName);
  if (domainName && !domain) return <Notice error>This domain is unavailable.</Notice>;
  const user = data.users.find((u) => u.id === id);
  const listMode = section === 'lists';
  const tab = listMode ? 'forwarders' : section === 'add' ? 'users' : section;
  const term = search.trim().toLowerCase();
  const found = (str: string) => str.toLowerCase().includes(term);
  const users = data.users.filter(
    (u) => member(u.email, filter) && found(u.display_name + ' ' + u.email),
  );
  const aliases = data.aliases.filter((a) =>
    user ? a.owner_id === id : member(a.address, filter) && found(a.address + ' ' + a.email),
  );
  const routes = data.forwarders
    .filter((r) => !listMode || (r.standalone && r.targets.length > 1))
    .filter((r) =>
      user
        ? !r.standalone && r.owner_id === id
        : member(r.address, filter) &&
          found(r.address + ' ' + r.targets.map((t) => t.destination).join(' ')),
    );
  const base = '#admin/domains/' + domainName;
  function close() {
    edit(undefined);
    if (section === 'add') location.hash = base;
  }
  function saved() {
    if (editor?.type === 'delete') select(undefined);
    if (editor?.type === 'forwarder' && section === 'add') location.hash = base + '/forwarders';
    else close();
    refresh(epoch + 1);
    notify('Changes saved.');
  }
  const addType = tab === 'aliases' ? 'alias' : tab === 'forwarders' ? 'forwarder' : 'mailbox';
  const labels = {
    mailbox: textLabel('Create account'),
    alias: textLabel('Add alias'),
    forwarder: listMode ? textLabel('Create mailing list') : textLabel('Add forwarder'),
  };
  const chooseType =
    domain &&
    !user &&
    editor &&
    ['mailbox', 'alias', 'forwarder'].includes(editor.type) &&
    !editor.alias &&
    !editor.route;
  const title = editor
    ? {
        mailbox: user ? textLabel('Edit ') + user.email : labels.mailbox,
        alias: editor.alias ? textLabel('Edit ') + editor.alias.address : labels.alias,
        forwarder: editor.route
          ? textLabel('Forwarding for ') + editor.route.address
          : labels.forwarder,
        rename: textLabel('Rename mailbox'),
        password: textLabel('Reset account password'),
        delete: textLabel('Delete mailbox'),
        filters: textLabel('Server-side filters'),
        vacation: textLabel('Autoresponder'),
        verify: textLabel('Verify destination'),
        removeAlias: textLabel('Remove alias'),
        testRoute: textLabel('Test forwarding'),
        removeRoute: textLabel('Remove forwarding'),
      }[editor.type]
    : '';
  const props = { data, domain, user, server, done: saved };
  const aliasList = (
    <div className="table-wrap">
      {aliases.length ? (
        <table>
          <thead>
            <tr>
              <th>Alias address</th>
              <th>Delivers to</th>
              <th>Permissions</th>
              <th></th>
            </tr>
          </thead>
          <tbody>
            {aliases.map((a) => (
              <tr key={a.address}>
                <td>
                  <strong>{a.address}</strong>
                  {a.expires_at && (
                    <small>
                      {Date.parse(a.expires_at) <= Date.now() ? 'Expired' : 'Expires'}{' '}
                      {date(a.expires_at)}
                    </small>
                  )}
                </td>
                <td>{a.email}</td>
                <td>
                  {[a.receive && textLabel('Receive'), a.send_as && textLabel('Send')]
                    .filter(Boolean)
                    .join(' · ') || 'Paused'}
                </td>
                <td>
                  {a.editable && (
                    <div className="table-actions">
                      <button
                        className="text-button"
                        onClick={() => edit({ type: 'alias', alias: a })}
                      >
                        Edit
                      </button>
                      <button
                        className="text-button danger-text"
                        onClick={() => edit({ type: 'removeAlias', alias: a })}
                      >
                        Remove
                      </button>
                    </div>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      ) : (
        <Empty icon="link" title="No aliases" />
      )}
    </div>
  );
  const forwarding = (
    <div className="table-wrap">
      {routes.length ? (
        <table>
          <thead>
            <tr>
              <th>Source</th>
              <th>Destinations</th>
              <th>Local copy</th>
              <th></th>
            </tr>
          </thead>
          <tbody>
            {routes.map((r) => (
              <tr key={r.address}>
                <td>
                  <strong>{r.address}</strong>
                  <small>{r.standalone ? 'Standalone' : 'Mailbox'}</small>
                </td>
                <td>
                  {r.targets.map((t) => (
                    <div key={t.destination} className="target-row">
                      {t.destination}{' '}
                      {t.verified ? (
                        <span className="pill positive">
                          {t.internal ? 'Internal' : 'Verified'}
                        </span>
                      ) : t.expired ? (
                        <span className="pill negative">Expired</span>
                      ) : (
                        <button
                          className="text-button"
                          onClick={() =>
                            edit({ type: 'verify', route: r, destination: t.destination })
                          }
                        >
                          Verify
                        </button>
                      )}
                    </div>
                  ))}
                </td>
                <td>
                  {r.standalone
                    ? '—'
                    : r.keep_copy
                      ? 'Keep'
                      : r.targets.some((t) => t.verified)
                        ? 'Redirect'
                        : 'Keep until verified'}
                </td>
                <td>
                  <div className="table-actions">
                    {r.targets.some((t) => t.verified) && (
                      <button
                        className="text-button"
                        onClick={() => edit({ type: 'testRoute', route: r })}
                      >
                        Test
                      </button>
                    )}
                    <button
                      className="text-button"
                      onClick={() => edit({ type: 'forwarder', route: r })}
                    >
                      Edit
                    </button>
                    <button
                      className="text-button danger-text"
                      onClick={() => edit({ type: 'removeRoute', route: r })}
                    >
                      Remove
                    </button>
                  </div>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      ) : (
        <Empty icon="send" title="No forwarding configured" />
      )}
    </div>
  );
  return (
    <div className="directory">
      {user ? (
        <>
          <button className="text-button back-link" onClick={() => select(undefined)}>
            <Icon name="arrow" size={16} />
            Back to {domain?.name || 'accounts'}
          </button>
          <div className="section-heading">
            <div>
              <h1>{user.email}</h1>
              <p>
                {user.display_name} · {role(user)} · {user.active ? 'Active' : 'Suspended'}
              </p>
            </div>
            <button className="button primary" onClick={() => edit({ type: 'mailbox' })}>
              Edit account
            </button>
          </div>
          <section className="card mailbox-overview">
            <div>
              <h2>Storage</h2>
              <Usage user={user} />
            </div>
            <div className="directory-actions">
              <button className="button" onClick={() => edit({ type: 'password' })}>
                Reset password
              </button>
              <button className="button" onClick={() => edit({ type: 'rename' })}>
                Rename
              </button>
              <button className="button" onClick={() => edit({ type: 'vacation' })}>
                Autoresponder
              </button>
              <button className="button" onClick={() => edit({ type: 'filters' })}>
                Sieve filters
              </button>
            </div>
          </section>
          <div className="directory-row">
            <h2>Aliases</h2>
            {user.active && (
              <button className="text-button" onClick={() => edit({ type: 'alias' })}>
                Add alias
              </button>
            )}
          </div>
          {aliasList}
          <div className="directory-row">
            <h2>Forwarding</h2>
            {!routes.length && user.active && (
              <button className="text-button" onClick={() => edit({ type: 'forwarder' })}>
                Set up forwarding
              </button>
            )}
          </div>
          {forwarding}
          <div className="directory-row">
            <p className="muted">
              Suspend in Edit account and remove administrative roles before deletion.
            </p>
            <button
              className="text-button danger-text"
              disabled={user.active || !!user.managed_domains.length}
              onClick={() => edit({ type: 'delete' })}
            >
              Delete mailbox
            </button>
          </div>
        </>
      ) : (
        <>
          {domain && (
            <a href="#admin/domains" className="text-button back-link">
              <Icon name="arrow" size={16} />
              All domains
            </a>
          )}
          <div className="section-heading">
            <div>
              <h1>{domain?.name || (listMode ? textLabel('Mailing lists') : names[tab])}</h1>
              <p>
                {domain
                  ? domain.mailboxes +
                    (domain.mailboxes === 1 ? ' mailbox · ' : ' mailboxes · ') +
                    bytes(domain.used_bytes) +
                    ' of ' +
                    bytes(domain.quota_bytes) +
                    ' used'
                  : listMode
                    ? 'Distribute one address to 2–10 verified recipients.'
                    : tab === 'users'
                      ? 'Manage mailboxes, storage and access.'
                      : tab === 'aliases'
                        ? 'Additional addresses for existing accounts.'
                        : 'Route mail to internal and verified external addresses.'}
              </p>
            </div>
            {(['users', 'aliases', 'forwarders'].includes(tab) || domain) && (
              <button className="button primary" onClick={() => edit({ type: addType })}>
                <Icon name="plus" size={16} />
                {domain ? 'Add email' : labels[addType]}
              </button>
            )}
          </div>
          {domain && (
            <nav aria-label="Domain management" className="domain-tabs">
              {Object.keys(names)
                .filter((key) => server || key !== 'delegates')
                .map((key) => (
                  <a key={key} href={base + '/' + key} className={tab === key ? 'current' : ''}>
                    {key === 'users' ? 'Mailboxes' : names[key]}
                  </a>
                ))}
            </nav>
          )}
          {['users', 'aliases', 'forwarders'].includes(tab) && (
            <div className="directory-filters">
              <input
                aria-label="Search addresses"
                type="search"
                value={search}
                onChange={(event) => query(event.target.value)}
                placeholder="Search by name or address"
              />
              {!domain && (
                <select
                  aria-label="Filter by domain"
                  value={filter}
                  onChange={(event) => choose(event.target.value)}
                >
                  <option value="">All domains</option>
                  {data.domains.map((d) => (
                    <option key={d.name}>{d.name}</option>
                  ))}
                </select>
              )}
            </div>
          )}
          {tab === 'users' ? (
            <div className="table-wrap">
              {users.length ? (
                <table>
                  <thead>
                    <tr>
                      <th>Account</th>
                      <th>Role</th>
                      <th>Storage used / limit</th>
                      <th>Status</th>
                      <th></th>
                    </tr>
                  </thead>
                  <tbody>
                    {users.map((u) => (
                      <tr key={u.id}>
                        <td>
                          <div className="person-cell">
                            <span className="avatar">
                              {(u.display_name || u.email).slice(0, 1).toUpperCase()}
                            </span>
                            <div>
                              <strong>{u.display_name}</strong>
                              <small>{u.email}</small>
                            </div>
                          </div>
                        </td>
                        <td>{role(u)}</td>
                        <td>
                          <Usage user={u} />
                        </td>
                        <td>
                          <span className={'pill ' + (u.active ? 'positive' : '')}>
                            {u.active ? 'Active' : 'Suspended'}
                          </span>
                        </td>
                        <td>
                          {u.editable ? (
                            <button className="text-button" onClick={() => select(u.id)}>
                              Manage
                            </button>
                          ) : (
                            <span className="muted">Protected</span>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              ) : (
                <Empty icon="users" title="No matching mailboxes" />
              )}
            </div>
          ) : tab === 'aliases' ? (
            aliasList
          ) : tab === 'forwarders' ? (
            <>
              {forwarding}
              <p className="hint">
                Use Add forwarder for a standalone address. To forward an existing mailbox, open its
                Manage page.
              </p>
            </>
          ) : domain && tab === 'routing' ? (
            <section className="card">
              <h2>Address routing</h2>
              <ActionForm
                done={saved}
                submit="Save routing"
                action={async (form) => {
                  await api(admin + 'domains/' + domain.name + '/routing', 'PUT', {
                    catch_all: text(form, 'catch') || null,
                    plus_addressing: form.has('plus'),
                  });
                }}
              >
                <Field
                  label="Catch-all mailbox"
                  help="Unknown addresses go here. Enabling this can increase unwanted mail."
                >
                  <select name="catch" defaultValue={domain.catch_all || ''}>
                    <option value="">Disabled · reject unknown recipients</option>
                    {data.users
                      .filter(
                        (u) =>
                          member(u.email, domain.name) && (u.active || u.id === domain.catch_all),
                      )
                      .map((u) => (
                        <option key={u.id} value={u.id}>
                          {u.email}
                        </option>
                      ))}
                  </select>
                </Field>
                <label className="checkbox">
                  <input type="checkbox" name="plus" defaultChecked={domain.plus_addressing} />
                  Enable plus addressing
                </label>
                <p className="hint">
                  Mail for alex+shop@{domain.name} goes to alex@{domain.name}. Exact addresses take
                  priority.
                </p>
              </ActionForm>
            </section>
          ) : domain && server && tab === 'delegates' ? (
            <Delegates domain={domain} users={data.users} done={saved} />
          ) : null}
        </>
      )}
      {editor && (
        <Modal
          title={chooseType ? 'Add email' : title}
          close={close}
          wide={editor.type === 'filters'}
        >
          {chooseType && (
            <Field label="Address type">
              <select
                value={editor.type}
                onChange={(event) => edit({ type: event.target.value as Editor['type'] })}
              >
                <option value="mailbox">Mailbox · independent sign-in</option>
                <option value="alias">Alias · existing inbox</option>
                <option value="forwarder">Forwarder · no mailbox</option>
              </select>
            </Field>
          )}
          {editor.type === 'mailbox' ? (
            <AccountForm {...props} />
          ) : editor.type === 'alias' ? (
            <AliasForm {...props} alias={editor.alias} />
          ) : editor.type === 'forwarder' ? (
            <ForwardForm listMode={listMode} {...props} route={editor.route} />
          ) : editor.type === 'verify' ? (
            <ActionForm
              submit="Verify"
              done={saved}
              action={async (form) => {
                await api(admin + 'forwarders/verify', 'POST', {
                  address: editor.route?.address,
                  destination: editor.destination,
                  code: text(form, 'code'),
                });
              }}
            >
              <Field
                label={textLabel('Code sent to ') + editor.destination}
                help="Confirmation codes expire after 24 hours."
              >
                <input required name="code" autoComplete="off" />
              </Field>
            </ActionForm>
          ) : editor.type === 'removeAlias' && editor.alias ? (
            <ActionForm
              done={saved}
              submit="Remove alias"
              action={async () => {
                await api(admin + 'aliases/' + encodeURIComponent(editor.alias!.address), 'DELETE');
              }}
            >
              <p>
                Remove {editor.alias.address} from {editor.alias.email}? Mail already received is
                preserved.
              </p>
            </ActionForm>
          ) : editor.type === 'testRoute' && editor.route ? (
            <ActionForm
              submit="Send test email"
              done={() => {
                close();
                notify(
                  'Test accepted for delivery. Check the destination inboxes and delivery queue.',
                );
              }}
              action={async () => {
                await api(admin + 'forwarders/test', 'POST', { address: editor.route!.address });
              }}
            >
              <p>
                Send a test through {editor.route.address} to its active, verified destinations?
                Normal delivery rules apply.
              </p>
            </ActionForm>
          ) : editor.type === 'removeRoute' && editor.route ? (
            <ActionForm
              done={saved}
              submit="Remove forwarding"
              action={async () => {
                await api(admin + 'forwarders', 'PUT', {
                  address: editor.route!.address,
                  standalone: editor.route!.standalone,
                  destinations: [],
                });
              }}
            >
              <p>
                Stop forwarding {editor.route.address}?{' '}
                {editor.route.standalone
                  ? 'This removes the standalone address.'
                  : 'New mail will stay in the mailbox.'}
              </p>
            </ActionForm>
          ) : user && (editor.type === 'vacation' || editor.type === 'filters') ? (
            <RulesForm user={user} done={saved} mode={editor.type} />
          ) : user && editor.type === 'rename' ? (
            <ActionForm
              submit="Rename mailbox"
              done={saved}
              action={async (form) => {
                await api(userPath(user) + '/rename', 'PUT', {
                  email: text(form, 'email'),
                  retain_alias: form.has('retain'),
                });
              }}
            >
              <p>
                All existing mail and files stay with this account. Devices must sign in with the
                new address and create fresh app credentials.
              </p>
              <Field label="New address" help="Use the same domain.">
                <input name="email" type="email" required defaultValue={user.email} />
              </Field>
              <label className="checkbox">
                <input name="retain" type="checkbox" defaultChecked />
                Keep {user.email} as an alias
              </label>
            </ActionForm>
          ) : user && editor.type === 'password' ? (
            <ActionForm
              done={saved}
              action={async (form) => {
                await api(userPath(user) + '/password', 'PUT', {
                  password: String(form.get('password')),
                });
              }}
            >
              <Field
                label="New password"
                help="This signs out devices and revokes app credentials."
              >
                <input
                  type="password"
                  autoComplete="new-password"
                  name="password"
                  minLength={12}
                  maxLength={1024}
                  required
                />
              </Field>
            </ActionForm>
          ) : user && editor.type === 'delete' ? (
            <ActionForm
              done={saved}
              submit="Permanently delete"
              action={async (form) => {
                await api(userPath(user), 'DELETE', { confirm: text(form, 'confirm') });
              }}
            >
              <Notice error>
                Permanent deletion removes all mail, aliases, calendars, contacts, files and account
                settings. Check your backup first.
              </Notice>
              <Field label={'Type ' + user.email + ' to confirm'}>
                <input autoComplete="off" name="confirm" required />
              </Field>
            </ActionForm>
          ) : null}
        </Modal>
      )}
    </div>
  );
}
function Delegates({ domain, users, done }: { domain: Domain; users: User[]; done: () => void }) {
  const path = admin + 'domains/' + domain.name + '/administrators';
  const managers = users.filter((u) => u.managed_domains.includes(domain.name));
  return (
    <section className="card">
      <h2>Domain administrators</h2>
      <p className="muted">
        Delegates can manage ordinary mailboxes, reset their passwords and change routing in this
        domain. Server settings and privileged accounts stay protected.
      </p>
      {managers.map((u) => (
        <ActionForm
          key={u.id}
          action={async () => {
            await api(path, 'PUT', { owner_id: u.id, grant: false });
          }}
          done={done}
          submit="Revoke access"
        >
          <strong>{u.email}</strong>
        </ActionForm>
      ))}
      <ActionForm
        action={async (form) => {
          await api(path, 'PUT', { owner_id: text(form, 'owner'), grant: true });
        }}
        done={done}
        submit="Grant access"
      >
        <Field label="Delegate to">
          <select required name="owner" defaultValue="">
            <option value="">Select an active user</option>
            {users
              .filter((u) => u.role === 'user' && u.active && !managers.includes(u))
              .map((u) => (
                <option value={u.id} key={u.id}>
                  {u.email}
                </option>
              ))}
          </select>
        </Field>
      </ActionForm>
    </section>
  );
}
