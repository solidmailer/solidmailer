import { textLabel } from './ui';
import { useEffect, useRef, useState } from 'react';
import { api, batch, checkSet, date, fault, jmap, mailboxes } from './api';
import type { Email, Fault, Get, Mailbox, Query, SetResult, User } from './api';
import { ActionForm, Empty, Field, Icon, Loading, Modal, Notice, text, useLoad } from './ui';
import type { ComposeKind, Scheduled } from './compose';
import { preference, storePreference } from './preferences';
import { Compose } from './compose';
import type { Team } from './teams';
import { Reader } from './reader';

const icons: Record<string, string> = {
  inbox: 'inbox',
  drafts: 'draft',
  sent: 'send',
  archive: 'archive',
  trash: 'trash',
  junk: 'shield',
};
const names: Record<string, string> = {
  inbox: textLabel('Inbox'),
  drafts: textLabel('Drafts'),
  sent: textLabel('Sent'),
  archive: textLabel('Archive'),
  trash: textLabel('Trash'),
  junk: textLabel('Junk'),
};
const summary = [
  'id',
  'blobId',
  'threadId',
  'mailboxIds',
  'keywords',
  'receivedAt',
  'sentAt',
  'from',
  'to',
  'subject',
  'preview',
  'hasAttachment',
  'size',
];
export function Mail({
  user,
  notify,
}: {
  user: User;
  notify: (message: string, error?: boolean) => void;
}) {
  const [id, choose] = useState('');
  const teams = useLoad(() => api<Team[]>('/api/mail/teams'), [user.id]);
  const available = teams.data?.filter((t) => t.owner !== user.id) || [];
  const team = available.find((t) => t.owner === id);
  const picker = available.length ? (
    <select
      className="team-picker"
      aria-label="Mailbox"
      value={team?.owner || ''}
      onChange={(e) => choose(e.target.value)}
    >
      <option value="">{user.email}</option>
      {available.map((t) => (
        <option key={t.owner} value={t.owner}>
          {t.email}
        </option>
      ))}
    </select>
  ) : null;
  const account = team
    ? {
        ...user,
        id: team.owner,
        email: team.email,
        display_name: team.email,
        default_sender: team.email,
        teamRights: team.rights,
      }
    : user;
  return <Workspace key={account.id} user={account} picker={picker} notify={notify} />;
}
function Workspace({
  user,
  picker,
  notify,
}: {
  user: User;
  picker: React.ReactNode;
  notify: (message: string, error?: boolean) => void;
}) {
  const allowed = (r: string) => !user.teamRights || user.teamRights.includes(r);
  const [epoch, setEpoch] = useState(0);
  const [draftRevision, setDraftRevision] = useState(0);
  const refresh = () => setEpoch((value) => value + 1);
  const [folder, setFolder] = useState('');
  const [selected, setSelected] = useState('');
  const [search, setSearch] = useState('');
  const [query, setQuery] = useState('');
  const [page, setPage] = useState(0);
  const [suggestion, suggest] = useState<string>();
  const [compose, setCompose] = useState<ComposeKind>();
  const [checked, check] = useState<string[]>([]);
  const [advanced, searchOptions] = useState(false);
  const [filters, filterBy] = useState<Record<string, string | boolean>>({});
  const [threads, collapse] = useState(preference('threads') === 'yes');
  const [outbox, showOutbox] = useState(false);
  const [pending, undo] = useState<Scheduled>();
  const [shortcuts, keys] = useState(false);
  const schedule = useLoad(
    () => (outbox ? api<Scheduled[]>('/api/mail/scheduled') : Promise.resolve([])),
    [user.id, outbox, epoch],
  );
  const inbox = useRef<number | undefined>(undefined);
  const searchBox = useRef<HTMLInputElement>(null);
  const dragging = useRef<string[]>([]);
  const [changing, working] = useState(false);
  const cross = !!filters.all;
  const filtered = Object.keys(filters).length > 0;
  const [folderAction, setFolderAction] = useState<'new' | 'rename'>();
  const folders = useLoad(() => mailboxes(user.id), [user.id, epoch], [user.id]);
  const active =
    folders.data?.find((item) => item.id === folder) ||
    folders.data?.find((item) => item.role === 'inbox');
  const emails = useLoad(
    async () => {
      if (!active) return { list: [] as Email[], total: 0 };
      const { all, ...criteria } = filters;
      const filter: Record<string, unknown> = all
        ? { ...criteria }
        : { ...criteria, inMailbox: active.id };
      if (query) filter.text = query;
      const responses = await batch([
        [
          'Email/query',
          {
            accountId: user.id,
            filter,
            collapseThreads: threads,
            sort: [{ property: 'receivedAt', isAscending: false }],
            position: page * 50,
            limit: 50,
            calculateTotal: true,
          },
          'query',
        ],
        [
          'Email/get',
          {
            accountId: user.id,
            '#ids': { resultOf: 'query', name: 'Email/query', path: '/ids' },
            properties: summary,
          },
          'messages',
        ],
      ]);
      if (responses[0]?.[0] !== 'Email/query' || responses[1]?.[0] !== 'Email/get')
        throw new Error(
          fault(responses.find((item) => item[0] === 'error')?.[1] as unknown as Fault),
        );
      return {
        list: (responses[1][1] as unknown as Get<Email>).list,
        total: (responses[0][1] as unknown as Query).total || 0,
      };
    },
    [user.id, active?.id, epoch, query, page, filters, threads],
    [user.id, active?.id, query, page, filters, threads, draftRevision],
  );
  const message = useLoad(
    async () => {
      if (!selected) return undefined;
      return (
        await jmap<Get<Email>>(user.id, 'Email/get', {
          ids: [selected],
          properties: [
            ...summary,
            'cc',
            'bcc',
            'replyTo',
            'messageId',
            'references',
            'textBody',
            'htmlBody',
            'attachments',
            'bodyStructure',
            'bodyValues',
          ],
          fetchTextBodyValues: true,
          fetchHTMLBodyValues: true,
          maxBodyValueBytes: 512 * 1024,
        })
      ).list[0];
    },
    [user.id, selected, epoch],
    [user.id, selected],
  );
  useEffect(() => {
    const events = new EventSource(
      '/jmap/events?types=Email,Mailbox,EmailSubmission&ping=60' +
        (user.teamRights ? '&accountId=' + user.id : ''),
    );
    let timer: ReturnType<typeof setTimeout> | undefined;
    events.addEventListener('state', () => {
      clearTimeout(timer);
      timer = setTimeout(refresh, 150);
    });
    return () => {
      clearTimeout(timer);
      events.close();
    };
  }, [user.id]);
  function choose(id: string) {
    setFolder(id);
    filterBy({});
    setQuery('');
    setSearch('');
    setSelected('');
    setPage(0);
  }
  useEffect(() => check([]), [active?.id, page, filters, query, threads]);
  useEffect(() => {
    if (!pending) return;
    const timer = setTimeout(
      () => undo(undefined),
      Math.min(30000, Math.max(0, Date.parse(pending.due) - Date.now())),
    );
    return () => clearTimeout(timer);
  }, [pending]);
  const unseen = folders.data?.find((f) => f.role === 'inbox')?.unreadEmails;
  useEffect(() => {
    if (unseen === undefined) return;
    if (
      inbox.current !== undefined &&
      unseen > inbox.current &&
      document.hidden &&
      preference('notify') === 'yes' &&
      'Notification' in window &&
      Notification.permission === 'granted'
    ) {
      const options = {
        body: textLabel('You have new mail.'),
        icon: '/assets/icon192.png',
        tag: 'solidmailer',
      };
      if ('serviceWorker' in navigator)
        void navigator.serviceWorker
          .getRegistration()
          .then((r) => r?.showNotification('solidMailer', options))
          .catch(() => {});
      else
        try {
          new Notification('solidMailer', options);
        } catch {}
    }
    inbox.current = unseen;
  }, [unseen]);
  async function cancel(item: Scheduled) {
    try {
      await api('/api/mail/scheduled/' + item.id, 'DELETE');
      undo(undefined);
      refresh();
      notify('Send canceled. Saved in Drafts.');
    } catch (e) {
      notify(e instanceof Error ? e.message : 'Could not cancel.', true);
    }
  }
  async function bulk(ids: string[], patch: Record<string, unknown>) {
    if (!ids.length || changing) return;
    working(true);
    try {
      checkSet(
        await jmap<SetResult>(user.id, 'Email/set', {
          update: Object.fromEntries(ids.map((id) => [id, patch])),
        }),
      );
      check([]);
      if (ids.includes(selected)) setSelected('');
    } catch (e) {
      notify(e instanceof Error ? e.message : 'Update failed.', true);
    } finally {
      working(false);
      refresh();
    }
  }
  useEffect(() => {
    function handle(e: KeyboardEvent) {
      if (
        document.querySelector('dialog[open]') ||
        e.ctrlKey ||
        e.altKey ||
        e.metaKey ||
        (e.target instanceof HTMLElement &&
          e.target.closest('input,textarea,select,[contenteditable]'))
      )
        return;
      const list = emails.data?.list || [];
      const pos = list.findIndex((m) => m.id === selected);
      const next = list[pos + (e.key === 'j' ? 1 : -1)];
      switch (e.key) {
        case '?':
          keys(true);
          break;
        case 'c':
          setCompose('new');
          break;
        case '/':
          searchBox.current?.focus();
          break;
        case 'j':
        case 'k':
          if (next) open(next);
          break;
        case 'r':
          if (message.data && !message.data.keywords.$draft) setCompose('reply');
          break;
        case 'e': {
          const archive = folders.data?.find((m) => m.role === 'archive');
          if (archive && allowed('i'))
            void bulk(checked.length ? checked : selected ? [selected] : [], {
              mailboxIds: { [archive.id]: true },
            });
          break;
        }
        case 'Escape':
          check([]);
          setSelected('');
          break;
        default:
          return;
      }
      e.preventDefault();
    }
    window.addEventListener('keydown', handle);
    return () => window.removeEventListener('keydown', handle);
  });
  async function mutate(patch: Record<string, unknown>, id = selected) {
    try {
      checkSet(await jmap<SetResult>(user.id, 'Email/set', { update: { [id]: patch } }));
      refresh();
    } catch (reason) {
      notify(reason instanceof Error ? reason.message : 'The message could not be changed.', true);
    }
  }
  function open(email: Email) {
    setSelected(email.id);
    if (allowed('s') && !email.keywords.$seen) void mutate({ 'keywords/$seen': true }, email.id);
  }
  const ordered = [...(folders.data || [])].sort((a, b) => {
    const rank = (value: Mailbox) =>
      ['inbox', 'drafts', 'sent', 'archive', 'junk', 'trash'].indexOf(value.role || '');
    const left = rank(a);
    const right = rank(b);
    return (left < 0 ? 99 : left) - (right < 0 ? 99 : right) || a.name.localeCompare(b.name);
  });
  const title = cross ? 'All folders' : active ? names[active.role || ''] || active.name : 'Mail';
  return (
    <section className={`mail-layout ${selected ? 'mail-open' : ''}`}>
      <aside className="folder-pane">
        <div className="folder-header">
          <span className="eyebrow">WORKSPACE</span>
          <h2>Mail</h2>
          {picker}
          <button
            disabled={!allowed('p')}
            className="button primary compose-button"
            onClick={() => setCompose('new')}
          >
            <Icon name="plus" size={18} />
            New message
          </button>
        </div>
        <nav aria-label="Mail folders">
          {ordered.map((item) => (
            <button
              key={item.id}
              className={`folder ${active?.id === item.id ? 'active' : ''}`}
              onDragOver={(e) => {
                if (dragging.current.length) e.preventDefault();
              }}
              onDrop={(e) => {
                e.preventDefault();
                void bulk(dragging.current, { mailboxIds: { [item.id]: true } });
                dragging.current = [];
              }}
              onClick={() => choose(item.id)}
            >
              <Icon name={icons[item.role || ''] || 'archive'} size={18} />
              <span>{names[item.role || ''] || item.name}</span>
              {item.unreadEmails > 0 && <b>{item.unreadEmails}</b>}
            </button>
          ))}
        </nav>
        {allowed('k') && (
          <div className="folder-actions">
            <button className="text-button" onClick={() => setFolderAction('new')}>
              <Icon name="plus" size={16} />
              New folder
            </button>
            {active && !active.role && (
              <>
                <button className="text-button" onClick={() => setFolderAction('rename')}>
                  Rename folder
                </button>
                <button
                  disabled={!allowed('e')}
                  className="text-button danger-text"
                  onClick={async () => {
                    if (!window.confirm(`Delete “${active.name}”? The folder must be empty.`))
                      return;
                    try {
                      checkSet(
                        await jmap<SetResult>(user.id, 'Mailbox/set', { destroy: [active.id] }),
                      );
                      setFolder('');
                      refresh();
                    } catch (reason) {
                      notify(
                        reason instanceof Error
                          ? reason.message
                          : 'The folder could not be deleted.',
                        true,
                      );
                    }
                  }}
                >
                  Delete folder
                </button>
              </>
            )}
          </div>
        )}
        <div className="folder-note">
          <Icon name="lock" size={14} />
          {user.teamRights ? 'Shared mailbox' : 'Your private mailbox'}
        </div>
      </aside>
      <div className="message-list">
        <header className="mail-list-head">
          <div>
            <h1>{title}</h1>
            <span>{emails.data?.total ?? '…'} messages</span>
          </div>
          <div className="inline-actions compact">
            <button
              className="icon-button"
              hidden={!!user.teamRights}
              aria-label="Scheduled messages"
              title="Scheduled messages"
              onClick={() => showOutbox(true)}
            >
              <Icon name="calendar" size={17} />
            </button>
            <button
              className={filtered ? 'icon-button active' : 'icon-button'}
              aria-label="Advanced search"
              title="Advanced search"
              onClick={() => searchOptions(true)}
            >
              <Icon name="settings" size={17} />
            </button>
            <button className="icon-button" onClick={refresh} aria-label="Refresh mail">
              <Icon name="refresh" size={18} />
            </button>
          </div>
        </header>
        {picker && <div className="mobile-only">{picker}</div>}
        <div className="mobile-only mobile-mail-controls">
          <select
            aria-label="Folder"
            value={active?.id || ''}
            onChange={(event) => choose(event.target.value)}
          >
            {ordered.map((item) => (
              <option key={item.id} value={item.id}>
                {names[item.role || ''] || item.name}
              </option>
            ))}
          </select>
          <button
            disabled={!allowed('p')}
            className="button primary"
            onClick={() => setCompose('new')}
          >
            <Icon name="plus" size={17} />
            Compose
          </button>
        </div>
        <form
          className="mail-search"
          role="search"
          onSubmit={(event) => {
            event.preventDefault();
            setQuery(search.trim());
            setPage(0);
          }}
        >
          <Icon name="search" size={17} />
          <input
            ref={searchBox}
            aria-label="Search messages"
            placeholder={cross ? 'Search all folders' : 'Search this folder'}
            value={search}
            onChange={(event) => {
              setSearch(event.target.value);
              if (!event.target.value) {
                setQuery('');
                setPage(0);
              }
            }}
          />
          <button className="sr-only" type="submit">
            Search
          </button>
        </form>
        <div className="inline-actions message-tools">
          <input
            type="checkbox"
            aria-label="Select page"
            checked={!!checked.length && checked.length === emails.data?.list.length}
            onChange={(e) =>
              check(e.target.checked ? emails.data?.list.map((m) => m.id) || [] : [])
            }
          />
          {checked.length ? (
            <>
              <small>{checked.length}</small>
              <button
                disabled={changing || !allowed('w')}
                className="text-button"
                onClick={() => void bulk(checked, { 'keywords/$seen': true })}
              >
                Read
              </button>
              <button
                disabled={changing || !allowed('w')}
                className="text-button"
                onClick={() => void bulk(checked, { 'keywords/$seen': null })}
              >
                Unread
              </button>
              {ordered
                .filter((f) => f.role === 'archive' || f.role === 'trash')
                .map((f) => (
                  <button
                    key={f.id}
                    className="icon-button"
                    aria-label={f.role === 'archive' ? 'Archive selected' : 'Delete selected'}
                    disabled={changing || !allowed('i')}
                    onClick={() => void bulk(checked, { mailboxIds: { [f.id]: true } })}
                  >
                    <Icon size={16} name={f.role!} />
                  </button>
                ))}
              <select
                aria-label="Move selected"
                disabled={changing || !allowed('i')}
                value=""
                onChange={(e) => {
                  if (e.target.value)
                    void bulk(checked, { mailboxIds: { [e.target.value]: true } });
                }}
              >
                <option value="">Move</option>
                {ordered.map((f) => (
                  <option key={f.id} value={f.id}>
                    {f.name}
                  </option>
                ))}
              </select>
            </>
          ) : (
            <>
              <button
                className="text-button"
                aria-pressed={threads}
                onClick={() => {
                  storePreference('threads', threads ? 'no' : 'yes');
                  collapse(!threads);
                  setPage(0);
                }}
              >
                {threads ? 'Conversations on' : 'Conversations'}
              </button>
              {filtered && (
                <button
                  className="text-button"
                  onClick={() => {
                    filterBy({});
                    setPage(0);
                  }}
                >
                  Clear filters
                </button>
              )}
              <button
                className="text-button"
                aria-label="Keyboard shortcuts"
                onClick={() => keys(true)}
              >
                ?
              </button>
            </>
          )}
        </div>
        {(folders.error || emails.error) && <Notice error>{folders.error || emails.error}</Notice>}
        <div className="messages-scroll">
          {emails.loading && !emails.data ? (
            <Loading />
          ) : !emails.data?.list.length ? (
            <Empty title={query ? 'No matching messages' : 'You’re all caught up.'}>
              {query ? 'Try another search.' : 'Messages in this folder will appear here.'}
            </Empty>
          ) : (
            emails.data.list.map((email) => (
              <div key={email.id} className="selectable-message">
                <input
                  type="checkbox"
                  aria-label={`Select ${email.subject}`}
                  checked={checked.includes(email.id)}
                  onChange={(e) =>
                    check(
                      e.target.checked
                        ? [...checked, email.id]
                        : checked.filter((id) => id !== email.id),
                    )
                  }
                />
                <button
                  draggable={allowed('i')}
                  onDragStart={(e) => {
                    dragging.current = checked.includes(email.id) ? checked : [email.id];
                    e.dataTransfer.effectAllowed = 'move';
                    e.dataTransfer.setData('application/x-solidmailer-message', 'move');
                  }}
                  onDragEnd={() => (dragging.current = [])}
                  className={`message-row ${selected === email.id ? 'selected' : ''} ${email.keywords.$seen ? '' : 'unread'}`}
                  key={email.id}
                  onClick={() => open(email)}
                >
                  <div className="message-row-top">
                    <strong>
                      {email.from?.[0]?.name || email.from?.[0]?.email || 'Unknown sender'}
                    </strong>
                    <time title={date(email.receivedAt)}>
                      {new Date(email.receivedAt).toLocaleDateString(undefined, {
                        month: 'short',
                        day: 'numeric',
                      })}
                    </time>
                  </div>
                  <div className="message-row-subject">
                    {email.keywords.$draft && <span className="draft-label">Draft</span>}
                    <span>{email.subject || '(No subject)'}</span>
                    {email.hasAttachment && <Icon name="paperclip" size={14} />}
                    {email.keywords.$flagged && <Icon name="star" size={14} />}
                  </div>
                  <p>{email.preview}</p>
                </button>
              </div>
            ))
          )}
        </div>
        <div className="pagination">
          <button
            className="icon-button"
            disabled={page === 0 || emails.loading}
            onClick={() => setPage(page - 1)}
            aria-label="Previous page"
          >
            <Icon name="arrow" size={17} />
          </button>
          <span>
            {emails.data?.total
              ? `${page * 50 + 1}–${Math.min((page + 1) * 50, emails.data.total)} of ${emails.data.total}`
              : 'No messages'}
          </span>
          <button
            className="icon-button"
            disabled={emails.loading || (page + 1) * 50 >= (emails.data?.total || 0)}
            onClick={() => setPage(page + 1)}
            aria-label="Next page"
          >
            <Icon name="chevron" size={17} />
          </button>
        </div>
      </div>
      <div className="reading-pane">
        {!selected ? (
          <Empty icon="mail" title="A little room to focus.">
            Select a message to read it here.
          </Empty>
        ) : message.loading && !message.data ? (
          <Loading>Opening message…</Loading>
        ) : message.error ? (
          <Notice error>{message.error}</Notice>
        ) : message.data ? (
          <Reader
            key={message.data.id}
            user={user}
            email={message.data}
            folders={ordered}
            reply={setCompose}
            suggest={(body) => {
              suggest(body);
              setCompose('reply');
            }}
            open={open}
            notify={notify}
            edit={() => setCompose('edit')}
            back={() => setSelected('')}
            change={(patch) => void mutate(patch)}
            destroy={async () => {
              if (!window.confirm('Permanently delete this message?')) return;
              try {
                checkSet(await jmap<SetResult>(user.id, 'Email/set', { destroy: [selected] }));
                setSelected('');
                refresh();
              } catch (reason) {
                notify(
                  reason instanceof Error ? reason.message : 'The message could not be deleted.',
                  true,
                );
              }
            }}
          />
        ) : (
          <Empty title="Message unavailable">
            It may have been moved or deleted on another device.
          </Empty>
        )}
      </div>
      {compose && allowed('p') && (
        <Compose
          key={user.id}
          user={user}
          folders={ordered}
          kind={compose}
          prefill={compose === 'reply' && suggestion ? { to: '', body: suggestion } : undefined}
          scheduled={undo}
          reply={compose !== 'new' && compose !== 'edit' ? message.data : undefined}
          initial={compose === 'edit' ? message.data : undefined}
          close={(draftChanged) => {
            suggest(undefined);
            setCompose(undefined);
            if (!draftChanged) return;
            // Each save replaces the draft with a new Email id. Do not retain
            // the retired row or its reader while waiting for the new list.
            if (compose === 'edit' || active?.role === 'drafts' || cross) {
              setDraftRevision((value) => value + 1);
              check([]);
            }
            if (compose === 'edit') setSelected('');
            refresh();
          }}
          sent={notify}
        />
      )}
      {pending && (
        <div className="undo-send">
          <span>{date(pending.due)}</span>
          <button className="button" onClick={() => void cancel(pending)}>
            Undo send
          </button>
        </div>
      )}
      {outbox && (
        <Modal title="Scheduled messages" close={() => showOutbox(false)}>
          {schedule.error ? (
            <Notice error>{schedule.error}</Notice>
          ) : schedule.loading ? (
            <Loading />
          ) : schedule.data?.length ? (
            schedule.data.map((s) => (
              <div key={s.id} className="resource-row">
                <strong>{s.subject || '(No subject)'}</strong>
                <span>{s.failure || date(s.due)}</span>
                <button className="button" onClick={() => void cancel(s)}>
                  Cancel send
                </button>
              </div>
            ))
          ) : (
            <Empty title="No scheduled messages" />
          )}
        </Modal>
      )}
      {shortcuts && (
        <Modal title="Keyboard shortcuts" close={() => keys(false)}>
          <p>C — Compose · R — Reply · E — Archive</p>
          <p>J / K — Next / previous · / — Search · Esc — Clear selection</p>
        </Modal>
      )}
      {advanced && (
        <Modal title="Advanced search" close={() => searchOptions(false)}>
          <ActionForm
            submit="Search"
            action={async (form) => {
              const criteria: Record<string, string | boolean> = {};
              for (const k of ['from', 'to', 'subject'])
                if (text(form, k)) criteria[k] = text(form, k);
              for (const k of ['after', 'before'])
                if (text(form, k)) criteria[k] = text(form, k) + 'T00:00:00Z';
              if (form.has('all')) criteria.all = true;
              if (form.has('hasAttachment')) criteria.hasAttachment = true;
              filterBy(criteria);
              setPage(0);
              setSelected('');
              setQuery(search.trim());
              searchOptions(false);
            }}
          >
            <Field label="Sender">
              <input name="from" defaultValue={String(filters.from || '')} />
            </Field>
            <Field label="Recipient">
              <input name="to" defaultValue={String(filters.to || '')} />
            </Field>
            <Field label="Subject">
              <input name="subject" defaultValue={String(filters.subject || '')} />
            </Field>
            <div className="pair">
              <Field label="Since (UTC)">
                <input
                  type="date"
                  name="after"
                  defaultValue={String(filters.after || '').slice(0, 10)}
                />
              </Field>
              <Field label="Before (UTC)">
                <input
                  type="date"
                  name="before"
                  defaultValue={String(filters.before || '').slice(0, 10)}
                />
              </Field>
            </div>
            <label className="check">
              <input
                type="checkbox"
                name="hasAttachment"
                defaultChecked={!!filters.hasAttachment}
              />{' '}
              Has attachments
            </label>
            <label className="check">
              <input type="checkbox" name="all" defaultChecked={cross || !filtered} /> All folders
            </label>
          </ActionForm>
        </Modal>
      )}
      {folderAction && (
        <Modal
          title={folderAction === 'new' ? 'New folder' : 'Rename folder'}
          close={() => setFolderAction(undefined)}
        >
          <ActionForm
            action={async (data) => {
              checkSet(
                await jmap<SetResult>(
                  user.id,
                  'Mailbox/set',
                  folderAction === 'new'
                    ? {
                        create: {
                          folder: {
                            name: text(data, 'name'),
                            parentId: text(data, 'parent') || null,
                          },
                        },
                      }
                    : { update: { [active!.id]: { name: text(data, 'name') } } },
                ),
              );
            }}
            done={() => {
              setFolderAction(undefined);
              refresh();
            }}
          >
            <Field label="Folder name">
              <input
                name="name"
                defaultValue={folderAction === 'rename' ? active?.name.split('/').pop() : ''}
                required
                autoFocus
                maxLength={255}
              />
            </Field>
            {folderAction === 'new' && (
              <Field label="Parent folder">
                <select name="parent">
                  <option value="">Top level</option>
                  {ordered.map((item) => (
                    <option key={item.id} value={item.id}>
                      {item.name}
                    </option>
                  ))}
                </select>
              </Field>
            )}
          </ActionForm>
        </Modal>
      )}
    </section>
  );
}
