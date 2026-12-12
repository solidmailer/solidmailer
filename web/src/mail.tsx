import { useEffect, useState } from 'react';
import { batch, checkSet, date, fault, jmap, mailboxes } from './api';
import type { Email, Fault, Get, Mailbox, Query, SetResult, User } from './api';
import { ActionForm, Empty, Field, Icon, Loading, Modal, Notice, text, useLoad } from './ui';
import { Compose } from './compose';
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
  inbox: 'Inbox',
  drafts: 'Drafts',
  sent: 'Sent',
  archive: 'Archive',
  trash: 'Trash',
  junk: 'Junk',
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
  const [epoch, setEpoch] = useState(0);
  const refresh = () => setEpoch((value) => value + 1);
  const [folder, setFolder] = useState('');
  const [selected, setSelected] = useState('');
  const [search, setSearch] = useState('');
  const [query, setQuery] = useState('');
  const [page, setPage] = useState(0);
  const [compose, setCompose] = useState<'new' | 'reply' | 'edit'>();
  const [folderAction, setFolderAction] = useState<'new' | 'rename'>();
  const folders = useLoad(() => mailboxes(user.id), [user.id, epoch], [user.id]);
  const active =
    folders.data?.find((item) => item.id === folder) ||
    folders.data?.find((item) => item.role === 'inbox');
  const emails = useLoad(
    async () => {
      if (!active) return { list: [] as Email[], total: 0 };
      const filter: Record<string, unknown> = { inMailbox: active.id };
      if (query) filter.text = query;
      const responses = await batch([
        [
          'Email/query',
          {
            accountId: user.id,
            filter,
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
    [user.id, active?.id, epoch, query, page],
    [user.id, active?.id, query, page],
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
    const events = new EventSource('/jmap/events?types=Email,Mailbox,EmailSubmission&ping=60');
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
    setSelected('');
    setPage(0);
  }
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
    if (!email.keywords.$seen) void mutate({ 'keywords/$seen': true }, email.id);
  }
  const ordered = [...(folders.data || [])].sort((a, b) => {
    const rank = (value: Mailbox) =>
      ['inbox', 'drafts', 'sent', 'archive', 'junk', 'trash'].indexOf(value.role || '');
    const left = rank(a);
    const right = rank(b);
    return (left < 0 ? 99 : left) - (right < 0 ? 99 : right) || a.name.localeCompare(b.name);
  });
  const title = active ? names[active.role || ''] || active.name : 'Mail';
  return (
    <section className={`mail-layout ${selected ? 'mail-open' : ''}`}>
      <aside className="folder-pane">
        <div className="folder-header">
          <span className="eyebrow">WORKSPACE</span>
          <h2>Mail</h2>
          <button className="button primary compose-button" onClick={() => setCompose('new')}>
            <Icon name="plus" size={18} />
            New message
          </button>
        </div>
        <nav aria-label="Mail folders">
          {ordered.map((item) => (
            <button
              key={item.id}
              className={`folder ${active?.id === item.id ? 'active' : ''}`}
              onClick={() => choose(item.id)}
            >
              <Icon name={icons[item.role || ''] || 'archive'} size={18} />
              <span>{names[item.role || ''] || item.name}</span>
              {item.unreadEmails > 0 && <b>{item.unreadEmails}</b>}
            </button>
          ))}
        </nav>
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
                className="text-button danger-text"
                onClick={async () => {
                  if (!window.confirm(`Delete “${active.name}”? The folder must be empty.`)) return;
                  try {
                    checkSet(
                      await jmap<SetResult>(user.id, 'Mailbox/set', { destroy: [active.id] }),
                    );
                    setFolder('');
                    refresh();
                  } catch (reason) {
                    notify(
                      reason instanceof Error ? reason.message : 'The folder could not be deleted.',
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
        <div className="folder-note">
          <Icon name="lock" size={14} />
          Your private mailbox
        </div>
      </aside>
      <div className="message-list">
        <header className="mail-list-head">
          <div>
            <h1>{title}</h1>
            <span>{emails.data?.total ?? '…'} messages</span>
          </div>
          <button className="icon-button" onClick={refresh} aria-label="Refresh mail">
            <Icon name="refresh" size={18} />
          </button>
        </header>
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
          <button className="button primary" onClick={() => setCompose('new')}>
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
            aria-label="Search messages"
            placeholder="Search this folder"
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
              <button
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
            reply={() => setCompose('reply')}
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
      {compose && (
        <Compose
          key={user.id}
          user={user}
          folders={ordered}
          reply={compose === 'reply' ? message.data : undefined}
          initial={compose === 'edit' ? message.data : undefined}
          close={() => setCompose(undefined)}
          sent={(text) => {
            notify(text);
            refresh();
          }}
        />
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
