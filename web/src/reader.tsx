import { MailAI } from './mail-ai';
import { useState } from 'react';
import { address, api, bytes, date, download, jmap, resourceBlob } from './api';
import type { Get, Email, Mailbox, User } from './api';
import type { ComposeKind, Scheduled } from './compose';
import { Icon, Loading, Notice, useLoad, textLabel } from './ui';
import { MessageHtml } from './message-html';
import { DownloadLink } from './download-link';

export function Reader({
  user,
  email,
  folders,
  reply,
  replyAs,
  suggest,
  open,
  notify,
  edit,
  back,
  change,
  destroy,
}: {
  user: User;
  email: Email;
  replyAs?: React.ReactNode;
  folders: Mailbox[];
  suggest: (text: string) => void;
  reply: (kind: ComposeKind) => void;
  open: (email: Email) => void;
  notify: (msg: string, error?: boolean) => void;
  edit: () => void;
  back: () => void;
  change: (patch: Record<string, unknown>) => void;
  destroy: () => void;
}) {
  const allowed = (r: string) => !user.teamRights || user.teamRights.includes(r);
  const [expanded, expand] = useState(false);
  const conversation = useLoad(async () => {
    if (!expanded) return [];
    const ids =
      (await jmap<Get<{ emailIds: string[] }>>(user.id, 'Thread/get', { ids: [email.threadId] }))
        .list[0]?.emailIds || [];
    return (
      await jmap<Get<Email>>(user.id, 'Email/get', {
        ids: ids.slice(-256),
        properties: ['id', 'subject', 'from', 'receivedAt', 'keywords', 'preview'],
      })
    ).list;
  }, [user.id, email.threadId, expanded]);
  const junk = folders.find((f) => f.role === 'junk');
  const isSpam = !!(junk && email.mailboxIds[junk.id]);
  async function explain() {
    try {
      const data = await api<{ reason: string; score: number; junk: boolean } | null>(
        '/api/mail/spam/' + email.id,
      );
      notify(
        data
          ? data.reason + ' · ' + textLabel('Spam score') + ' ' + data.score.toFixed(2)
          : textLabel('No delivery verdict is available for this message.'),
      );
    } catch (e) {
      notify(e instanceof Error ? e.message : 'Could not load verdict.', true);
    }
  }
  async function report() {
    try {
      await api('/api/mail/spam/' + email.id, 'POST', { spam: !isSpam });
      const target = isSpam ? folders.find((f) => f.role === 'inbox') : junk;
      if (target) change({ mailboxIds: { [target.id]: true } });
      notify(isSpam ? 'Marked as safe.' : 'Reported as spam.');
    } catch (e) {
      notify(e instanceof Error ? e.message : 'Could not report.', true);
    }
  }
  const [plain, setPlain] = useState(false);
  // JMAP's HTML display list may contain plain-text fallback/header/footer
  // parts. Only actual HTML selects the rich view; other parts remain text.
  const rich = email.htmlBody.some((part) => part.type.toLowerCase() === 'text/html')
    ? email.htmlBody
        .map((part) => {
          const value = email.bodyValues[part.partId]?.value || '';
          if (part.type.toLowerCase() === 'text/html') return value;
          return `<pre>${value.replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;')}</pre>`;
        })
        .join('\n')
    : '';
  const text = email.textBody.map((part) => email.bodyValues[part.partId]?.value || '').join('\n');
  const truncated = Object.values(email.bodyValues).some((body) => body.isTruncated);
  async function editDraft() {
    if (truncated || Object.values(email.bodyValues).some((body) => body.isEncodingProblem)) {
      notify(
        'This draft could not be loaded in full. Download the original to keep its contents.',
        true,
      );
      return;
    }
    try {
      const queued = user.teamRights ? [] : await api<Scheduled[]>('/api/mail/scheduled');
      if (queued.some((item) => item.email_id === email.id)) {
        notify('Cancel the scheduled send before editing this draft.', true);
        return;
      }
      edit();
    } catch (reason) {
      notify(reason instanceof Error ? reason.message : 'Could not check the draft.', true);
    }
  }
  const trash = folders.find((item) => item.role === 'trash');
  const archive = folders.find((item) => item.role === 'archive');
  return (
    <article className="reader">
      <div className="reader-toolbar">
        <button className="icon-button mobile-only" onClick={back} aria-label="Back to messages">
          <Icon name="arrow" />
        </button>
        {email.keywords.$draft ? (
          <button className="button" disabled={!allowed('p') || !allowed('e')} onClick={editDraft}>
            <Icon name="draft" size={17} />
            Edit draft
          </button>
        ) : (
          <button className="button" disabled={!allowed('p')} onClick={() => reply('reply')}>
            <Icon name="arrow" size={17} />
            Reply
          </button>
        )}
        {!email.keywords.$draft && replyAs}
        <select
          aria-label="More message actions"
          className="reader-more"
          value=""
          onChange={(e) => {
            const action = e.target.value;
            if (action === 'print') window.print();
            else if (action === 'unread') {
              change({ 'keywords/$seen': null });
              back();
            } else if (action === 'report') void report();
            else if (action === 'explain') void explain();
            else if (action) reply(action as ComposeKind);
          }}
        >
          <option value="">More…</option>
          {allowed('p') && !email.keywords.$draft && (
            <>
              <option value="replyAll">Reply all</option>
              <option value="forward">Forward</option>
              <option value="eml">Forward as attachment</option>
              <option hidden={!!user.teamRights} value="report">
                {isSpam ? 'Not spam' : 'Report spam'}
              </option>
            </>
          )}
          <option disabled={!allowed('w')} value="unread">
            Mark unread
          </option>
          {!user.teamRights && <option value="explain">Why was this filed here?</option>}
          <option value="print">Print</option>
        </select>
        {allowed('i') && archive && (
          <button
            className="icon-button"
            aria-label="Archive message"
            onClick={() => change({ mailboxIds: { [archive.id]: true } })}
          >
            <Icon name="archive" />
          </button>
        )}
        <button
          className="icon-button"
          aria-label={email.keywords.$flagged ? 'Unstar message' : 'Star message'}
          disabled={!allowed('w')}
          aria-pressed={!!email.keywords.$flagged}
          onClick={() => change({ 'keywords/$flagged': email.keywords.$flagged ? null : true })}
        >
          <Icon name="star" />
        </button>
        <button
          className="icon-button"
          disabled={!trash || email.mailboxIds[trash.id] ? !allowed('e') : !allowed('i')}
          aria-label="Delete message"
          onClick={() => {
            if (!trash || email.mailboxIds[trash.id]) destroy();
            else change({ mailboxIds: { [trash.id]: true } });
          }}
        >
          <Icon name="trash" />
        </button>
        <label hidden={!allowed('i')} className="move-picker">
          <span className="sr-only">Move to folder</span>
          <select
            value=""
            onChange={(event) => {
              if (event.target.value) change({ mailboxIds: { [event.target.value]: true } });
            }}
          >
            <option value="">Move to…</option>
            {folders.map((folder) => (
              <option value={folder.id} key={folder.id}>
                {folder.name}
              </option>
            ))}
          </select>
        </label>
      </div>
      <div className="reader-scroll">
        <header className="message-heading">
          <h1>{email.subject || '(No subject)'}</h1>
          <div className="sender-line">
            <span className="avatar">
              {(email.from?.[0]?.name || email.from?.[0]?.email || '?').slice(0, 1).toUpperCase()}
            </span>
            <div>
              <strong>{email.from?.[0]?.name || email.from?.[0]?.email || 'Unknown sender'}</strong>
              <small>{email.from?.[0]?.name ? email.from[0].email : ''}</small>
            </div>
            <time dateTime={email.receivedAt}>{date(email.sentAt || email.receivedAt)}</time>
          </div>
          <div className="message-addresses">
            <span>To</span>
            <span>{address(email.to)}</span>
            {!!email.cc?.length && (
              <>
                <span>Cc</span>
                <span>{address(email.cc)}</span>
              </>
            )}
          </div>
          <div className="message-links">
            <button
              className="text-button"
              onClick={() => expand(!expanded)}
              aria-expanded={expanded}
            >
              Conversation
            </button>
            <DownloadLink
              key={`${user.id}:${email.blobId}`}
              owner={user.id}
              blob={email.blobId}
              name="message.eml"
              type="message/rfc822"
            >
              Download original
            </DownloadLink>
            {rich && (
              <button className="text-button" onClick={() => setPlain(!plain)}>
                {plain ? 'Formatted view' : 'Plain text'}
              </button>
            )}
          </div>
        </header>
        {!user.teamRights && (
          <MailAI key={email.id} id={email.id} draft={!!email.keywords.$draft} reply={suggest} />
        )}
        {expanded && (
          <div className="conversation">
            {conversation.loading ? (
              <Loading />
            ) : conversation.error ? (
              <Notice error>{conversation.error}</Notice>
            ) : (
              conversation.data?.map((m) => (
                <button
                  className="text-button"
                  key={m.id}
                  disabled={m.id === email.id}
                  onClick={() => open(m)}
                >
                  {m.from?.[0]?.email} · {date(m.receivedAt)} · {m.preview.slice(0, 60)}
                </button>
              ))
            )}
          </div>
        )}
        {email.attachments
          .filter((p) => p.type === 'text/calendar' || p.name?.toLowerCase().endsWith('.ics'))
          .map((p) => (
            <Meeting
              key={email.id + p.partId}
              message={email.id}
              part={p}
              user={user}
              notify={notify}
            />
          ))}
        {rich && !plain ? (
          <MessageHtml key={email.id} owner={user.id} message={email} html={rich} />
        ) : (
          <pre className="plain-message">
            {text ||
              (rich
                ? 'This message has no plain-text alternative. Use Formatted view to read it.'
                : 'This message has no text body.')}
          </pre>
        )}
        {truncated && (
          <div className="body-limit">
            This preview is truncated. Download the original message to read its complete content.
          </div>
        )}
        {!!email.attachments.length && (
          <section className="attachments">
            <h3>
              <Icon name="paperclip" size={17} />
              {email.attachments.length} attachment{email.attachments.length === 1 ? '' : 's'}
            </h3>
            <div>
              {email.attachments.map((part) => (
                <DownloadLink
                  key={`${user.id}:${part.blobId}`}
                  className="attachment"
                  owner={user.id}
                  blob={part.blobId}
                  name={part.name || 'attachment'}
                  type={part.type}
                >
                  <Icon name="file" size={24} />
                  <span>
                    <strong>{part.name || 'attachment'}</strong>
                    <small>{bytes(part.size)}</small>
                  </span>
                  <Icon name="chevron" size={16} />
                </DownloadLink>
              ))}
            </div>
          </section>
        )}
      </div>
    </article>
  );
}

function Meeting({
  message,
  part,
  user,
  notify,
}: {
  message: string;
  part: Email['attachments'][number];
  user: User;
  notify: (msg: string, error?: boolean) => void;
}) {
  const path = `/api/mail/meetings/${message}/${encodeURIComponent(part.partId)}`;
  const info = useLoad(
    () =>
      api<{
        summary: string;
        method: string;
        start: string | null;
        recurring: boolean;
        can_reply: boolean;
      }>(path),
    [path],
  );
  const [sending, setSending] = useState(false);
  const [answer, setAnswer] = useState('');
  async function respond(status: string) {
    setSending(true);
    try {
      if (status) {
        await api(path, 'POST', { status });
        setAnswer(status);
        notify('Calendar updated. Reply queued.');
      } else {
        await api(
          '/api/mail/import/calendar',
          'POST',
          await resourceBlob(download(user.id, part.blobId, part.name || 'event.ics', part.type)),
        );
        notify('Added to calendar.');
      }
    } catch (e) {
      notify(e instanceof Error ? e.message : textLabel('Could not update calendar.'), true);
    } finally {
      setSending(false);
    }
  }
  if (info.loading) return <Loading />;
  const m = info.data;
  if (!m)
    return (
      <button className="button" disabled={sending} onClick={() => respond('')}>
        Add to calendar
      </button>
    );
  return (
    <section className="card">
      <strong>{m.summary}</strong>
      <div>
        {m.start && date(m.start)} {m.recurring && textLabel('Recurring meeting')}
      </div>
      {m.can_reply ? (
        <div className="inline-actions">
          {(
            [
              ['ACCEPTED', textLabel('Accept')],
              ['TENTATIVE', textLabel('Tentative')],
              ['DECLINED', textLabel('Decline')],
            ] as const
          ).map(([v, label]) => (
            <button
              key={v}
              disabled={sending || answer === v}
              aria-pressed={answer === v}
              className={answer === v ? 'button primary' : 'button'}
              onClick={() => respond(v)}
            >
              {label}
            </button>
          ))}
        </div>
      ) : (
        <small>
          {m.method === 'CANCEL'
            ? 'Meeting cancelled'
            : m.method === 'REPLY'
              ? 'Meeting response'
              : 'Invitation'}
        </small>
      )}
    </section>
  );
}
