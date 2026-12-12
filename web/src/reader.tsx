import { useState } from 'react';
import { address, bytes, date } from './api';
import type { Email, Mailbox, User } from './api';
import { Icon } from './ui';
import { MessageHtml } from './message-html';
import { DownloadLink } from './download-link';

export function Reader({
  user,
  email,
  folders,
  reply,
  edit,
  back,
  change,
  destroy,
}: {
  user: User;
  email: Email;
  folders: Mailbox[];
  reply: () => void;
  edit: () => void;
  back: () => void;
  change: (patch: Record<string, unknown>) => void;
  destroy: () => void;
}) {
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
  const trash = folders.find((item) => item.role === 'trash');
  const archive = folders.find((item) => item.role === 'archive');
  return (
    <article className="reader">
      <div className="reader-toolbar">
        <button className="icon-button mobile-only" onClick={back} aria-label="Back to messages">
          <Icon name="arrow" />
        </button>
        {email.keywords.$draft ? (
          <button className="button" onClick={edit}>
            <Icon name="draft" size={17} />
            Edit draft
          </button>
        ) : (
          <button className="button" onClick={reply}>
            <Icon name="arrow" size={17} />
            Reply
          </button>
        )}
        {archive && (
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
          aria-pressed={!!email.keywords.$flagged}
          onClick={() => change({ 'keywords/$flagged': email.keywords.$flagged ? null : true })}
        >
          <Icon name="star" />
        </button>
        <button
          className="icon-button"
          aria-label="Delete message"
          onClick={() => {
            if (!trash || email.mailboxIds[trash.id]) destroy();
            else change({ mailboxIds: { [trash.id]: true } });
          }}
        >
          <Icon name="trash" />
        </button>
        <label className="move-picker">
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
