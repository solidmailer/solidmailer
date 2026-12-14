import { useEffect, useRef, useState } from 'react';
import type { FormEvent } from 'react';
import { batch, checkSet, fault, jmap, upload } from './api';
import type { Email, Fault, Get, Identity, Mailbox, SetResult, User } from './api';
import { Field, Icon, Loading, Modal, Notice, useLoad } from './ui';

export function Compose({
  user,
  folders,
  reply: replySource,
  initial: initialSource,
  close,
  sent,
}: {
  user: User;
  folders: Mailbox[];
  reply?: Email;
  initial?: Email;
  close: () => void;
  sent: (message: string) => void;
}) {
  // Keep the editor's source snapshot throughout its lifetime.
  const [reply] = useState(replySource);
  const [initial] = useState(initialSource);
  const identities = useLoad(() => jmap<Get<Identity>>(user.id, 'Identity/get'), [user.id]);
  const [identity, setIdentity] = useState('');
  const [to, setTo] = useState(
    initial
      ? initial.to?.map((item) => item.email).join(', ') || ''
      : (reply?.replyTo || reply?.from || [])
          .filter((item) => item.email.toLowerCase() !== user.email.toLowerCase())
          .map((item) => item.email)
          .join(', '),
  );
  const [cc, setCc] = useState(initial?.cc?.map((item) => item.email).join(', ') || '');
  const [bcc, setBcc] = useState(initial?.bcc?.map((item) => item.email).join(', ') || '');
  const [extra, setExtra] = useState(false);
  const [subject, setSubject] = useState(
    initial?.subject ||
      (reply ? (/^re:/i.test(reply.subject) ? reply.subject : `Re: ${reply.subject}`) : ''),
  );
  const [body, setBody] = useState(
    initial
      ? initial.textBody.map((part) => initial.bodyValues[part.partId]?.value || '').join('\n')
      : reply
        ? `\n\nOn ${new Date(reply.receivedAt).toLocaleString()}, ${reply.from?.[0]?.email || 'the sender'} wrote:\n${reply.textBody
            .map((part) => reply.bodyValues[part.partId]?.value || '')
            .join('\n')
            .slice(0, 32000)
            .split('\n')
            .map((line) => `> ${line}`)
            .join('\n')}`
        : '',
  );
  const [attachments, setAttachments] = useState<
    { blobId: string; type: string; name: string; size: number }[]
  >(
    initial?.attachments.map((part) => ({
      blobId: part.blobId,
      type: part.type,
      name: part.name || 'attachment',
      size: part.size,
    })) || [],
  );
  const [draft, setDraft] = useState<string | undefined>(initial?.id);
  const retiredDrafts = useRef(new Set<string>());
  const [busy, setBusy] = useState('');
  const [error, setError] = useState('');
  function addresses(value: string) {
    return value
      .split(/[,;\n]/)
      .map((value) => value.trim())
      .filter(Boolean)
      .map((email) => {
        if (!/^[^\s<>@]+@[^\s<>@]+\.[^\s<>@]+$/.test(email))
          throw new Error(`Check this email address: ${email}`);
        return { email };
      });
  }
  const selected =
    identities.data?.list.find((item) => item.id === identity) ||
    identities.data?.list.find((item) => item.email === initial?.from?.[0]?.email) ||
    [...(reply?.to || []), ...(reply?.cc || [])]
      .map((a) =>
        identities.data?.list.find((i) => i.email.toLowerCase() === a.email.toLowerCase()),
      )
      .find(Boolean) ||
    identities.data?.list.find((item) => item.email === user.default_sender) ||
    identities.data?.list.find((item) => item.email === user.email) ||
    identities.data?.list[0];
  useEffect(() => {
    if (!initial && selected) {
      if (!bcc) setBcc(selected.bcc?.map((item) => item.email).join(', ') || '');
      if (!body && !reply && selected.textSignature) setBody(`\n\n${selected.textSignature}`);
    }
  }, [selected?.id]);
  async function save(send: boolean) {
    if (busy) return;
    setError('');
    setBusy(send ? 'Sending…' : 'Saving draft…');
    try {
      if (!selected) throw new Error('No sender identity is available.');
      const drafts = folders.find((item) => item.role === 'drafts');
      const sentFolder = folders.find((item) => item.role === 'sent');
      if (!drafts || (send && !sentFolder))
        throw new Error('The required mail folders are unavailable.');
      const recipients = addresses(to);
      const carbon = addresses(cc);
      const blind = addresses(bcc);
      if (send && recipients.length + carbon.length + blind.length === 0)
        throw new Error('Add at least one recipient.');
      const value: Record<string, unknown> = {
        mailboxIds: { [drafts.id]: true },
        keywords: { $draft: true },
        from: [{ name: selected.name, email: selected.email }],
        to: recipients,
        cc: carbon,
        bcc: blind,
        subject,
        textBody: [{ partId: 'text', type: 'text/plain' }],
        bodyValues: { text: { value: body } },
        attachments: attachments.map(({ blobId, type, name }) => ({ blobId, type, name })),
      };
      if (selected.replyTo) value.replyTo = selected.replyTo;
      if (reply?.messageId) {
        value.inReplyTo = reply.messageId;
        value.references = [...(reply.references || []), ...reply.messageId].slice(-100);
      }
      const created = await jmap<SetResult>(user.id, 'Email/set', {
        create: { draft: value },
      });
      const emailId = created.created?.draft.id;
      checkSet(created);
      if (!emailId) throw new Error('The draft could not be saved.');
      if (draft && draft !== emailId) retiredDrafts.current.add(draft);
      retiredDrafts.current.delete(emailId);
      setDraft(emailId);
      if (attachments.length) {
        // Part blob IDs belong to the immutable source message. Resolve the
        // replacement's IDs before deleting that source so another save or an
        // explicit send retry can still read every attachment.
        const saved = await jmap<Get<Email>>(user.id, 'Email/get', {
          ids: [emailId],
          properties: ['attachments'],
        });
        const parts = saved.list[0]?.attachments;
        if (!parts || parts.length !== attachments.length)
          throw new Error('The saved attachments could not be reloaded.');
        setAttachments(
          parts.map((part) => ({
            blobId: part.blobId,
            type: part.type,
            name: part.name || 'attachment',
            size: part.size,
          })),
        );
      }
      if (retiredDrafts.current.size) {
        const retired = await jmap<SetResult>(user.id, 'Email/set', {
          destroy: [...retiredDrafts.current],
        });
        for (const id of retired.destroyed || []) retiredDrafts.current.delete(id);
        for (const [id, error] of Object.entries(retired.notDestroyed || {})) {
          if (error.type === 'notFound') retiredDrafts.current.delete(id);
          else throw new Error(fault(error));
        }
      }
      if (!send) {
        sent('Draft saved.');
        close();
        return;
      }
      const responses = await batch([
        [
          'EmailSubmission/set',
          {
            accountId: user.id,
            create: { send: { emailId, identityId: selected.id } },
            onSuccessUpdateEmail: {
              '#send': {
                mailboxIds: { [sentFolder!.id]: true },
                'keywords/$draft': null,
                'keywords/$seen': true,
              },
            },
          },
          'send',
        ],
      ]);
      if (responses[0]?.[0] !== 'EmailSubmission/set')
        throw new Error(fault(responses[0]?.[1] as unknown as Fault));
      checkSet(responses[0][1] as unknown as SetResult);
      // The submission is already durable. A failed Sent-folder follow-up must
      // never offer to send it again.
      let message = 'Message submitted for delivery.';
      try {
        if (responses[1]?.[0] !== 'Email/set') throw new Error();
        checkSet(responses[1][1] as unknown as SetResult);
      } catch {
        message = 'Message submitted for delivery. Its Sent-folder update could not be completed.';
      }
      sent(message);
      close();
    } catch (reason) {
      setError(
        (reason instanceof Error ? reason.message : 'The operation failed.') +
          (send ? ' Check Sent before retrying if the connection was interrupted.' : ''),
      );
    } finally {
      setBusy('');
    }
  }
  return (
    <Modal
      title={reply ? 'Reply' : 'New message'}
      wide
      close={() => {
        if (
          !busy &&
          ((!to && !subject && !body && !attachments.length) ||
            window.confirm('Close this message? Unsaved edits will be discarded.'))
        )
          close();
      }}
    >
      <form
        className="compose"
        onSubmit={(event: FormEvent) => {
          event.preventDefault();
          void save(true);
        }}
      >
        {identities.loading && <Loading>Loading sender addresses…</Loading>}
        {identities.error && <Notice error>{identities.error}</Notice>}
        <fieldset disabled={!!busy}>
          <Field label="From">
            <select
              value={selected?.id || ''}
              onChange={(event) => setIdentity(event.target.value)}
            >
              {identities.data?.list.map((item) => (
                <option key={item.id} value={item.id}>
                  {item.name ? `${item.name} <${item.email}>` : item.email}
                </option>
              ))}
            </select>
          </Field>
          <div className="recipient-row">
            <Field label="To">
              <input
                value={to}
                onChange={(event) => setTo(event.target.value)}
                placeholder="name@example.com"
                autoFocus
              />
            </Field>
            <button type="button" className="text-button" onClick={() => setExtra(!extra)}>
              Cc / Bcc
            </button>
          </div>
          {(extra || cc || bcc) && (
            <>
              <Field label="Cc">
                <input value={cc} onChange={(event) => setCc(event.target.value)} />
              </Field>
              <Field label="Bcc">
                <input value={bcc} onChange={(event) => setBcc(event.target.value)} />
              </Field>
            </>
          )}
          <Field label="Subject">
            <input
              value={subject}
              onChange={(event) => setSubject(event.target.value)}
              maxLength={8192}
            />
          </Field>
          <label className="sr-only" htmlFor="message-body">
            Message
          </label>
          <textarea
            id="message-body"
            className="message-editor"
            value={body}
            onChange={(event) => setBody(event.target.value)}
            placeholder="Write your message…"
            maxLength={2 * 1024 * 1024}
          />
          {!!attachments.length && (
            <div className="compose-attachments">
              {attachments.map((item, index) => (
                <span key={index}>
                  <Icon name="paperclip" size={15} />
                  {item.name}
                  <button
                    type="button"
                    className="icon-button"
                    aria-label={`Remove ${item.name}`}
                    onClick={() => setAttachments(attachments.filter((_, n) => n !== index))}
                  >
                    <Icon name="x" size={14} />
                  </button>
                </span>
              ))}
            </div>
          )}
        </fieldset>
        {error && <Notice error>{error}</Notice>}
        <div className="compose-footer">
          <button className="button primary" type="submit" disabled={!!busy || !selected}>
            <Icon name="send" size={17} />
            {busy || 'Send message'}
          </button>
          <button
            className="button"
            type="button"
            disabled={!!busy || !selected}
            onClick={() => void save(false)}
          >
            Save draft
          </button>
          <label className={`button attachment-picker ${busy ? 'disabled' : ''}`}>
            <Icon name="paperclip" size={18} />
            <span>Attach files</span>
            <input
              type="file"
              multiple
              disabled={!!busy}
              onChange={async (event) => {
                const files = Array.from(event.target.files || []);
                event.target.value = '';
                if (!files.length) return;
                setBusy('Uploading…');
                setError('');
                try {
                  for (const file of files) {
                    if (file.size > 25 * 1024 * 1024) throw new Error(`${file.name} is too large.`);
                    const value = await upload(user.id, file);
                    setAttachments((items) => [
                      ...items,
                      { ...value, name: file.name, type: file.type || 'application/octet-stream' },
                    ]);
                  }
                } catch (reason) {
                  setError(reason instanceof Error ? reason.message : 'The upload failed.');
                } finally {
                  setBusy('');
                }
              }}
            />
          </label>
        </div>
      </form>
    </Modal>
  );
}
