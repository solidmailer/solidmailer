import { textLabel } from './ui';
import { useEffect, useRef, useState } from 'react';
import type { FormEvent } from 'react';
import { api, batch, checkSet, fault, jmap, upload } from './api';
import type { Email, Fault, Get, Identity, Mailbox, SetResult, User } from './api';
import { Field, Icon, Loading, Modal, Notice, useLoad } from './ui';

import { clean, htmlText, plain, RichEditor } from './rich-editor';
import { suggestions } from './dav';
import { preference, localDate } from './preferences';
export type ComposeKind = 'new' | 'reply' | 'replyAll' | 'edit' | 'forward' | 'eml';
export interface Prefill {
  to: string;
  subject?: string;
  body?: string;
  file?: File;
}
export interface Scheduled {
  id: string;
  due: string;
  email_id: string;
  subject?: string;
  failure?: string;
}
interface Template {
  id: string;
  name: string;
  subject: string;
  body: string;
  html: string;
}
interface Attachment {
  blobId: string;
  type: string;
  name: string;
  size: number;
  cid?: string | null;
}
function asAttachment(part: Email['attachments'][number]) {
  return {
    blobId: part.blobId,
    type: part.type,
    name: part.name || 'attachment',
    size: part.size,
    cid: part.cid,
  };
}
function partsOf(email: Email) {
  const list = [...email.attachments];
  function walk(part: Email['attachments'][number]) {
    if (part.cid && part.type.startsWith('image/') && !list.some((p) => p.partId === part.partId))
      list.push(part);
    part.subParts?.forEach(walk);
  }
  const root = (email as Email & { bodyStructure?: Email['attachments'][number] }).bodyStructure;
  if (root) walk(root);
  return list.map(asAttachment);
}
export function Compose({
  user,
  folders,
  kind,
  prefill,
  scheduled,
  reply: replySource,
  initial: initialSource,
  close,
  sent,
}: {
  user: User;
  folders: Mailbox[];
  kind?: ComposeKind;
  scheduled?: (s: Scheduled) => void;
  prefill?: Prefill;
  reply?: Email;
  initial?: Email;
  close: (draftChanged: boolean) => void;
  sent: (message: string) => void;
}) {
  // Keep the editor's source snapshot throughout its lifetime.
  const [source] = useState(replySource);
  const forward = kind === 'forward' || kind === 'eml';
  const reply = forward ? undefined : source;
  const contacts = useLoad(suggestions, [user.id]);
  const [index, reload] = useState(0);
  const templates = useLoad(() => api<Template[]>('/api/mail/templates'), [user.id, index]);
  const [when, setWhen] = useState('');
  const [delay, setDelay] = useState(user.teamRights ? 0 : Number(preference('delay', '0')));
  const [automatic, setAutomatic] = useState('');
  const saving = useRef(false);
  const saved = useRef('');
  const dirty = useRef(false);
  const [html, setHtml] = useState(
    () =>
      initialSource?.htmlBody
        .filter((p) => p.type === 'text/html')
        .map((p) => clean(initialSource.bodyValues[p.partId]?.value || ''))
        .join('') || '',
  );
  const [rich, setRich] = useState(!!html);
  const [initial] = useState(initialSource);
  const identities = useLoad(() => jmap<Get<Identity>>(user.id, 'Identity/get'), [user.id]);
  const [identity, setIdentity] = useState('');
  const [to, setTo] = useState(
    initial
      ? initial.to?.map((item) => item.email).join(', ') || ''
      : prefill?.to ||
          (reply?.replyTo?.length ? reply.replyTo : reply?.from || [])
            .filter((item) => item.email.toLowerCase() !== user.email.toLowerCase())
            .map((item) => item.email)
            .join(', '),
  );
  const [cc, setCc] = useState(
    initial?.cc?.map((item) => item.email).join(', ') ||
      (kind === 'replyAll'
        ? [
            ...new Set(
              [...(reply?.to || []), ...(reply?.cc || [])].map((a) => a.email.toLowerCase()),
            ),
          ]
            .filter(
              (email) =>
                email !== user.email.toLowerCase() && !to.toLowerCase().split(', ').includes(email),
            )
            .join(', ')
        : ''),
  );
  const [bcc, setBcc] = useState(initial?.bcc?.map((item) => item.email).join(', ') || '');
  const [extra, setExtra] = useState(false);
  const [subject, setSubject] = useState(
    initial?.subject ||
      prefill?.subject ||
      (forward ? 'Fwd: ' + (source?.subject || '') : '') ||
      (reply ? (/^re:/i.test(reply.subject) ? reply.subject : `Re: ${reply.subject}`) : ''),
  );
  const [body, setBody] = useState(
    initial
      ? initial.textBody.map((part) => initial.bodyValues[part.partId]?.value || '').join('\n')
      : prefill?.body ||
          (kind === 'forward' && source
            ? `\n\n---------- Forwarded message ----------\nFrom: ${source.from?.[0]?.email || ''}\nSubject: ${source.subject}\n\n${source.textBody.map((part) => source.bodyValues[part.partId]?.value || '').join('\n') || plain(source.htmlBody.map((part) => source.bodyValues[part.partId]?.value || '').join(''))}`
            : reply
              ? `\n\nOn ${new Date(reply.receivedAt).toLocaleString()}, ${reply.from?.[0]?.email || 'the sender'} wrote:\n${reply.textBody
                  .map((part) => reply.bodyValues[part.partId]?.value || '')
                  .join('\n')
                  .slice(0, 32000)
                  .split('\n')
                  .map((line) => `> ${line}`)
                  .join('\n')}`
              : ''),
  );
  const [attachments, setAttachments] = useState<Attachment[]>(() =>
    initial
      ? partsOf(initial)
      : kind === 'forward' && source
        ? source.attachments.map(asAttachment)
        : kind === 'eml' && source
          ? [
              {
                name: 'forwarded.eml',
                type: 'message/rfc822',
                size: source.size,
                blobId: source.blobId,
              },
            ]
          : [],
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
      if (!body && !reply && selected.htmlSignature) {
        const signature = clean('<br><br>' + selected.htmlSignature);
        setBody(plain(signature));
        setHtml(signature);
        setRich(true);
      } else if (!body && !reply && selected.textSignature)
        setBody(`\n\n${selected.textSignature}`);
    }
  }, [selected?.id]);
  const key = JSON.stringify([
    selected?.id,
    to,
    cc,
    bcc,
    subject,
    body,
    rich ? html : '',
    attachments.map((p) => [p.name, p.size, p.cid]),
  ]);
  const editing = useRef(key);
  editing.current = key;
  useEffect(() => {
    if (prefill?.file) void attach([prefill.file]);
    if (prefill || forward || reply) dirty.current = true;
  }, []);
  const latest = useRef(() => {});
  latest.current = () => {
    if (
      (!user.teamRights || user.teamRights.includes('e')) &&
      dirty.current &&
      selected &&
      !busy &&
      !saving.current &&
      key !== saved.current &&
      (to || cc || subject || body || html || attachments.length)
    )
      void save(false, true);
  };
  useEffect(() => {
    const timer = setInterval(() => latest.current(), 4000);
    const leave = (e: BeforeUnloadEvent) => {
      if (dirty.current || saving.current) {
        e.preventDefault();
        e.returnValue = true;
      }
    };
    window.addEventListener('beforeunload', leave);
    return () => {
      clearInterval(timer);
      window.removeEventListener('beforeunload', leave);
    };
  }, []);
  async function attach(files: File[], inline = false) {
    if (!files.length || busy || saving.current) return;
    setBusy('Uploading…');
    setError('');
    try {
      for (const file of files) {
        if (file.size > (inline ? 1 : 25) * 1024 * 1024)
          throw new Error(`${file.name} is too large.`);
        if (inline && !/^image\/(png|gif|jpeg|webp)$/.test(file.type))
          throw new Error('Choose a PNG, JPEG, GIF or WebP image.');
        const value = await upload(user.id, file);
        const cid = inline ? crypto.randomUUID() + '@inline' : null;
        if (cid) setHtml((value) => value + '<img src="cid:' + cid + '" alt="Image">');
        setAttachments((items) => [
          ...items,
          { ...value, cid, name: file.name, type: file.type || 'application/octet-stream' },
        ]);
        dirty.current = true;
      }
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'The upload failed.');
    } finally {
      setBusy('');
    }
  }
  async function save(send: boolean, auto = false) {
    if (busy || saving.current) return;
    saving.current = true;
    setError('');
    if (auto) setAutomatic('Saving…');
    else setBusy(send ? 'Sending…' : 'Saving draft…');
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
        bodyValues: { text: { value: body }, ...(rich ? { html: { value: clean(html) } } : {}) },
        ...(rich ? { htmlBody: [{ partId: 'html', type: 'text/html' }] } : {}),
        attachments: attachments.map(({ blobId, type, name, cid }) => ({
          blobId,
          type,
          name,
          ...(rich && cid ? { cid, disposition: 'inline' } : {}),
        })),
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
          properties: ['attachments', 'bodyStructure'],
        });
        const parts = saved.list[0] && partsOf(saved.list[0]);
        if (!parts || parts.length !== attachments.length)
          throw new Error('The saved attachments could not be reloaded.');
        setAttachments(parts);
      }
      for (const id of retiredDrafts.current) {
        if (user.teamRights) {
          if (user.teamRights.includes('e'))
            checkSet(await jmap<SetResult>(user.id, 'Email/set', { destroy: [id] }));
        } else await api('/api/mail/drafts/' + id, 'DELETE');
        retiredDrafts.current.delete(id);
      }
      saved.current = key;
      if (auto) {
        if (key === editing.current) dirty.current = false;
        setAutomatic('Draft saved');
        return;
      }
      dirty.current = false;
      if (!send) {
        sent('Draft saved.');
        close(true);
        return;
      }
      if (when || delay) {
        const schedule = await api<Scheduled>('/api/mail/scheduled', 'POST', {
          email_id: emailId,
          identity_id: selected.id,
          ...(when ? { send_at: new Date(when).toISOString() } : { delay_seconds: delay }),
        });
        scheduled?.(schedule);
        sent(when ? 'Message scheduled.' : 'Message queued.');
        close(true);
        return;
      }
      const responses = await batch([
        [
          'EmailSubmission/set',
          {
            accountId: user.id,
            create: { send: { emailId, identityId: selected.id } },
            onSuccessUpdateEmail: user.teamRights
              ? undefined
              : {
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
      let message: string = textLabel('Message submitted for delivery.');
      try {
        if (!user.teamRights) {
          if (responses[1]?.[0] !== 'Email/set') throw new Error();
          checkSet(responses[1][1] as unknown as SetResult);
        }
      } catch {
        message = textLabel(
          'Message submitted for delivery. Its Sent-folder update could not be completed.',
        );
      }
      sent(message);
      close(true);
    } catch (reason) {
      if (auto) {
        setAutomatic(reason instanceof Error ? reason.message : 'Draft could not be saved.');
        return;
      }
      setError(
        (reason instanceof Error ? reason.message : 'The operation failed.') +
          (send ? ' Check Sent before retrying if the connection was interrupted.' : ''),
      );
    } finally {
      saving.current = false;
      setBusy('');
    }
  }
  return (
    <Modal
      title={
        forward ? 'Forward' : kind === 'replyAll' ? 'Reply all' : reply ? 'Reply' : 'New message'
      }
      wide
      close={() => {
        if (
          !saving.current &&
          !busy &&
          ((!to && !subject && !body && !attachments.length) ||
            window.confirm('Close this message? Unsaved edits will be discarded.'))
        )
          close(!!draft && draft !== initial?.id);
      }}
    >
      <form
        className="compose"
        noValidate
        onChange={() => (dirty.current = true)}
        onDragOver={(e) => e.preventDefault()}
        onDrop={(e) => {
          e.preventDefault();
          void attach(Array.from(e.dataTransfer.files));
        }}
        onSubmit={(event: FormEvent) => {
          event.preventDefault();
          void save(true);
        }}
      >
        {identities.loading && <Loading>Loading sender addresses…</Loading>}
        {identities.error && <Notice error>{identities.error}</Notice>}
        <fieldset disabled={!!busy}>
          <datalist id="recipients">
            {contacts.data?.map((v, i) => (
              <option value={v.email} key={i}>
                {v.name}
              </option>
            ))}
          </datalist>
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
                type="email"
                multiple
                list="recipients"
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
                <input
                  type="email"
                  multiple
                  list="recipients"
                  value={cc}
                  onChange={(event) => setCc(event.target.value)}
                />
              </Field>
              <Field label="Bcc">
                <input
                  type="email"
                  multiple
                  list="recipients"
                  value={bcc}
                  onChange={(event) => setBcc(event.target.value)}
                />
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
          <div className="inline-actions composer-tools">
            <button
              className="text-button"
              type="button"
              onClick={() => {
                if (!rich) setHtml(htmlText(body));
                setRich(!rich);
                dirty.current = true;
              }}
            >
              {rich ? 'Plain text' : 'Rich text'}
            </button>
            <select
              aria-label="Templates"
              value=""
              onChange={async (e) => {
                const id = e.target.value;
                if (!id) return;
                try {
                  if (id === 'save') {
                    const name = prompt('Template name');
                    if (!name) return;
                    await api('/api/mail/templates', 'POST', {
                      name,
                      subject,
                      body,
                      html: rich ? clean(html) : '',
                    });
                    reload(index + 1);
                    setAutomatic('Template saved');
                    return;
                  }
                  if (id.startsWith('delete:')) {
                    if (confirm('Delete this template?')) {
                      await api('/api/mail/templates/' + id.slice(7), 'DELETE');
                      reload(index + 1);
                    }
                    return;
                  }
                  const t = templates.data?.find((t) => t.id === id);
                  if (!t) return;
                  setSubject(t.subject);
                  setBody(t.body);
                  setRich(!!t.html);
                  setHtml(clean(t.html));
                  dirty.current = true;
                } catch (e) {
                  setError(e instanceof Error ? e.message : 'Template unavailable.');
                }
              }}
            >
              <option value="">Templates</option>
              <option value="save">Save as template</option>
              {templates.data?.map((t) => (
                <option key={t.id} value={t.id}>
                  {t.name}
                </option>
              ))}
              {!!templates.data?.length && (
                <optgroup label="Delete template">
                  {templates.data.map((t) => (
                    <option key={t.id} value={'delete:' + t.id}>
                      {t.name}
                    </option>
                  ))}
                </optgroup>
              )}
            </select>
            <select
              hidden={!!user.teamRights}
              disabled={!!user.teamRights}
              aria-label="Delivery time"
              value={when ? 'schedule' : String(delay)}
              onChange={(e) => {
                if (e.target.value === 'schedule')
                  setWhen(localDate(new Date(Date.now() + 3600000).toISOString()));
                else {
                  setWhen('');
                  setDelay(Number(e.target.value));
                }
              }}
            >
              <option value="0">Send now</option>
              <option value="10">Undo for 10s</option>
              <option value="30">Undo for 30s</option>
              <option value="schedule">Schedule…</option>
            </select>
            {when && (
              <input
                aria-label="Send at"
                type="datetime-local"
                value={when}
                onChange={(e) => setWhen(e.target.value)}
              />
            )}
          </div>
          {rich ? (
            <RichEditor
              owner={user.id}
              value={html}
              changed={(h, b) => {
                setHtml(h);
                setBody(b);
                dirty.current = true;
              }}
              images={attachments}
              disabled={!!busy}
              inline={(file) => void attach([file], true)}
            />
          ) : (
            <>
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
            </>
          )}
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
                    disabled={automatic === textLabel('Saving…')}
                    onClick={() => {
                      dirty.current = true;
                      setAttachments(attachments.filter((_, n) => n !== index));
                      if (item.cid)
                        setHtml((h) =>
                          h.replace(
                            new RegExp(
                              '<img [^>]*' +
                                item.cid!.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') +
                                '[^>]*>',
                              'g',
                            ),
                            '',
                          ),
                        );
                    }}
                  >
                    <Icon name="x" size={14} />
                  </button>
                </span>
              ))}
            </div>
          )}
        </fieldset>
        <small role="status">{automatic}</small>
        {error && <Notice error>{error}</Notice>}
        <div className="compose-footer">
          <button
            className="button primary"
            type="submit"
            disabled={!!busy || !selected || automatic === textLabel('Saving…')}
          >
            <Icon name="send" size={17} />
            {busy || (when ? 'Schedule message' : 'Send message')}
          </button>
          <button
            className="button"
            type="button"
            disabled={!!busy || !selected || automatic === textLabel('Saving…')}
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
              onChange={(event) => {
                void attach(Array.from(event.target.files || []));
                event.target.value = '';
              }}
            />
          </label>
        </div>
      </form>
    </Modal>
  );
}
