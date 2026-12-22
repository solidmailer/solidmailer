import { useEffect, useState } from 'react';
import { api } from './api';
import { ActionForm, Field, Notice, textLabel, useLoad } from './ui';
import { providers, tasks, taskList, type Task, type Provider, type Routes } from './ai';

const signals = {
  payment_change: textLabel('The sender asks for a change to payment or bank details.'),
  credentials: textLabel('The message asks you to sign in or provide credentials.'),
  impersonation: textLabel('The sender may be impersonating a person or organization.'),
  urgency: textLabel('The message pressures you to act quickly.'),
  reply_mismatch: textLabel('The reply address may use a different domain.'),
  suspicious_link: textLabel('The message contains a potentially misleading link.'),
  sensitive_data: textLabel('The sender asks for sensitive information.'),
};
interface Assessment {
  risk: 'low' | 'medium' | 'high';
  signals: (keyof typeof signals)[];
  provider: Provider;
  truncated: boolean;
}
interface Options {
  available: boolean;
  opted_out?: boolean;
  revision: string;
  routes: Routes;
  automatic: boolean;
  redact: boolean;
  max_chars: number;
  risk?: Assessment;
  pending: boolean;
}
interface Answer {
  risk?: Assessment;
  text?: string;
  messages: number;
  truncated: boolean;
}

export function MailPrivacy() {
  const [epoch, update] = useState(0);
  const state = useLoad(() => api<Options>('/api/mail/ai'), [epoch]);
  const data = state.data;
  if (!data?.available) return null;
  return (
    <section className="card">
      <h2>AI privacy</h2>
      <ActionForm
        submit={data.opted_out ? 'Allow AI for this mailbox' : 'Turn off AI for this mailbox'}
        action={async () => {
          await api('/api/mail/ai', 'PUT', { opted_out: !data.opted_out });
          update((n) => n + 1);
        }}
      >
        {data.opted_out ? (
          <p>AI is off for this mailbox.</p>
        ) : (
          <>
            {data.automatic && data.routes.phishing && (
              <p>Automatic phishing checks use {providers[data.routes.phishing.provider]}.</p>
            )}
            <p className="hint">
              Turning AI off stops new checks and clears saved AI warnings. Requests already sent
              cannot be recalled.
            </p>
          </>
        )}
      </ActionForm>
    </section>
  );
}

function Warning({ result }: { result: Assessment }) {
  const low = result.risk === 'low';
  return (
    <Notice error={!low}>
      <strong>
        {low
          ? 'AI found no clear warning signs'
          : result.risk === 'high'
            ? 'High phishing risk'
            : 'Possible phishing'}
      </strong>{' '}
      · {providers[result.provider]}
      {low ? (
        <p>A check can miss threats.</p>
      ) : (
        <>
          <ul>
            {result.signals.map((v, i) => (
              <li key={i}>{signals[v]}</li>
            ))}
          </ul>
          Verify requests through a trusted channel.
        </>
      )}
      {result.truncated && <p>Only part of this message was checked.</p>}
    </Notice>
  );
}

export function MailAI({
  id,
  draft,
  reply,
}: {
  id: string;
  draft: boolean;
  reply: (text: string) => void;
}) {
  const path = '/api/mail/ai/' + id;
  const [poll, tick] = useState(0);
  const state = useLoad(() => api<Options>(path), [path, poll], [path]);
  const data = state.data;
  const [task, select] = useState<Task>();
  const [answer, setAnswer] = useState<Answer>();
  const [manual, setManual] = useState<Assessment>();
  const [language, setLanguage] = useState('English');
  const [notes, setNotes] = useState('');
  const [thread, include] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  useEffect(() => {
    if (!data?.pending || manual || poll >= 42) return;
    const timer = setTimeout(() => tick((v) => v + 1), 5000);
    return () => clearTimeout(timer);
  }, [data, poll, manual]);
  if (!data?.available || data.opted_out) return null;
  const choices = taskList.filter((t) => data.routes[t] && (!draft || t !== 'reply'));
  if (!choices.length) return null;
  const risk = manual || data.risk;
  const route = task && data.routes[task];
  function change(value?: Task) {
    select(value);
    setAnswer(undefined);
    setError('');
  }
  async function run() {
    if (!task || !data || busy) return;
    setError('');
    setBusy(true);
    setAnswer(undefined);
    try {
      const result = await api<Answer>(path, 'POST', {
        task,
        revision: data.revision,
        ...(task === 'summary'
          ? { thread }
          : task === 'translation'
            ? { language }
            : task === 'reply'
              ? { notes }
              : {}),
      });
      if (result.risk) setManual(result.risk);
      setAnswer(result);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'AI request failed.');
    } finally {
      setBusy(false);
    }
  }
  return (
    <div className="mail-ai">
      <select
        aria-label="AI assistant"
        disabled={busy}
        value={task || ''}
        onChange={(e) => change((e.target.value || undefined) as Task | undefined)}
      >
        <option value="">AI assistant</option>
        {choices.map((t) => (
          <option key={t} value={t}>
            {tasks[t]}
          </option>
        ))}
      </select>
      {data.pending && !risk && <span className="hint">Phishing check pending</span>}
      {risk && (risk.risk !== 'low' || task === 'phishing') && <Warning result={risk} />}
      {route && task && (
        <div className="ai-review">
          <strong>
            {providers[route.provider]} · {route.model}
          </strong>
          <p className="hint">
            Shares the subject, sender domain, reply-domain match and up to{' '}
            {data.max_chars.toLocaleString()} body characters. Attachments are excluded.
            {data.redact && <> Addresses and long numbers are masked where possible.</>}
          </p>
          {task === 'summary' && (
            <label className="checkbox">
              <input
                type="checkbox"
                checked={thread}
                disabled={busy}
                onChange={(e) => {
                  include(e.target.checked);
                  setAnswer(undefined);
                }}
              />
              Include up to four other messages in this conversation
            </label>
          )}
          {task === 'translation' && (
            <Field label="Translate into">
              <input
                maxLength={64}
                disabled={busy}
                value={language}
                onChange={(e) => {
                  setLanguage(e.target.value);
                  setAnswer(undefined);
                }}
              />
            </Field>
          )}
          {task === 'reply' && (
            <Field label="Reply notes for the model (optional)">
              <textarea
                value={notes}
                disabled={busy}
                rows={2}
                maxLength={500}
                onChange={(e) => {
                  setNotes(e.target.value);
                  setAnswer(undefined);
                }}
                placeholder="Confirm Friday and ask for the time"
              />
            </Field>
          )}
          <div className="inline-actions">
            <button
              className="button secondary"
              onClick={run}
              disabled={busy || !!(task === 'phishing' && data.pending)}
            >
              {busy ? 'Working…' : tasks[task]}
            </button>
            <button className="text-button" disabled={busy} onClick={() => change()}>
              Close
            </button>
          </div>
          {error && <Notice error>{error}</Notice>}
          {answer?.text && (
            <div role="status">
              <pre dir="auto">{answer.text}</pre>
              <p className="hint">
                {answer.messages > 1 && <>{answer.messages} messages · </>}
                {answer.truncated && <>Source shortened · </>}Review AI suggestions before using
                them.
              </p>
              {task === 'reply' && (
                <button className="button primary" onClick={() => reply(answer.text!)}>
                  Open in reply editor
                </button>
              )}
            </div>
          )}
        </div>
      )}
    </div>
  );
}
