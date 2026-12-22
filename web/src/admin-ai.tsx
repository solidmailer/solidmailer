import { useState } from 'react';
import { api } from './api';
import { ActionForm, Field, Notice, text, textLabel } from './ui';
import { Check, NumberField, Pending, Table, Title, usePanel, type Notify } from './admin-tools';
import { providers, tasks, taskList, type Task, type Provider } from './ai';

type Model = { provider: Provider; model: string; input_rate: number; output_rate: number };
interface Status {
  revision: string;
  connected: Provider[];
  settings: {
    enabled: boolean;
    local_only: boolean;
    redact: boolean;
    automatic: boolean;
    min_score: number;
    max_chars: number;
    monthly_requests: number;
    monthly_tokens: number;
    daily_per_mailbox: number;
    budget_cents: number;
    allow: string[];
    exclude: string[];
    routes: Partial<Record<Task, Model>>;
  };
  usage: {
    provider: Provider;
    task: Task | 'test';
    requests: number;
    completed: number;
    tokens: number;
    cost: number;
  }[];
}
const path = '/api/admin/integrations/ai';
const names = Object.keys(providers) as Provider[];
const usd = (cost: number) => '$' + (cost / 100000000).toFixed(4);

export function AdminAI({ notify }: { notify: Notify }) {
  const panel = usePanel<Status>('integrations/ai', notify);
  const status = panel.data;
  if (!status) return <Pending error={panel.error} />;
  const s = status.settings;
  const totals = status.usage.reduce(
    (a, v) => ({
      requests: a.requests + v.requests,
      tokens: a.tokens + v.tokens,
      cost: a.cost + v.cost,
    }),
    { requests: 0, tokens: 0, cost: 0 },
  );
  return (
    <>
      <Title action={<a href="#admin/integrations">All integrations</a>}>AI</Title>
      {panel.error && <Notice error>{panel.error}</Notice>}
      <Policy key={status.revision} status={status} notify={notify} refresh={panel.refresh} />
      <section className="card">
        <div className="card-heading">
          <h2>This month · UTC</h2>
          <button className="text-button" onClick={panel.refresh}>
            Refresh
          </button>
        </div>
        <p>
          {totals.requests} / {s.monthly_requests} requests · {totals.tokens.toLocaleString()}{' '}
          tokens {s.budget_cents > 0 && <> · {usd(totals.cost)} estimated</>}
        </p>
        <Table
          rows={status.usage.map((r) => ({
            ...r,
            task: r.task === 'test' ? textLabel('Test') : tasks[r.task],
            provider: providers[r.provider],
            cost: usd(r.cost),
          }))}
          labels={{
            task: 'Task',
            provider: 'Provider',
            requests: 'Requests',
            completed: 'Completed',
            tokens: 'Tokens',
            ...(s.budget_cents > 0 ? { cost: 'Estimated USD' } : {}),
          }}
          empty="No requests this month"
        />
        <p className="hint">Failed attempts count. Missing usage keeps the full estimate.</p>
      </section>
    </>
  );
}

function Policy({
  status,
  refresh,
  notify,
}: {
  status: Status;
  refresh: () => void;
  notify: Notify;
}) {
  const s = status.settings;
  const [enabled, enable] = useState(s.enabled);
  const [local, setLocal] = useState(s.local_only);
  const [routes, setRoutes] = useState(s.routes);
  const [automatic, setAutomatic] = useState(s.automatic);
  const [removed, remove] = useState<Provider[]>([]);
  const [budget, setBudget] = useState(s.budget_cents > 0);
  const [testing, test] = useState<Task>();
  const hosted = names.filter(
    (p) =>
      p !== 'ollama' &&
      (status.connected.includes(p) || Object.values(routes).some((r) => r?.provider === p)),
  );
  async function save(form: FormData) {
    const keys: Partial<Record<Provider, string | null>> = {};
    const list = (name: string) =>
      text(form, name)
        .split(/[\s,]+/)
        .filter(Boolean);
    const cents = (field: string) => Math.round(Number(form.get(field)) * 100);
    for (const p of hosted) {
      if (removed.includes(p)) keys[p] = null;
      else if (text(form, p)) keys[p] = text(form, p);
    }
    const selected: typeof routes = {};
    for (const t of taskList) {
      const r = routes[t];
      if (r)
        selected[t] = {
          ...r,
          model: text(form, t),
          input_rate: budget ? cents(t + '-in') : r.input_rate,
          output_rate: budget ? cents(t + '-out') : r.output_rate,
        };
    }
    const settings = {
      enabled,
      local_only: local,
      routes: selected,
      allow: list('allow'),
      exclude: list('exclude'),
      redact: form.has('redact'),
      automatic: !!routes.phishing && automatic,
      min_score: Number(form.get('score') ?? s.min_score),
      max_chars: Number(form.get('max')),
      monthly_requests: Number(form.get('monthly')),
      daily_per_mailbox: Number(form.get('daily')),
      monthly_tokens: Number(form.get('tokens')),
      budget_cents: cents('budget'),
    };
    await api(path, 'PUT', { revision: status.revision, settings, keys });
    refresh();
    notify('AI settings saved.');
  }
  async function probe(task: Task) {
    test(task);
    try {
      await api(path + '/test', 'POST', { revision: status.revision, task });
      notify('Model responded.');
    } catch (e) {
      notify(e instanceof Error ? e.message : 'Test failed.', true);
    } finally {
      test(undefined);
      refresh();
    }
  }
  return (
    <section className="card ai-policy">
      <div className="card-heading">
        <h2>Providers and models</h2>
        <span className={'pill ' + (s.enabled ? 'positive' : '')}>
          {s.enabled ? 'Enabled' : 'Off'}
        </span>
      </div>
      <ActionForm action={save} submit="Save AI settings">
        <div className="inline-actions">
          <label className="checkbox">
            <input type="checkbox" checked={enabled} onChange={(e) => enable(e.target.checked)} />
            Enable AI
          </label>
          <label className="checkbox">
            <input type="checkbox" checked={local} onChange={(e) => setLocal(e.target.checked)} />
            Local Ollama only
          </label>
        </div>
        {local ? (
          <p className="hint">
            Ollama uses 127.0.0.1:11434. Set OLLAMA_NO_CLOUD=1 on Ollama. Clear local-only mode to
            use hosted providers.
          </p>
        ) : (
          <Notice>
            Hosted tasks share message excerpts with the selected provider. Check its data policy
            before enabling.
          </Notice>
        )}
        {taskList.map((t) => {
          const route = routes[t];
          const same = route?.provider === s.routes[t]?.provider;
          return (
            <div key={t} className="form-grid ai-task">
              <Field label={tasks[t]}>
                <select
                  value={route?.provider || ''}
                  onChange={(e) => {
                    const provider = e.target.value as Provider;
                    setRoutes({
                      ...routes,
                      [t]: !provider
                        ? undefined
                        : provider === s.routes[t]?.provider
                          ? s.routes[t]
                          : { provider, model: '', input_rate: 0, output_rate: 0 },
                    });
                    if (t === 'phishing' && !provider) setAutomatic(false);
                  }}
                >
                  <option value="">Off</option>
                  {names.map((p) => (
                    <option key={p} value={p} disabled={local && p !== 'ollama'}>
                      {providers[p]}
                    </option>
                  ))}
                </select>
              </Field>
              {route && (
                <Field label={textLabel('Model ID') + ' · ' + tasks[t]}>
                  <input
                    name={t}
                    key={route.provider}
                    defaultValue={route.model}
                    placeholder="Exact model ID"
                    maxLength={128}
                    required
                    autoComplete="off"
                  />
                </Field>
              )}
              {route && same && (
                <button
                  className="text-button"
                  disabled={!!testing}
                  type="button"
                  onClick={() => probe(t)}
                >
                  {testing === t ? 'Testing…' : 'Test saved model'}
                </button>
              )}
            </div>
          );
        })}
        {Object.values(s.routes).length > 0 && (
          <p className="hint">
            Tests send a fixed sample to the saved model and count toward usage.
          </p>
        )}
        {hosted.length > 0 && (
          <>
            <h3>Provider keys</h3>
            {hosted.map((p) => (
              <div key={p} className="ai-credential">
                <Field label={providers[p] + textLabel(' API key')}>
                  <input
                    name={p}
                    type="password"
                    autoComplete="new-password"
                    maxLength={4096}
                    placeholder={
                      status.connected.includes(p) ? 'Saved · leave blank to keep' : 'API key'
                    }
                    disabled={removed.includes(p)}
                    required={!status.connected.includes(p)}
                  />
                </Field>
                {status.connected.includes(p) && (
                  <label className="checkbox">
                    <input
                      type="checkbox"
                      checked={removed.includes(p)}
                      onChange={(e) =>
                        remove(e.target.checked ? [...removed, p] : removed.filter((v) => v !== p))
                      }
                    />
                    Remove key
                  </label>
                )}
              </div>
            ))}
          </>
        )}
        {routes.phishing && (
          <>
            <label className="checkbox">
              <input
                type="checkbox"
                checked={automatic}
                onChange={(e) => setAutomatic(e.target.checked)}
              />
              Automatically check incoming mail after delivery
            </label>
            {automatic && (
              <>
                <NumberField
                  name="score"
                  label="Minimum spam score"
                  value={s.min_score}
                  max={100}
                />
                <p className="hint">
                  Non-junk messages at or above this score go to{' '}
                  {providers[routes.phishing.provider]}. Warnings appear in webmail. Delivery stays
                  unchanged.
                </p>
              </>
            )}
          </>
        )}
        <details>
          <summary>Privacy and access</summary>
          <Check label="Mask email addresses and long numbers" name="redact" on={s.redact} />
          <p className="hint">
            Masking is best effort. Names and sensitive text may remain. Attachments are excluded.
          </p>
          <NumberField
            name="max"
            label="Body characters per request"
            value={s.max_chars}
            min={256}
            max={24000}
          />
          <div className="form-grid">
            <Field
              label="Allowed domains or mailboxes"
              help="One per line. Empty allows all personal mailboxes."
            >
              <textarea name="allow" rows={3} defaultValue={s.allow.join('\n')} />
            </Field>
            <Field label="Excluded domains or mailboxes" help="Exclusions take priority.">
              <textarea name="exclude" rows={3} defaultValue={s.exclude.join('\n')} />
            </Field>
          </div>
        </details>
        <details>
          <summary>Usage limits</summary>
          <div className="form-grid">
            <NumberField
              name="monthly"
              label="Monthly requests"
              value={s.monthly_requests}
              min={1}
              max={1000000}
            />
            <NumberField
              name="daily"
              label="Daily requests per mailbox"
              value={s.daily_per_mailbox}
              min={1}
              max={10000}
            />
            <NumberField
              name="tokens"
              label="Monthly tokens"
              value={s.monthly_tokens}
              max={10000000000}
            />
            <Field label="Monthly budget in USD">
              <input
                name="budget"
                type="number"
                step="0.01"
                min={0}
                required
                max={1000000}
                defaultValue={s.budget_cents / 100}
                onChange={(e) => setBudget(Number(e.target.value) > 0)}
              />
            </Field>
          </div>
          <p className="hint">
            Zero disables the token or dollar limit. Both use estimates. Set billing limits at your
            provider too.
          </p>
          {budget &&
            taskList.map((t) => {
              const r = routes[t];
              return (
                r &&
                r.provider !== 'ollama' && (
                  <div key={t + r.provider}>
                    <h3>{tasks[t]} · USD per million tokens</h3>
                    <div className="form-grid">
                      <NumberField
                        name={t + '-in'}
                        label="Input"
                        value={r.input_rate / 100}
                        min={0.01}
                        max={10000}
                        step={0.01}
                      />
                      <NumberField
                        name={t + '-out'}
                        label="Output"
                        value={r.output_rate / 100}
                        min={0.01}
                        max={10000}
                        step={0.01}
                      />
                    </div>
                  </div>
                )
              );
            })}
        </details>
      </ActionForm>
    </section>
  );
}
