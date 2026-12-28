import { useState } from 'react';
import { api, bytes, type User } from './api';
import { ActionForm, Field, Loading, Notice, text, textLabel, useLoad } from './ui';
import { Check, NumberField, Pending, Table, Title, type Notify, usePanel } from './admin-tools';
import { useDomain } from './admin-shell';
import type { Domain } from './admin-domains';

type Engine = 'clamav' | 'rspamd';
type Metrics = {
  day: string;
  screened: number;
  spam: number;
  threats: number;
  held: number;
  corrected: number;
};
interface Components {
  managed?: string[];
  tuning?: Record<string, number[]>;
  running?: string;
  pending?: string;
  error?: string;
  packages?: { name: string; installed: string }[];
  signature_published?: number;
  rspamd: boolean;
  clamav?: string;
  clamav_version_hidden?: boolean;
}
interface Status {
  days: Metrics[];
  top: { target: string; hits: number }[];
  held: number;
  ai: { enabled: boolean; automatic: boolean };
  components: Components;
  processes: Record<string, { rss: number; cpu_seconds: number; uptime: number }>;
  rspamd: boolean;
  clamav: boolean;
  warn_hours: number;
  rspamd_counts: [number, number];
}
function Health({ data }: { data: Status }) {
  const c = data.components;
  const age = c.signature_published
    ? Math.max(0, Math.floor((Date.now() / 1000 - c.signature_published) / 3600))
    : null;
  return (
    <section className="card">
      <div className="card-heading">
        <h2>Scanner health</h2>
        <small>Server-wide</small>
      </div>
      {data.rspamd && !c.rspamd && <Notice error>Rspamd unavailable</Notice>}
      {data.clamav && !c.clamav && !c.clamav_version_hidden && (
        <Notice error>ClamAV unavailable</Notice>
      )}
      {data.clamav && !c.clamav_version_hidden && (age === null || age >= data.warn_hours) && (
        <Notice error>Check FreshClam and the local signature database</Notice>
      )}
      {c.error && <Notice error>Maintenance · {c.error}</Notice>}
      <div className="scanner-grid">
        {(['rspamd', 'clamd', 'freshclam', 'ai'] as const).map((id, i) => {
          const p = data.processes[id];
          const values = [
            c.rspamd
              ? c.packages?.find((x) => x.name === 'rspamd')?.installed || 'Connected'
              : 'Unavailable',
            c.clamav_version_hidden
              ? textLabel('Connected')
              : c.clamav?.split('/')[0] || 'Unavailable',
            age === null ? 'Unknown' : age + ' h',
            data.ai.automatic ? 'Automatic checks' : 'On demand',
          ];
          return (
            <a key={id} href={'#admin/' + ['spam', 'antivirus', 'antivirus', 'ai'][i]}>
              <b>{['Rspamd', 'ClamAV', 'FreshClam', 'AI'][i]}</b>
              <span>
                {[data.rspamd, data.clamav, data.clamav, data.ai.enabled][i] ? values[i] : 'Off'}
              </span>
              {i === 0 && data.rspamd && (
                <small title="Inbound scans and Rspamd actions or server score matches since startup">
                  {data.rspamd_counts[0]} scanned · {data.rspamd_counts[1]} flagged
                </small>
              )}
              {p && (
                <small>
                  {bytes(p.rss)} RSS · {p.cpu_seconds}s CPU · {Math.floor(p.uptime / 60)} min up
                </small>
              )}
            </a>
          );
        })}
      </div>
    </section>
  );
}
export function Dashboard({ notify }: { notify: Notify }) {
  const domain = useDomain();
  const panel = usePanel<Status>('protection?domain=' + encodeURIComponent(domain), notify, 60000);
  const [days, range] = useState(7);
  const data = panel.data;
  if (!data) return <Pending error={panel.error} />;
  const date = (n: number) => new Date(Date.now() - 86400000 * n).toISOString().slice(0, 10);
  const values = Array.from({ length: days }, (_, n) => {
    const day = date(days - 1 - n);
    return (
      data.days.find((v) => v.day === day) || {
        day,
        screened: 0,
        spam: 0,
        threats: 0,
        held: 0,
        corrected: 0,
      }
    );
  });
  const today = values[values.length - 1];
  const peak = Math.max(1, ...values.map((v) => v.screened));
  return (
    <>
      <Title
        action={
          <button className="button" onClick={panel.refresh}>
            Refresh
          </button>
        }
      >
        Protection overview
      </Title>
      <div className="stats-grid">
        {[
          [textLabel('Screened today'), today.screened],
          [textLabel('Spam blocked'), today.spam],
          [textLabel('Antivirus blocks'), today.threats],
          [textLabel('Marked legitimate'), today.corrected],
        ].map(([label, count]) => (
          <div key={label} className="card stat">
            <span>{label}</span>
            <strong>{count}</strong>
          </div>
        ))}
      </div>
      <section className="card">
        <div className="card-heading">
          <h2>Inbound recipients · UTC</h2>
          <select aria-label="Trend period" value={days} onChange={(e) => range(+e.target.value)}>
            <option value="7">7 days</option>
            <option value="30">30 days</option>
          </select>
        </div>
        <div className="trend">
          {values.map((d) => (
            <div
              key={d.day}
              title={
                d.day + ' · ' + d.screened + ' screened · ' + (d.spam + d.threats) + ' blocked'
              }
            >
              <div style={{ height: Math.max(2, (d.screened / peak) * 100) + '%' }}>
                <span
                  style={{ height: ((d.spam + d.threats) / Math.max(1, d.screened)) * 100 + '%' }}
                />
              </div>
            </div>
          ))}
        </div>
        <div className="inline-actions">
          <small>
            {values[0].day} — {today.day}
          </small>
          <small>
            Screened · <b>Blocked</b>
          </small>
          <a href="#admin/quarantine">Quarantine · {data.held}</a>
          <a href="#admin/rules">Policies</a>
        </div>
      </section>
      <Health data={data} />
      <section className="card">
        <h2>Most targeted · 30 days</h2>
        <Table rows={data.top} labels={{ target: 'Domain or mailbox', hits: 'Blocked' }} />
      </section>
      <TestScanner target={{ domain }} />
    </>
  );
}
export const lines = (f: FormData, k: string) =>
  Array.from(
    new Set(
      text(f, k)
        .toLowerCase()
        .split(/[\s,]+/)
        .filter(Boolean),
    ),
  );
export function Entries({
  name,
  label,
  values,
}: {
  name: string;
  label: string;
  values?: string[];
}) {
  return (
    <Field label={label}>
      <textarea name={name} rows={2} defaultValue={values?.join('\n')} />
    </Field>
  );
}
export function Presets({ scoped = false }: { scoped?: boolean }) {
  return (
    <div className="inline-actions">
      {[
        [textLabel('Relaxed'), 8, 15, 25],
        [textLabel('Balanced'), 6, 12, 20],
        [textLabel('Strict'), 4, 8, 15],
      ].map(([title, ...scores]) => (
        <button
          key={title}
          type="button"
          className="button"
          onClick={(e) => {
            const form = e.currentTarget.form!;
            ['junk_score', 'hold', 'reject'].forEach((key, i) => {
              (form.elements.namedItem(key) as HTMLInputElement).value = String(scores[i]);
            });
            if (scoped) (form.elements.namedItem('custom') as HTMLInputElement).checked = true;
          }}
        >
          {title}
        </button>
      ))}
    </div>
  );
}
type Target = { domain: string; owner?: string };
interface FileRules {
  extensions: string[];
  mime_types: string[];
  macros: boolean;
  encrypted: boolean;
  active_pdf: boolean;
  max_mib: number;
  inbound: boolean;
}
interface Rule extends Partial<FileRules> {
  scores?: number[];
  lock: boolean;
  no_ai: boolean;
  allow_list: string[];
  block_list: string[];
  reject_files: boolean;
}
interface Effective extends Rule {
  av: FileRules;
  source: string;
}
interface Scope {
  effective: Effective;
  inherited: Effective;
  rule: Rule | null;
  automatic: boolean;
}
export function Policies({ notify, server }: { user: User; notify: Notify; server: boolean }) {
  const scope = useDomain();
  const domains = useLoad(() => api<Domain[]>('/api/admin/domains'), []);
  const users = useLoad(() => api<User[]>('/api/admin/users'), []);
  const [name, pick] = useState(scope);
  const domain = scope || name || domains.data?.[0]?.name || '';
  const [owner, choose] = useState('');
  const target = { domain, ...(owner ? { owner } : {}) };
  return (
    <>
      <Title>Protection policies</Title>
      <section className="card">
        <div className="pair">
          <Field label="Domain">
            <select
              disabled={!!scope}
              value={domain}
              onChange={(e) => {
                pick(e.target.value);
                choose('');
              }}
            >
              {domains.data?.map((d) => (
                <option key={d.name}>{d.name}</option>
              ))}
            </select>
          </Field>
          <Field label="Mailbox">
            <select value={owner} onChange={(e) => choose(e.target.value)}>
              <option value="">Domain policy</option>
              {users.data
                ?.filter((u) => u.email.endsWith('@' + domain) && u.editable)
                .map((u) => (
                  <option key={u.id} value={u.id}>
                    {u.email}
                  </option>
                ))}
            </select>
          </Field>
        </div>
        {server && (
          <div className="inline-actions">
            <small>Server defaults</small>
            <a href="#admin/spam">Rspamd</a>
            <a href="#admin/antivirus">ClamAV</a>
            <a href="#admin/ai">AI</a>
          </div>
        )}
      </section>
      {domain ? (
        <RuleForm key={domain + owner} target={target} notify={notify} server={server} />
      ) : domains.loading ? (
        <Loading />
      ) : (
        <Notice>Add a mail domain first.</Notice>
      )}
      {domain && server && <TestScanner key={'test' + domain + owner} target={target} />}
    </>
  );
}
function RuleForm({ target, notify, server }: { target: Target; notify: Notify; server: boolean }) {
  const path = 'protection/rules';
  const panel = usePanel<Scope>(path + '?' + new URLSearchParams(target), notify);
  if (!panel.data) return <Pending error={panel.error} />;
  const { rule: r, effective: p, inherited: parent, automatic } = panel.data;
  const scores = r?.scores || parent.scores!;
  const save = async (rule: object | null) => {
    await api('/api/admin/' + path, 'PUT', { target, rule });
    panel.refresh();
    notify('Protection policy saved.');
  };
  return (
    <section className="card" key={JSON.stringify(panel.data)}>
      <div className="card-heading">
        <h2>Effective policy</h2>
        {r && (
          <button
            className="button"
            onClick={() => {
              if (confirm('Remove this override and inherit the parent policy?'))
                void save(null).catch((e) => notify(e.message, true));
            }}
          >
            Restore inheritance
          </button>
        )}
      </div>
      <p>
        {p.source} · {p.scores?.join(' / ')} {p.lock ? '· Locked' : ''}
      </p>
      <p className="hint">
        {p.av.inbound
          ? p.av.max_mib +
            ' MiB · ' +
            [
              p.av.encrypted && 'Encrypted',
              p.av.macros && 'Macros',
              p.av.active_pdf && 'Active PDF',
              ...p.av.extensions,
              ...p.av.mime_types,
            ]
              .filter(Boolean)
              .join(', ')
          : 'Inbound ClamAV is off'}{' '}
        {server && ' · AI ' + (automatic ? 'automatic' : 'off')}
      </p>
      <ActionForm
        submit="Save override"
        action={async (f) =>
          save({
            scores:
              !parent.lock && f.has('custom')
                ? ['junk_score', 'hold', 'reject'].map((k) => Number(f.get(k)))
                : null,
            lock: f.has('lock'),
            block_list: lines(f, 'block'),
            allow_list: lines(f, 'allow'),
            no_ai: f.has('no_ai'),
            encrypted: f.has('encrypted'),
            macros: f.has('macros'),
            active_pdf: f.has('pdf'),
            reject_files: f.has('reject_files'),
            max_mib: Number(f.get('size')) || null,
            extensions: lines(f, 'extensions'),
            mime_types: lines(f, 'mime'),
          })
        }
      >
        {parent.lock ? (
          <Notice>Spam thresholds locked by parent policy</Notice>
        ) : (
          <>
            <Check name="custom" label="Override spam scores" on={!!r?.scores} />
            <Presets scoped />
            <div className="scanner-grid">
              {['junk_score', 'hold', 'reject'].map((name, i) => (
                <NumberField
                  key={name}
                  name={name}
                  label={['Junk', 'Quarantine', 'Reject'][i]}
                  min={0.01}
                  max={1000}
                  step="any"
                  value={scores[i]}
                />
              ))}
            </div>
            {server && <Check name="lock" label="Lock spam thresholds" on={r?.lock} />}
            {server && (
              <Entries
                label="Allow authenticated senders or domains"
                name="allow"
                values={r?.allow_list}
              />
            )}
          </>
        )}
        <Entries label="Block senders or domains" name="block" values={r?.block_list} />
        <details>
          <summary>Attachment restrictions</summary>
          <Field label="Maximum MiB">
            <input
              type="number"
              min={1}
              max={parent.av.max_mib}
              name="size"
              defaultValue={r?.max_mib || ''}
              placeholder={String(parent.av.max_mib)}
            />
          </Field>
          <Check name="encrypted" label="Block encrypted attachments" on={r?.encrypted} />
          <Check name="macros" label="Block Office macros" on={r?.macros} />
          <Check name="pdf" label="Block active PDFs" on={r?.active_pdf} />
          <Entries label="Blocked extensions" name="extensions" values={r?.extensions} />
          <Entries label="Blocked MIME types" name="mime" values={r?.mime_types} />
          <Check
            name="reject_files"
            label="Reject restricted attachments instead of holding"
            on={r?.reject_files}
          />
        </details>
        {server && <Check name="no_ai" label="Disable automatic AI checks" on={r?.no_ai} />}
        <small>
          Server security checks always apply. Mixed deliveries hold rejected copies for review.
        </small>
      </ActionForm>
    </section>
  );
}
interface Test {
  action: string;
  reason?: string;
  engine?: string;
  score?: number;
  symbols?: [string, number][];
}
export function TestScanner({ target, engine }: { target: Target; engine?: Engine }) {
  const [result, display] = useState<Test>();
  const [type, set] = useState<Engine>(engine || 'rspamd');
  return (
    <section className="card">
      <h2>Test protection</h2>
      <ActionForm
        submit="Run test"
        action={async (f) => {
          display(undefined);
          const file = f.get('sample') as File;
          if (!file.size || file.size > 2 * 1024 * 1024)
            throw new Error('Choose a file up to 2 MiB.');
          const bytes = new Uint8Array(await file.arrayBuffer());
          let input = '';
          for (let i = 0; i < bytes.length; i += 16384)
            input += String.fromCharCode(...bytes.subarray(i, i + 16384));
          display(
            await api<Test>('/api/admin/protection/test', 'POST', {
              target,
              engine: type,
              content: btoa(input),
              name: type === 'clamav' && !file.name.toLowerCase().endsWith('.eml') ? file.name : '',
              mime: file.type,
            }),
          );
        }}
      >
        {!engine && (
          <select
            value={type}
            aria-label="Scanner"
            onChange={(e) => {
              set(e.target.value as Engine);
              display(undefined);
            }}
          >
            <option value="rspamd">Rspamd</option>
            <option value="clamav">ClamAV</option>
          </select>
        )}
        <Field label={type === 'rspamd' ? 'Original message (.eml)' : 'File or message (.eml)'}>
          <input
            type="file"
            name="sample"
            required
            accept={type === 'rspamd' ? '.eml' : undefined}
          />
        </Field>
        <small>Up to 2 MiB · Local scanner · No delivery</small>
      </ActionForm>
      {result && (
        <Notice>
          {result.action}{' '}
          {result.score !== undefined && ' · ' + result.score + ' · ' + result.engine}{' '}
          {result.reason}
          <p>{result.symbols?.map(([name, n]) => name + ' ' + n.toFixed(1)).join(' · ')}</p>
        </Notice>
      )}
    </section>
  );
}
export function Managed({ engine, notify }: { engine: Engine; notify: Notify }) {
  const panel = usePanel<Components>('updates/components', notify);
  const c = panel.data;
  if (!c || !c.managed?.includes(engine)) return null;
  const fields: [string, string, (string | number)[], number][] =
    engine === 'clamav'
      ? [
          ['recursion', 'Archive depth', [8, 12, 17, 24], 17],
          ['expanded', 'Extracted MiB', [100, 200, 300, 400], 200],
          ['threads', 'Scanner threads', [1, 2, 3, 4], 3],
          ['checks', 'FreshClam checks per day', [4, 8, 12, 24], 12],
        ]
      : [
          ['workers', 'Workers', [1, 2, 3, 4], 1],
          ['resolver', 'DNS resolver', ['System', '127.0.0.1', '127.0.0.53'], 0],
        ];
  return (
    <section className="card">
      <details>
        <summary>Managed scanner settings</summary>
        {c.error && <Notice error>{c.error}</Notice>}
        {c.running || c.pending ? (
          <Notice>Maintenance pending</Notice>
        ) : (
          <ActionForm
            submit="Apply and restart"
            action={async (f) => {
              if (!confirm('Restart the scanner? Deliveries may wait during the restart.')) return;
              await api('/api/admin/protection/scanners', 'POST', {
                engine,
                ...Object.fromEntries(fields.map(([key]) => [key, Number(f.get(key))])),
              });
              panel.refresh();
              notify('Scanner change queued. Check maintenance status in Updates.');
            }}
          >
            <div className="pair">
              {fields.map(([key, label, values, fallback], i) => (
                <Field key={key} label={label}>
                  <select name={key} defaultValue={c.tuning?.[engine]?.[i] ?? fallback}>
                    {values.map((v, n) => (
                      <option key={v} value={key === 'resolver' ? n : v}>
                        {v}
                      </option>
                    ))}
                  </select>
                </Field>
              ))}
            </div>
            <small>Failed health checks restore the previous configuration.</small>
          </ActionForm>
        )}
      </details>
    </section>
  );
}
