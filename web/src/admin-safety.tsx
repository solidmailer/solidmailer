import { useState } from 'react';
import { api, date } from './api';
import { ActionForm, Field, Notice, text, useLoad } from './ui';
import { Check, NumberField, Pending, root, Table, Title, usePanel } from './admin-tools';
import type { Notify } from './admin-tools';
import type { Domain } from './admin-domains';

type Source = { id: string; email: string };
interface Guard {
  policy: {
    scan: boolean;
    score: number;
    burst: number;
    hourly: number;
    minimum: number;
    failures: number;
    learning: boolean;
  };
  scanner: boolean;
  paused: Source[];
}
export function Protection({ notify }: { notify: Notify }) {
  const guard = usePanel<Guard>('guard', notify, 30000);
  const stats = usePanel<Source[]>('learning', notify);
  const p = guard.data?.policy;
  if (!p || !guard.data) return <Pending error={guard.error} />;
  function review(row: Source, cancel: boolean) {
    const confirmText = cancel
      ? 'Cancel pending outbound mail and resume sending for '
      : 'Resume sending and allow flagged mail for ';
    if (confirm(confirmText + row.email + '?'))
      void guard.act(
        () => api(root + 'guard/' + row.id, 'POST', { cancel }),
        'Mailbox sending resumed.',
      );
  }
  return (
    <>
      <section className="card">
        <div className="section-heading">
          <h2>Outbound protection</h2>
          <button className="text-button" onClick={guard.refresh}>
            Refresh
          </button>
        </div>
        {guard.data.paused.length > 0 ? (
          <>
            <Notice error>Review pending mail and secure the account before resuming.</Notice>
            <Table
              rows={guard.data.paused}
              labels={{
                email: 'Paused mailbox',
                reason: 'Reason',
                pending: 'Pending',
                flagged: 'Flagged',
              }}
              actions={(m) => (
                <>
                  <button className="text-button" onClick={() => review(m, false)}>
                    Release
                  </button>
                  <button className="text-button" onClick={() => review(m, true)}>
                    Cancel pending
                  </button>
                </>
              )}
            />
            <a href="#admin/queue/review">Review queue</a>
          </>
        ) : (
          <p className="muted">No paused mailboxes</p>
        )}
        <details>
          <summary>Sending limits and learning</summary>
          <ActionForm
            key={JSON.stringify(p)}
            action={async (f) => {
              await api(root + 'guard', 'PUT', {
                scan: f.has('scan'),
                learning: f.has('learning'),
                score: Number(f.get('score')),
                burst: Number(f.get('burst')),
                hourly: Number(f.get('hourly')),
                failures: Number(f.get('failures')),
                minimum: Number(f.get('minimum')),
              });
              guard.refresh();
              notify('Protection settings saved.');
            }}
          >
            <Check name="scan" label="Check outgoing mail with local Rspamd" on={p.scan} />
            {!guard.data.scanner && (
              <p className="hint">Enable Local Rspamd below to scan outgoing mail.</p>
            )}
            <div className="pair">
              <NumberField
                name="burst"
                label="Recipients per minute"
                value={p.burst}
                max={1000000}
              />
              <NumberField
                name="hourly"
                label="Recipients per hour"
                value={p.hourly}
                max={10000000}
              />
              <NumberField
                name="failures"
                label="Permanent failures (%)"
                value={p.failures}
                max={100}
              />
              <NumberField
                name="minimum"
                label="Minimum completed recipients"
                value={p.minimum}
                min={2}
                max={100000}
              />
              <NumberField
                name="score"
                label="Outbound hold score"
                value={p.score}
                min={1}
                max={1000}
                step="any"
              />
            </div>
            <p className="hint">
              Limits apply per sending mailbox. Zero disables a recipient or failure limit. Incoming
              mail continues during a pause.
            </p>
            <Check
              name="learning"
              label="Learn from reports and Junk moves in each mailbox"
              on={p.learning}
            />
          </ActionForm>
        </details>
        <details>
          <summary>Learning history</summary>
          <p className="hint">
            Feedback lasts 90 days. Moving mail from Junk to Trash does not mark it safe.
          </p>
          {stats.data ? (
            <Table
              rows={stats.data}
              labels={{ email: 'Mailbox', spam: 'Junk', safe: 'Safe' }}
              actions={(m) => (
                <button
                  className="text-button"
                  onClick={() => {
                    if (confirm('Clear mailbox feedback for ' + m.email + '?'))
                      void stats.act(
                        () => api(root + 'learning/' + m.id, 'DELETE'),
                        'Feedback cleared.',
                      );
                  }}
                >
                  Reset
                </button>
              )}
            />
          ) : (
            <Pending error={stats.error} />
          )}
        </details>
      </section>
    </>
  );
}

type Result = { name: string; status: string; detail: string };
type Run = { id: number; created_at: string; checks: Result[] };
interface History {
  plan: { target: string; zone: string; monitor: boolean };
  history: Run[];
}
function DomainDiagnostics({ domain, notify }: { domain: string; notify: Notify }) {
  const panel = usePanel<History>('diagnostics/' + encodeURIComponent(domain), notify);
  const [picked, pick] = useState(0);
  const data = panel.data;
  if (!data) return <Pending error={panel.error} />;
  const run = data.history.find((r) => r.id === picked) || data.history[0];
  return (
    <>
      <section className="card">
        <ActionForm
          submit="Run diagnostics"
          action={async (f) => {
            await api(root + 'diagnostics', 'POST', {
              domain,
              target: text(f, 'target'),
              zone: text(f, 'zone'),
              monitor: f.has('monitor'),
            });
            pick(0);
            panel.refresh();
            notify('Diagnostics complete.');
          }}
        >
          <Check
            name="monitor"
            on={data.plan.monitor}
            label="Check every six hours and alert on deterioration"
          />
          <details open={!!data.plan.target || !!data.plan.zone}>
            <summary>Optional network checks</summary>
            <div className="pair">
              <Field label="Recipient domain">
                <input name="target" defaultValue={data.plan.target} placeholder="example.org" />
              </Field>
              <Field label="Authorized DNSBL zone">
                <input name="zone" defaultValue={data.plan.zone} placeholder="dnsbl.example.org" />
              </Field>
            </div>
            <p className="hint">
              Connects to the preferred MX on port 25 without sending mail. The blocklist query
              includes your public IPv4 address.
            </p>
          </details>
        </ActionForm>
      </section>
      {run && (
        <section className="card">
          <div className="section-heading">
            <h2>Results</h2>
            <select
              aria-label="Run history"
              value={run.id}
              onChange={(e) => pick(Number(e.target.value))}
            >
              {data.history.map((r) => (
                <option key={r.id} value={r.id}>
                  {date(r.created_at)}
                </option>
              ))}
            </select>
          </div>
          <Table
            rows={[...run.checks].sort(
              (a, b) =>
                ['fail', 'warn', 'pass', 'off'].indexOf(a.status) -
                ['fail', 'warn', 'pass', 'off'].indexOf(b.status),
            )}
            labels={{ name: 'Check', status: 'Result', detail: 'Details' }}
          />
        </section>
      )}
    </>
  );
}
function Analyze() {
  const [result, set] = useState<{ aligned: boolean; results: string }>();
  return (
    <section className="card">
      <details>
        <summary>Analyze an incoming message</summary>
        <p className="hint">
          Use the original EML and the sending server’s SMTP details. Current DNS is checked. The
          file is not stored.
        </p>
        <ActionForm
          submit="Analyze message"
          action={async (f) => {
            set(undefined);
            const file = f.get('file');
            if (!(file instanceof File) || !file.size || file.size > 2 * 1024 * 1024)
              throw new Error('Choose an EML up to 2 MiB.');
            const bytes = new Uint8Array(await file.arrayBuffer());
            let data = '';
            for (let i = 0; i < bytes.length; i += 16384)
              data += String.fromCharCode(...bytes.subarray(i, i + 16384));
            set(
              await api<{ aligned: boolean; results: string }>(
                root + 'diagnostics/analyze',
                'POST',
                {
                  ip: text(f, 'ip'),
                  helo: text(f, 'helo'),
                  sender: text(f, 'sender'),
                  eml: btoa(data),
                },
              ),
            );
          }}
        >
          <Field label="Original EML">
            <input name="file" type="file" required accept=".eml,message/rfc822" />
          </Field>
          <div className="pair">
            <Field label="Sender IP">
              <input name="ip" required />
            </Field>
            <Field label="EHLO hostname">
              <input name="helo" required />
            </Field>
          </div>
          <Field label="Envelope sender (empty for bounces)">
            <input name="sender" type="email" />
          </Field>
        </ActionForm>
        {result && (
          <>
            <h3>{result.aligned ? 'DMARC aligned' : 'Check DMARC alignment'}</h3>
            <pre className="command">{result.results}</pre>
          </>
        )}
      </details>
    </section>
  );
}
export function Diagnostics({ notify }: { notify: Notify }) {
  const domains = useLoad(() => api<Domain[]>(root + 'domains'), []);
  const [selected, select] = useState('');
  if (!domains.data) return <Pending error={domains.error} />;
  const active = domains.data.filter((d) => d.active);
  const name = selected || active[0]?.name;
  return (
    <>
      <Title
        action={
          name && (
            <select aria-label="Domain" value={name} onChange={(e) => select(e.target.value)}>
              {active.map((d) => (
                <option key={d.name}>{d.name}</option>
              ))}
            </select>
          )
        }
      >
        Diagnostics
      </Title>
      {name ? (
        <DomainDiagnostics key={name} domain={name} notify={notify} />
      ) : (
        <section className="card">
          <a href="#admin/domains">Add an active domain</a>
        </section>
      )}
      <Analyze />
    </>
  );
}
