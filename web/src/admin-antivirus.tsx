import { Managed, Entries, lines, TestScanner } from './protection';
import { api, date } from './api';
import { ActionForm, Notice, textLabel } from './ui';
import { Check, NumberField, Pending, root, Table, Title, usePanel } from './admin-tools';
import type { Notify, Row } from './admin-tools';

interface AntivirusState {
  version: string | null;
  version_hidden?: boolean;
  age_hours: number | null;
  updates: boolean;
  policy: {
    inbound: boolean;
    outbound: boolean;
    internal: boolean;
    webdav: boolean;
    quarantine: boolean;
    max_mib: number;
    encrypted: boolean;
    dangerous: boolean;
    mismatch: boolean;
    macros: boolean;
    extensions: string[];
    mime_types: string[];
    active_pdf: boolean;
    warn_hours: number;
    scan_seconds: number;
    concurrency: number;
  };
  stats: { blocked: number; held: number; deferred: number; flagged: number };
  job: {
    started: string | null;
    finished: string | null;
    scanned: number;
    findings: number;
    error: string | null;
    update_requested: string | null;
  };
  events: Row[];
  scans: number;
  cached: number;
}

export function Antivirus({ notify }: { notify: Notify }) {
  const panel = usePanel<AntivirusState>('antivirus', notify, 15000);
  const state = panel.data;
  if (!state) return <Pending error={panel.error} />;
  const { policy: p, stats, job } = state;
  const running = job.started && !job.finished;
  const enabled = p.inbound || p.outbound || p.internal || p.webdav;
  const run = (action: string, message: string) =>
    void panel.act(() => api(root + 'antivirus', 'POST', { action }), message);
  return (
    <>
      <Title action={<a href="#admin/rules">Domain and mailbox policies</a>}>Antivirus</Title>
      <section className="card">
        <div className="section-heading">
          <h2>ClamAV</h2>
          <button className="text-button" onClick={panel.refresh}>
            Refresh
          </button>
        </div>
        {state.version ? (
          <p>{state.version}</p>
        ) : state.version_hidden ? (
          <p>
            Scanner connected. Version and signature age are hidden. Every file is scanned without
            caching.
          </p>
        ) : enabled ? (
          <Notice error>Scanner unavailable. Protected deliveries will wait.</Notice>
        ) : (
          <p className="muted">No scanner connected</p>
        )}
        {state.age_hours !== null && <p className="muted">Signature age · {state.age_hours} h</p>}
        {state.age_hours !== null && state.age_hours >= p.warn_hours && (
          <Notice error>Signatures exceed the age limit. Check FreshClam.</Notice>
        )}
        <div className="inline-actions">
          <button
            className="button secondary"
            onClick={() =>
              run('test', textLabel('ClamAV detected the harmless EICAR test sample.'))
            }
          >
            Test scanner
          </button>
          {state.updates && (
            <button
              className="button secondary"
              onClick={() => run('update', textLabel('FreshClam signature check requested.'))}
            >
              Check for updates
            </button>
          )}
        </div>
        {job.update_requested && (
          <p className="hint">Last update request · {date(job.update_requested)}</p>
        )}
      </section>
      <section className="card">
        <h2>Scan policy</h2>
        <ActionForm
          submit="Save policy"
          key={JSON.stringify(p)}
          action={async (f) => {
            await api(root + 'antivirus', 'PUT', {
              inbound: f.has('inbound'),
              outbound: f.has('outbound'),
              internal: f.has('internal'),
              webdav: f.has('webdav'),
              quarantine: f.has('quarantine'),
              max_mib: Number(f.get('max_mib')),
              encrypted: f.has('encrypted'),
              dangerous: f.has('dangerous'),
              mismatch: f.has('mismatch'),
              macros: f.has('macros'),
              extensions: lines(f, 'ext'),
              mime_types: lines(f, 'mime'),
              active_pdf: f.has('active_pdf'),
              warn_hours: Number(f.get('age')),
              concurrency: Number(f.get('jobs')),
              scan_seconds: Number(f.get('seconds')),
            });
            panel.refresh();
            notify('Antivirus settings saved.');
          }}
        >
          <div className="pair">
            <Check name="inbound" label="Incoming mail" on={p.inbound} />
            <Check name="outbound" label="Outgoing mail" on={p.outbound} />
          </div>
          <div className="pair">
            <Check name="internal" label="Internal mail" on={p.internal} />
            <Check name="webdav" label="WebDAV uploads" on={p.webdav} />
          </div>
          <Check
            name="quarantine"
            label="Hold incoming detections in quarantine"
            on={p.quarantine}
          />
          <details>
            <summary>Attachment rules</summary>
            <Check name="dangerous" label="Block risky file types" on={p.dangerous} />
            <Check name="mismatch" label="Block file type mismatches" on={p.mismatch} />
            <Check name="macros" label="Block Office macros" on={p.macros} />
            <Check
              name="encrypted"
              label="Block encrypted archives and documents"
              on={p.encrypted}
            />
            <Check name="active_pdf" label="Block active PDF content" on={p.active_pdf} />
            <Entries label="Blocked extensions" name="ext" values={p.extensions} />
            <Entries label="Blocked MIME types" name="mime" values={p.mime_types} />
            <p className="hint">Encrypted contents cannot be inspected.</p>
            <NumberField
              name="max_mib"
              label="Maximum message or upload size (MiB)"
              min={1}
              max={100}
              value={p.max_mib}
            />
            <p className="hint">Larger items are blocked. Existing server limits still apply.</p>
          </details>
          <details>
            <summary>Scan limits and alerts</summary>
            <div className="scanner-grid">
              <NumberField
                label="Concurrent scans"
                name="jobs"
                min={1}
                max={6}
                value={p.concurrency}
              />
              <NumberField
                label="Timeout in seconds"
                name="seconds"
                min={5}
                max={90}
                value={p.scan_seconds}
              />
              <NumberField
                label="Signature age in hours"
                name="age"
                min={12}
                max={168}
                value={p.warn_hours}
              />
            </div>
          </details>
        </ActionForm>
      </section>
      <Managed engine="clamav" notify={notify} />
      <TestScanner engine="clamav" target={{ domain: '' }} />
      <section className="card">
        <div className="section-heading">
          <h2>Stored mail</h2>
          {running ? (
            <button
              className="text-button"
              onClick={() => run('stop', textLabel('Rescan stopped.'))}
            >
              Stop rescan
            </button>
          ) : (
            <button
              className="text-button"
              disabled={!state.version}
              onClick={() => run('rescan', textLabel('Rescan started.'))}
            >
              Rescan mail
            </button>
          )}
        </div>
        <p className="muted">Reports findings without changing mailboxes.</p>
        {job.started && (
          <p>
            Scanned · {job.scanned} &nbsp; Findings · {job.findings}
          </p>
        )}
        {job.finished && <p className="hint">Finished · {date(job.finished)}</p>}
        {job.error && <Notice error>{job.error}</Notice>}
      </section>
      <section className="card">
        <div className="section-heading">
          <h2>Last 24 hours</h2>
          <a href="#admin/quarantine">Quarantine</a>
        </div>
        <p>
          Blocked · {stats.blocked} &nbsp; Held · {stats.held} &nbsp; Deferred · {stats.deferred}{' '}
          &nbsp; Flagged · {stats.flagged}
        </p>
        <p className="hint">
          Since restart · {state.scans} scans · {state.cached} cache hits
        </p>
        <Table
          rows={state.events}
          empty="No recent events"
          labels={{
            created_at: 'Time',
            source: 'Source',
            outcome: 'Action',
            reason: 'Reason',
            recipients: 'Recipients',
            reference: 'Reference',
          }}
        />
      </section>
    </>
  );
}
