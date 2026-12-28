import { useState } from 'react';
import { api, date } from './api';
import { Notice, textLabel } from './ui';
import { Pending, Table, Title, root, usePanel } from './admin-tools';
import type { Notify } from './admin-tools';

interface Catalog {
  installed: string;
  schema: number;
  target: string;
  latest: string;
  newer: boolean;
  compatible: boolean;
  versions: { version: string; published: string; changelog: string }[];
}
interface Package {
  name: 'clamav' | 'rspamd' | 'postgresql';
  installed: string | null;
  candidate: string | null;
  managed: boolean;
  available: boolean;
  updatable: boolean;
  unsupported: boolean;
  security: boolean;
}
interface Components {
  interval?: number;
  checked?: number;
  sampled?: number;
  pending?: string;
  running?: string;
  last_action?: string;
  error?: string;
  automatic: boolean;
  security_supported: boolean;
  repository_error?: boolean;
  database: string;
  clamav?: string;
  clamav_version_hidden?: boolean;
  rspamd?: boolean;
  packages?: Package[];
  updated?: Record<string, number>;
  signature_file?: number;
  signature_published?: number;
  map_published?: number;
  map_refreshed?: number;
  requests?: Record<string, number>;
}
const names: Record<string, string> = {
  solidmailer: 'solidMailer',
  clamav: 'ClamAV',
  rspamd: 'Rspamd',
  postgresql: 'PostgreSQL',
  enable: textLabel('Enable security updates'),
  disable: textLabel('Disable security updates'),
  daily: textLabel('Daily check'),
  check: textLabel('Check for updates'),
  all: textLabel('All packages'),
};
function stamp(value?: number) {
  return value ? date(new Date(value * 1000).toISOString()) : '—';
}
function message(error: string) {
  switch (error) {
    case 'health_failed':
      return textLabel('Health check failed. Check the service log before retrying.');
    case 'rate_limit':
      return textLabel('Wait 15 minutes before repeating this request.');
    case 'busy':
      return textLabel('Another update is running. Try again later.');
    case 'interrupted':
      return textLabel('An update was interrupted. Verify the services before retrying.');
    case 'version_mismatch':
      return textLabel(
        'The installed version differs from the planned update. Check your package manager.',
      );
    case 'unsafe_plan':
    case 'pg_major':
    case 'manual_only':
    case 'unclassified':
      return textLabel('Review this upgrade in your system package manager.');
    default:
      return textLabel('Maintenance failed. Check the component worker log.');
  }
}
export function Updates({ notify, version }: { notify: Notify; version?: string }) {
  const release = usePanel<Catalog>('updates', notify);
  const panel = usePanel<Components>('updates/components', notify, 15000);
  const c = release.data,
    state = panel.data;
  const [sending, setSending] = useState(false);
  const active = state?.running || state?.pending;
  const busy = !!active || sending;
  const paused = (key: string) => ((state?.requests?.[key] || 0) + 900) * 1000 > Date.now();
  const run = async (action: string) => {
    if (busy) return;
    if (
      action === 'postgresql' &&
      !confirm(
        textLabel(
          'Update PostgreSQL 19 and restart the database? Confirm you have a recent backup.',
        ),
      )
    )
      return;
    if (
      action === 'solidmailer' &&
      !confirm(
        textLabel('Install the latest signed release? Mail services will restart after backup.'),
      )
    )
      return;
    if (
      (action === 'clamav' || action === 'rspamd') &&
      !confirm(textLabel('Update and restart this scanner? Protected deliveries may wait briefly.'))
    )
      return;
    setSending(true);
    try {
      await panel.act(
        () => api(root + 'updates/components', 'POST', { action }),
        textLabel('Maintenance request queued.'),
      );
    } finally {
      setSending(false);
    }
  };
  const packages = (state?.packages || []).map((p) => {
    const live =
      p.name === 'postgresql'
        ? state?.database
        : p.name === 'clamav'
          ? state?.clamav?.split('/')[0].replace(/^ClamAV /, '')
          : undefined;
    const status = p.unsupported
      ? textLabel('Review support')
      : !p.installed && !live
        ? textLabel('Not installed')
        : !p.managed
          ? textLabel('Externally managed')
          : state?.repository_error
            ? textLabel('Check failed')
            : p.security
              ? textLabel('Security update')
              : p.available
                ? textLabel('Update available')
                : !state?.checked || !p.candidate
                  ? textLabel('Not checked')
                  : textLabel('Current');
    return {
      ...p,
      label: names[p.name],
      installed: p.installed || live,
      candidate: state?.repository_error || !state?.checked ? null : p.candidate,
      status,
    };
  });
  return (
    <>
      <Title
        action={
          <button
            className="button"
            disabled={busy}
            onClick={() => {
              release.refresh();
              if (state?.interval && !paused('check')) void run('check');
              else panel.refresh();
            }}
          >
            Check again
          </button>
        }
      >
        Updates
      </Title>
      {state && active && (
        <Notice>
          {state.running ? 'Running' : 'Queued'} · {names[active]}
          {!state.running && <> · {state.interval} min</>}
        </Notice>
      )}
      {state?.sampled && state.sampled * 1000 < Date.now() - 86400000 && (
        <Notice error>Maintenance is overdue. Check the system timer or cron.</Notice>
      )}
      {state?.error && (
        <Notice error>
          {names[state.last_action || '']} · {message(state.error)}
        </Notice>
      )}
      <section className="card update-panel">
        <div className="section-heading">
          <h2>solidMailer {version || c?.installed}</h2>
          {c?.compatible && c.newer && state?.interval && (
            <button
              className="button"
              disabled={busy || paused('solidmailer')}
              onClick={() => void run('solidmailer')}
            >
              Install release
            </button>
          )}
        </div>
        {c ? (
          <div className="inline-actions">
            <strong>
              {c.newer ? 'New release' : 'Latest release'} · {c.latest}
            </strong>
            <span className="pill">
              {c.compatible ? 'Compatible' : 'Different database version'}
            </span>
            <small>
              {c.target} · Schema {c.schema}
            </small>
          </div>
        ) : (
          <Pending error={release.error} />
        )}
        <a
          href="https://github.com/solidmailer/solidmailer/releases"
          rel="noreferrer"
          target="_blank"
        >
          View GitHub releases
        </a>
      </section>
      <section className="card update-panel">
        <div className="section-heading">
          <h2>System packages</h2>
          {state?.checked && <small>Checked · {stamp(state.checked)}</small>}
        </div>
        {!state ? (
          <Pending error={panel.error} />
        ) : !state.interval ? (
          <>
            <p>Register the worker as root. Include only local services managed by this server.</p>
            <pre className="command">
              sudo solidmailer update --components --setup --manage clamav,rspamd,postgresql
            </pre>
          </>
        ) : (
          <>
            {state.repository_error && (
              <Notice error>Package index unavailable. Check your repositories.</Notice>
            )}
            <Table
              rows={packages}
              labels={{
                label: 'Component',
                installed: 'Installed',
                candidate: 'Available',
                status: 'Status',
              }}
              actions={(row) =>
                row.updatable && !state.repository_error ? (
                  <button
                    className="button secondary"
                    disabled={busy || paused(row.name)}
                    onClick={() => void run(row.name)}
                  >
                    Update {row.label}
                  </button>
                ) : row.available ? (
                  <span className="hint">Manual</span>
                ) : null
              }
            />
            {state.security_supported &&
            state.packages?.some((v) => v.managed && v.name !== 'postgresql') ? (
              <div className="section-heading">
                <div>
                  <strong>Automatic security updates · {state.automatic ? 'On' : 'Off'}</strong>
                  <p className="hint">
                    Daily for managed scanners with classified fixes. PostgreSQL stays manual.
                  </p>
                </div>
                <button
                  className="button secondary"
                  disabled={busy}
                  onClick={() => void run(state.automatic ? 'disable' : 'enable')}
                >
                  {state.automatic ? 'Disable' : 'Enable'}
                </button>
              </div>
            ) : (
              <p className="hint">Software upgrades are manual on this installation.</p>
            )}
            <details>
              <summary>Maintenance details</summary>
              <p>Running database · PostgreSQL {state.database}</p>
              {state.packages
                ?.filter((row) => !!state.updated?.[row.name])
                .map((row) => (
                  <p key={row.name}>
                    {names[row.name]} · {stamp(state.updated?.[row.name])}
                  </p>
                ))}
              <pre className="command">sudo solidmailer update --components --check</pre>
            </details>
          </>
        )}
      </section>
      {state && (
        <section className="card update-panel">
          <h2>Protection data</h2>
          <Table
            labels={{
              name: 'Source',
              health: 'Service',
              published: 'Data date',
              refreshed: 'Last local refresh',
            }}
            rows={[
              {
                name: 'ClamAV',
                health:
                  state.clamav || state.clamav_version_hidden
                    ? textLabel('Ready')
                    : state.packages?.some(
                          (row) => row.name === 'clamav' && !row.installed && !row.managed,
                        )
                      ? textLabel('Not installed')
                      : textLabel('Unavailable'),
                published: stamp(state.signature_published),
                refreshed: stamp(state.signature_file),
              },
              {
                name: 'Rspamd',
                health: state.rspamd
                  ? textLabel('Ready')
                  : state.packages?.some(
                        (row) => row.name === 'rspamd' && !row.installed && !row.managed,
                      )
                    ? textLabel('Not installed')
                    : textLabel('Unavailable'),
                published: stamp(state.map_published),
                refreshed: stamp(state.map_refreshed),
              },
            ]}
          />
          <p className="hint">
            FreshClam updates signatures. Rspamd shows the newest recorded HTTP map refresh.
          </p>
        </section>
      )}
      {!!c?.versions.length && (
        <section className="card update-panel">
          <h2>Changelog</h2>
          {c.versions.map((v) => (
            <details key={v.version}>
              <summary>
                {v.version} · {date(v.published)}
              </summary>
              <pre className="command">{v.changelog}</pre>
            </details>
          ))}
        </section>
      )}
    </>
  );
}
