import { useEffect, useRef, useState } from 'react';
import { api, isCurrentSession, sessionVersion } from './api';
import { Field, Notice, textLabel } from './ui';
import { Table, root, usePanel } from './admin-tools';
import type { Notify, Row } from './admin-tools';

interface Account {
  kind: string;
  server: string;
  username: string;
  password: string;
  mailbox: string;
}
interface Folder {
  folder: string;
  destination: string;
}
interface Selected extends Folder {
  enabled: boolean;
  status: string;
}
interface Source {
  account: Account;
  folders: Selected[];
  error: string;
}
interface Progress {
  more: boolean;
  verified: number;
  expected: number;
  status: string;
  problem: string;
}
function blank(): Source {
  return {
    account: { kind: 'imap', server: '', username: '', password: '', mailbox: '' },
    folders: [],
    error: '',
  };
}

export function MigrationWizard({ notify }: { notify: Notify }) {
  const panel = usePanel<Row[]>('migrations/sources', notify);
  const [sources, change] = useState<Source[]>([blank()]);
  const [busy, working] = useState(false);
  const [stopping, stop] = useState(false);
  const halted = useRef(false);
  useEffect(
    () => () => {
      halted.current = true;
    },
    [],
  );
  const ready = sources.some((s) => s.folders.some((f) => f.enabled));
  function update(i: number, patch: Partial<Source>) {
    change((rows) => rows.map((src, index) => (i === index ? { ...src, ...patch } : src)));
  }
  function select(i: number, j: number, patch: Partial<Selected>) {
    change((rows) =>
      rows.map((src, index) =>
        index === i
          ? { ...src, folders: src.folders.map((f, k) => (k === j ? { ...f, ...patch } : f)) }
          : src,
      ),
    );
  }
  async function run(discover: boolean) {
    const session = sessionVersion();
    halted.current = false;
    const active = () => !halted.current && isCurrentSession(session);
    working(true);
    stop(false);
    try {
      for (const [i, { account, folders }] of sources.entries()) {
        if (!active()) break;
        if (discover) {
          update(i, { error: '', folders: [] });
          try {
            const found = await api<Folder[]>(root + 'migrations/discover', 'POST', account);
            update(i, {
              folders: found.map((f) => ({ ...f, enabled: true, status: '' })),
              error: found.length ? '' : textLabel('No folders found.'),
            });
          } catch (e) {
            update(i, {
              error: e instanceof Error ? e.message : textLabel('Could not inspect source.'),
            });
          }
        } else {
          for (const [j, { enabled, folder, destination }] of folders.entries()) {
            if (!enabled) continue;
            while (active()) {
              try {
                select(i, j, { status: textLabel('Copying…') });
                const result = await api<Progress>(root + 'migrations/sync', 'POST', {
                  ...account,
                  folder,
                  destination,
                });
                select(i, j, {
                  status: [
                    result.status,
                    result.verified + '/' + result.expected,
                    result.problem,
                  ].join(' '),
                });
                panel.refresh();
                if (!result.more) break;
              } catch (e) {
                select(i, j, {
                  status: e instanceof Error ? e.message : textLabel('Copy interrupted.'),
                });
                panel.refresh();
                break;
              }
            }
          }
        }
      }
    } finally {
      working(false);
      stop(false);
    }
  }
  return (
    <section className="card">
      <h2>Copy from another server</h2>
      <p className="hint">
        Create the destination mailboxes first. Keep this page open while copying. Repeat before
        changing DNS to pick up new mail.
      </p>
      <form
        autoComplete="off"
        onSubmit={(e) => {
          e.preventDefault();
          if (!busy) void run(true);
        }}
      >
        {sources.map(({ account: a, folders, error }, i) => {
          const edit = (patch: Partial<Account>) =>
            update(i, { account: { ...a, ...patch }, folders: [], error: '' });
          return (
            <fieldset key={i} disabled={busy} className="migration-account">
              <legend>Source {i + 1}</legend>
              <div className="pair">
                <Field label="Protocol">
                  <select
                    value={a.kind}
                    onChange={(e) => edit({ kind: e.target.value, server: '', password: '' })}
                  >
                    <option value="imap">IMAP</option>
                    <option value="calendar">CalDAV</option>
                    <option value="contacts">CardDAV</option>
                  </select>
                </Field>
                <Field label="Destination mailbox">
                  <input
                    type="email"
                    required
                    value={a.mailbox}
                    onChange={(e) => edit({ mailbox: e.target.value })}
                  />
                </Field>
              </div>
              <Field
                label={
                  a.kind === 'imap'
                    ? textLabel('IMAP hostname (TLS, 993)')
                    : textLabel('Collection URL (HTTPS, 443)')
                }
              >
                <input
                  required
                  type={a.kind === 'imap' ? 'text' : 'url'}
                  value={a.server}
                  onChange={(e) => edit({ server: e.target.value })}
                />
              </Field>
              <div className="pair">
                <Field label="Source login">
                  <input
                    required
                    value={a.username}
                    onChange={(e) => edit({ username: e.target.value })}
                  />
                </Field>
                <Field label="Source password">
                  <input
                    required
                    type="password"
                    autoComplete="new-password"
                    value={a.password}
                    onChange={(e) => edit({ password: e.target.value })}
                  />
                </Field>
              </div>
              {error && <Notice error>{error}</Notice>}
              {folders.map((f, j) => (
                <div key={j} className="pair">
                  <label className="checkbox">
                    <input
                      type="checkbox"
                      checked={f.enabled}
                      onChange={(e) => select(i, j, { enabled: e.target.checked })}
                    />
                    {f.folder}
                  </label>
                  <Field label="Destination">
                    <input
                      readOnly={a.kind !== 'imap'}
                      disabled={!f.enabled}
                      required
                      value={f.destination}
                      onChange={(e) => select(i, j, { destination: e.target.value, status: '' })}
                    />
                  </Field>
                  {f.status && <p role="status">{f.status}</p>}
                </div>
              ))}
              {sources.length > 1 && (
                <button
                  type="button"
                  className="text-button"
                  onClick={() => change((rows) => rows.filter((_, k) => k !== i))}
                >
                  Remove source
                </button>
              )}
            </fieldset>
          );
        })}
        <div className="inline-actions">
          {busy ? (
            <button
              type="button"
              disabled={stopping}
              onClick={() => {
                halted.current = true;
                stop(true);
              }}
            >
              {stopping ? 'Stopping…' : 'Stop after batch'}
            </button>
          ) : (
            <>
              <button
                type="button"
                className="text-button"
                onClick={() => change((rows) => [...rows, blank()])}
              >
                Add source
              </button>
              <button className="button" type="submit">
                Discover folders
              </button>
              {ready && (
                <button
                  type="button"
                  className="button primary"
                  onClick={(e) => {
                    if (e.currentTarget.form?.reportValidity()) void run(false);
                  }}
                >
                  Copy and verify
                </button>
              )}
              <button type="button" className="text-button" onClick={() => change([blank()])}>
                Clear credentials and form
              </button>
            </>
          )}
        </div>
      </form>
      <p className="hint">
        Use an app password if available. The server saves progress only. Source deletions are never
        applied.
      </p>
      {panel.error && <Notice error>{panel.error}</Notice>}
      {!!panel.data?.length && (
        <>
          <h3>Copy history</h3>
          <Table
            rows={panel.data}
            labels={{
              mailbox: 'Mailbox',
              kind: 'Source',
              destination: 'Destination',
              verified: 'Verified',
              expected: 'Expected',
              status: 'Status',
              problem: 'Details',
              updated_at: 'Updated',
            }}
          />
        </>
      )}
    </section>
  );
}
