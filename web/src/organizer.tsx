import { textLabel } from './ui';
import { useState } from 'react';
import { api, bytes, date, mailboxes, resourceBlob } from './api';
import type { User } from './api';
import { ActionForm, Empty, Field, Icon, Loading, Modal, Notice, text, useLoad } from './ui';
import { items, query, directories, prop, writeRecord } from './dav';
import type { Item } from './dav';
import { localDate } from './preferences';
import { Compose } from './compose';
import type { Prefill } from './compose';
const resource = '/api/mail/resources?';
function name(item: Item) {
  return item.path.split('/').at(-1) || '';
}
export function Organizer({
  kind,
  user,
  notify,
}: {
  kind: keyof typeof directories;
  user: User;
  notify: (msg: string, error?: boolean) => void;
}) {
  const events = kind === 'calendar',
    files = kind === 'files';
  const title = events ? textLabel('Calendar') : files ? textLabel('Files') : textLabel('Contacts');
  const [path, setPath] = useState(directories[kind]);
  const [pages, setPages] = useState(['']);
  const [availability, setAvailability] = useState(false);
  const [epoch, update] = useState(0);
  const [search, filter] = useState('');
  const [edit, setEdit] = useState<Item | null>();
  const [letter, compose] = useState<Prefill>();
  const [busy, setBusy] = useState(false);
  const page = useLoad(() => items(path, pages.at(-1)), [path, pages, epoch]);
  const folders = useLoad(
    () => (letter ? mailboxes(user.id) : Promise.resolve([])),
    [user.id, !!letter],
  );
  const refresh = () => update((n) => n + 1);
  function go(next: string) {
    setPath(next);
    setPages(['']);
    filter('');
  }
  const label = (item: Item) => prop(item, events ? 'SUMMARY' : 'FN') || name(item);
  const list = (page.data?.items || [])
    .filter((i) =>
      (label(i) + ' ' + prop(i, 'EMAIL') + ' ' + prop(i, 'LOCATION'))
        .toLowerCase()
        .includes(search.toLowerCase()),
    )
    .sort(
      (a, b) =>
        Number(b.collection) - Number(a.collection) ||
        (events ? (a.start || '').localeCompare(b.start || '') : label(a).localeCompare(label(b))),
    );
  async function perform(action: () => Promise<void>) {
    if (busy) return;
    setBusy(true);
    try {
      await action();
    } catch (e) {
      notify(e instanceof Error ? e.message : 'Operation failed.', true);
    } finally {
      setBusy(false);
    }
  }
  async function upload(selected: File[]) {
    await perform(async () => {
      for (const file of selected) {
        if (files) await api(resource + query(path + '/' + file.name), 'PUT', file);
        else await api('/api/mail/import/' + kind, 'POST', file);
      }
      notify(files ? 'Files uploaded.' : 'Import complete.');
    });
    refresh();
  }
  return (
    <div className="standalone-content organizer">
      <div className="section-heading">
        <h1>{title}</h1>
        <div className="inline-actions">
          {events && (
            <button className="button" onClick={() => setAvailability(true)}>
              Availability
            </button>
          )}
          <label className="button attachment-picker">
            <Icon name="paperclip" size={16} />
            {files ? 'Upload' : 'Import'}
            <input
              type="file"
              multiple
              accept={files ? undefined : events ? '.ics' : '.vcf'}
              disabled={busy}
              onChange={(e) => {
                void upload(Array.from(e.target.files || []));
                e.target.value = '';
              }}
            />
          </label>
          <button className="button primary" onClick={() => setEdit(null)}>
            <Icon name="plus" size={16} />
            {events ? 'New event' : files ? 'New folder' : 'New contact'}
          </button>
        </div>
      </div>
      <div
        className="card"
        onDragOver={(e) => {
          if (files) e.preventDefault();
        }}
        onDrop={(e) => {
          e.preventDefault();
          if (files) void upload(Array.from(e.dataTransfer.files));
        }}
      >
        <div className="card-heading">
          <div className="inline-actions">
            {files &&
              path.split('/').map((part, i, a) => (
                <button
                  key={i}
                  className="text-button"
                  onClick={() => go(a.slice(0, i + 1).join('/'))}
                >
                  {part} /
                </button>
              ))}
            <input
              aria-label="Filter this page"
              type="search"
              placeholder="Filter this page"
              value={search}
              onChange={(e) => filter(e.target.value)}
            />
          </div>
          <button className="icon-button" aria-label="Refresh" onClick={refresh}>
            <Icon name="refresh" />
          </button>
        </div>
        {(page.error || folders.error) && <Notice error>{page.error || folders.error}</Notice>}
        {busy || page.loading ? (
          <Loading />
        ) : !list.length ? (
          <Empty
            icon={events ? 'calendar' : files ? 'file' : 'users'}
            title={
              search ? 'No matches' : events ? 'No events' : files ? 'No files' : 'No contacts'
            }
          />
        ) : (
          list.map((item) => {
            const email = prop(item, 'EMAIL');
            const download = () =>
              perform(async () => {
                await resourceBlob('/api/mail/resource?' + query(item.path), name(item));
              });
            const open = () =>
              item.collection
                ? go(item.path)
                : files
                  ? void download()
                  : void perform(async () =>
                      setEdit(
                        item.content
                          ? item
                          : {
                              ...item,
                              content: await (
                                await resourceBlob('/api/mail/resource?' + query(item.path))
                              ).text(),
                            },
                      ),
                    );
            return (
              <div className="resource-row" key={item.path}>
                <button onClick={open} className="text-button">
                  <Icon
                    name={
                      item.collection ? 'archive' : events ? 'calendar' : files ? 'file' : 'users'
                    }
                    size={18}
                  />
                  {label(item)}
                </button>
                <span className="muted">
                  {item.collection
                    ? ''
                    : files
                      ? bytes(item.size)
                      : events && item.start
                        ? date(item.start) + ' ' + prop(item, 'LOCATION')
                        : email || prop(item, 'TEL')}
                </span>
                <div className="inline-actions">
                  {email && (
                    <button
                      className="icon-button"
                      aria-label="Write email"
                      onClick={() => compose({ to: email })}
                    >
                      <Icon name="mail" size={17} />
                    </button>
                  )}
                  {!item.collection && (
                    <button className="text-button" onClick={() => void download()}>
                      Download
                    </button>
                  )}
                  <button
                    className="icon-button"
                    aria-label="Delete"
                    onClick={() => {
                      if (confirm(`Delete ${label(item)}?`))
                        void perform(async () => {
                          await api(resource + query(item.path, item.etag), 'DELETE');
                          refresh();
                        });
                    }}
                  >
                    <Icon name="trash" size={17} />
                  </button>
                </div>
              </div>
            );
          })
        )}
        <div className="inline-actions">
          {pages.length > 1 && (
            <button className="button" onClick={() => setPages(pages.slice(0, -1))}>
              Previous
            </button>
          )}
          {page.data?.more && (
            <button
              className="button"
              onClick={() => setPages([...pages, page.data!.items.at(-1)!.path])}
            >
              Next
            </button>
          )}
        </div>
      </div>
      {availability && <Availability close={() => setAvailability(false)} />}
      {edit !== undefined && (
        <Modal
          title={files ? 'New folder' : events ? 'Event' : 'Contact'}
          close={() => setEdit(undefined)}
        >
          <ActionForm
            action={async (data) => {
              if (files) {
                const name = text(data, 'title');
                if (!name || name.includes('/')) throw new Error('Choose a folder name.');
                await api(resource + query(path + '/' + name), 'POST');
              } else {
                const uid = edit?.uid || crypto.randomUUID();
                const body = data.has('source')
                  ? String(data.get('source')).replace(/\r?\n/g, '\r\n')
                  : writeRecord(edit?.content || '', uid, data, events, user.email);
                await api(
                  resource +
                    query(edit?.path || path + '/' + uid + (events ? '.ics' : '.vcf'), edit?.etag),
                  'PUT',
                  new Blob([body]),
                );
                if (events && /^(ATTENDEE|ORGANIZER)[;:]/im.test(body))
                  notify('Meeting saved. Changes queued for delivery.');
              }
              setEdit(undefined);
              refresh();
            }}
          >
            {files ? (
              <Field label="Name">
                <input required name="title" />
              </Field>
            ) : (
              <RecordFields event={events} item={edit} />
            )}
          </ActionForm>
        </Modal>
      )}
      {letter && folders.data?.length ? (
        <Compose
          user={user}
          folders={folders.data}
          prefill={letter}
          close={() => compose(undefined)}
          sent={notify}
        />
      ) : null}
    </div>
  );
}
function RecordFields({ item, event }: { item: Item | null; event: boolean }) {
  const get = (k: string) => (item ? prop(item, k) : '');
  const complex =
    event &&
    item &&
    (!item.start ||
      !item.end ||
      /^(RRULE|DURATION|RECURRENCE-ID|DTSTART;VALUE=DATE|BEGIN:VTODO|BEGIN:VJOURNAL)/im.test(
        item.content || '',
      ));
  const [raw, setRaw] = useState(!!complex);
  const now = Math.ceil(Date.now() / 1800000) * 1800000;
  return (
    <>
      {item && !complex && (
        <label className="check">
          <input type="checkbox" checked={raw} onChange={(e) => setRaw(e.target.checked)} /> Source
          editor
        </label>
      )}
      {raw ? (
        <Field label={event ? 'iCalendar' : 'vCard'}>
          <textarea name="source" defaultValue={item?.content} rows={15} />
        </Field>
      ) : (
        <>
          <Field label={event ? 'Title' : 'Name'}>
            <input required name="title" defaultValue={get(event ? 'SUMMARY' : 'FN')} />
          </Field>
          {event ? (
            <>
              <div className="pair">
                <Field label="Start">
                  <input
                    required
                    type="datetime-local"
                    name="start"
                    defaultValue={localDate(item?.start || new Date(now).toISOString())}
                  />
                </Field>
                <Field label="End">
                  <input
                    required
                    type="datetime-local"
                    name="end"
                    defaultValue={localDate(item?.end || new Date(now + 3600000).toISOString())}
                  />
                </Field>
              </div>
              {item && item.content?.match(/^ATTENDEE[;:]/im) && (
                <details>
                  <summary>Guests</summary>
                  {item.content
                    .replace(/\r?\n[ \t]/g, '')
                    .split(/\r?\n/)
                    .filter((l) => /^ATTENDEE[;:]/i.test(l))
                    .map((l, i) => (
                      <div key={i}>
                        {l.split(/:mailto:/i).at(-1)} ·{' '}
                        {l.match(/PARTSTAT=([A-Z-]+)/i)?.[1] || textLabel('Awaiting response')}
                      </div>
                    ))}
                </details>
              )}
              <Field label="Location">
                <input name="location" defaultValue={get('LOCATION')} />
              </Field>
              {!item && (
                <Field label="Invite guests" help="Saving sends invitations to these guests.">
                  <input type="email" multiple name="attendees" />
                </Field>
              )}
            </>
          ) : (
            <>
              <Field label="Email">
                <input name="email" type="email" defaultValue={get('EMAIL')} />
              </Field>
              <Field label="Phone">
                <input name="phone" type="tel" defaultValue={get('TEL')} />
              </Field>
            </>
          )}
          <Field label="Notes">
            <textarea name="notes" rows={3} defaultValue={get(event ? 'DESCRIPTION' : 'NOTE')} />
          </Field>
        </>
      )}
    </>
  );
}

function Availability({ close }: { close: () => void }) {
  const [day, setDay] = useState(localDate(new Date().toISOString()).slice(0, 10));
  const [target, setTarget] = useState('');
  const [epoch, update] = useState(0);
  const availability = useLoad(async () => {
    const start = new Date(day + 'T00:00:00'),
      end = new Date(start);
    end.setDate(end.getDate() + 1);
    const params = new URLSearchParams({ start: start.toISOString(), end: end.toISOString() });
    if (target) params.set('email', target);
    return api<{ busy: [string, string][]; shared: boolean }>('/api/mail/availability?' + params);
  }, [day, target, epoch]);
  return (
    <Modal title="Availability" close={close}>
      <ActionForm
        action={async (form) => {
          setTarget(text(form, 'email'));
          setDay(text(form, 'day'));
        }}
      >
        <Field label="Day">
          <input name="day" type="date" defaultValue={day} required />
        </Field>
        <Field label="Local mailbox">
          <input name="email" placeholder="My calendar" type="email" defaultValue={target} />
        </Field>
        <button className="button primary">Check availability</button>
      </ActionForm>
      {availability.error ? (
        <Notice error>Availability isn’t shared or could not be loaded.</Notice>
      ) : availability.loading ? (
        <Loading />
      ) : (
        availability.data && (
          <>
            <h3>{target || textLabel('My calendar')}</h3>
            {availability.data.busy.length ? (
              availability.data.busy.map(([start, end]) => (
                <p key={start}>
                  Busy · {date(start)} – {date(end)}
                </p>
              ))
            ) : (
              <p>Available all day</p>
            )}
            {!target && (
              <ActionForm
                action={async () => {
                  await api('/api/mail/availability', 'PUT', {
                    shared: !availability.data?.shared,
                  });
                  update((x) => x + 1);
                }}
              >
                <button className="button">
                  {availability.data.shared
                    ? 'Stop sharing busy times'
                    : 'Share busy times with local users'}
                </button>
              </ActionForm>
            )}
          </>
        )
      )}
    </Modal>
  );
}
