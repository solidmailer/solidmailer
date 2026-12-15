import { api } from './api';
export interface Item {
  path: string;
  type: string;
  etag: string;
  collection: boolean;
  size: number;
  modified: string;
  uid?: string;
  start?: string;
  end?: string;
  content?: string;
}
export const directories = {
  contacts: 'addressbooks/default',
  calendar: 'calendars/default',
  files: 'files',
};
export function query(path: string, etag?: string) {
  return new URLSearchParams({ path, ...(etag ? { etag } : {}) }).toString();
}
export function items(path: string, before = '') {
  return api<{ items: Item[]; more: boolean }>(
    '/api/mail/resources?' + query(path) + '&before=' + encodeURIComponent(before),
  );
}
export function lines(content: string) {
  return content
    .replace(/\r?\n[ \t]/g, '')
    .split(/\r?\n/)
    .filter(Boolean);
}
export function props(content: string, key: string) {
  return lines(content)
    .filter((line) => line.split(/[;:]/, 1)[0].toUpperCase() === key)
    .map((line) =>
      line
        .slice(line.indexOf(':') + 1)
        .replace(/\\([nN\\,;])/g, (_, x) => (/n/i.test(x) ? '\n' : x)),
    );
}
export function prop(item: Item, key: string) {
  return props(item.content || '', key)[0] || '';
}
export async function suggestions() {
  const results: { email: string; name: string }[] = [];
  const page = await items(directories.contacts);
  for (const item of page.items)
    for (const email of props(item.content || '', 'EMAIL'))
      results.push({ email, name: prop(item, 'FN') });
  return results;
}
function escape(value: string) {
  return value.replaceAll('\\', '\\\\').replace(/\r?\n/g, '\\n').replace(/[,;]/g, '\\$&');
}
function stamp(value: string) {
  return new Date(value)
    .toISOString()
    .replaceAll('-', '')
    .replaceAll(':', '')
    .replace(/\.\d{3}Z$/, 'Z');
}
function fold(line: string) {
  const encoder = new TextEncoder();
  let used = 0,
    out = '';
  for (const char of line) {
    const n = encoder.encode(char).length;
    if (used + n > 75) {
      out += '\r\n ';
      used = 1;
    }
    out += char;
    used += n;
  }
  return out;
}
export function writeRecord(
  original: string,
  uid: string,
  data: FormData,
  event: boolean,
  owner: string,
) {
  const form = (k: string) => String(data.get(k) || '').trim();
  const type = event ? 'VEVENT' : 'VCARD';
  const base = event
    ? [
        'BEGIN:VCALENDAR',
        'VERSION:2.0',
        'PRODID:-//solidMailer//Calendar//EN',
        'BEGIN:VEVENT',
        'UID:' + uid,
        'END:VEVENT',
        'END:VCALENDAR',
      ]
    : ['BEGIN:VCARD', 'VERSION:4.0', 'UID:' + uid, 'END:VCARD'];
  const result = original ? lines(original) : base;
  const begin = result.findIndex((l) => l.toUpperCase() === 'BEGIN:' + type);
  const insert = () => result.findIndex((l, i) => i > begin && /^(END|BEGIN):/i.test(l));
  if (begin < 0 || insert() < 0) throw new Error('Use the source editor for this document.');
  function set(key: string, value: string, raw = false) {
    const pos = result.findIndex(
      (l, i) => i > begin && i < insert() && l.split(/[;:]/, 1)[0].toUpperCase() === key,
    );
    const name = pos < 0 || raw ? key : result[pos].slice(0, result[pos].indexOf(':'));
    const line = name + ':' + (raw ? value : escape(value));
    if (pos < 0) {
      if (value) result.splice(insert(), 0, line);
    } else if (value) result[pos] = line;
    else result.splice(pos, 1);
  }
  if (event) {
    const start = stamp(form('start')),
      end = stamp(form('end'));
    if (start >= end) throw new Error('End the event after its start.');
    set('DTSTAMP', stamp(new Date().toISOString()), true);
    set('DTSTART', start, true);
    set('DTEND', end, true);
    set('SUMMARY', form('title'));
    set('LOCATION', form('location'));
    set('DESCRIPTION', form('notes'));
    if (!original && form('attendees')) {
      set('ORGANIZER', 'mailto:' + owner, true);
      for (const address of form('attendees').split(/[,;]\s*/)) {
        if (!/^[^\s<>;,:@]+@[^\s<>;,:@]+\.[^\s<>;,:@]+$/.test(address))
          throw new Error('Check the guest addresses.');
        result.splice(insert(), 0, 'ATTENDEE;RSVP=TRUE:mailto:' + address);
      }
    }
  } else {
    set('FN', form('title'));
    set('EMAIL', form('email'));
    set('TEL', form('phone'));
    set('NOTE', form('notes'));
  }
  return result.map(fold).join('\r\n') + '\r\n';
}
