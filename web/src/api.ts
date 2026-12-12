export interface User {
  id: string;
  email: string;
  display_name: string;
  role: 'admin' | 'user';
  active: boolean;
  quota_bytes: number;
}
export interface Address {
  name?: string | null;
  email: string;
}
export interface Mailbox {
  id: string;
  name: string;
  parentId: string | null;
  role: string | null;
  totalEmails: number;
  unreadEmails: number;
  sortOrder: number;
}
export interface Part {
  partId: string;
  blobId: string;
  name: string | null;
  type: string;
  size: number;
  cid: string | null;
  subParts?: Part[];
}
export interface Email {
  id: string;
  blobId: string;
  threadId: string;
  mailboxIds: Record<string, boolean>;
  keywords: Record<string, boolean>;
  receivedAt: string;
  sentAt: string | null;
  from: Address[] | null;
  to: Address[] | null;
  cc: Address[] | null;
  bcc: Address[] | null;
  replyTo: Address[] | null;
  subject: string;
  preview: string;
  size: number;
  messageId: string[] | null;
  references: string[] | null;
  hasAttachment: boolean;
  textBody: Part[];
  htmlBody: Part[];
  attachments: Part[];
  bodyValues: Record<string, { value: string; isTruncated: boolean; isEncodingProblem: boolean }>;
}
export interface Identity {
  id: string;
  email: string;
  name: string;
  textSignature: string;
  htmlSignature: string;
  replyTo: Address[] | null;
  bcc: Address[] | null;
}
export interface Get<T> {
  list: T[];
  notFound: string[];
  state: string;
}
export interface Query {
  ids: string[];
  total?: number;
  position: number;
  queryState: string;
}
export interface SetResult {
  created: Record<string, { id: string; blobId?: string }> | null;
  updated: Record<string, unknown> | null;
  destroyed: string[] | null;
  notCreated: Record<string, Fault> | null;
  notUpdated: Record<string, Fault> | null;
  notDestroyed: Record<string, Fault> | null;
}
export interface Fault {
  type: string;
  description?: string;
  properties?: string[];
}
export class RequestError extends Error {
  constructor(
    message: string,
    public status = 0,
    public retryAfter = 0,
  ) {
    super(message);
  }
}
export function fault(value?: Fault): string {
  if (!value) return 'The server returned an incomplete response.';
  const messages: Record<string, string> = {
    overQuota: 'The account has reached its storage or item limit.',
    serverUnavailable: 'The server is busy. Please try again shortly.',
    serverFail: 'The server could not complete this operation.',
    stateMismatch: 'This item changed on another device. Refresh and try again.',
    forbidden: 'Your account does not have permission for this action.',
    forbiddenFrom: 'Choose a sender address assigned to your account.',
    forbiddenMailFrom: 'The return address must belong to the selected sender.',
    invalidRecipients: 'One or more recipients are invalid or unavailable.',
    noRecipients: 'Add at least one recipient.',
    tooManyRecipients: 'A message can have up to 100 recipients.',
    tooLarge: 'This message exceeds the server’s size limit.',
    requestTooLarge: 'This operation exceeds the server’s resource limit.',
    invalidProperties: 'Some fields are invalid',
    notFound: 'The item was removed or is unavailable.',
    mailboxHasEmail: 'Move the messages out of this folder before deleting it.',
    mailboxHasChild: 'Remove or move this folder’s subfolders first.',
  };
  return (
    (messages[value.type] || 'The operation could not be completed.') +
    (value.properties?.length ? ` (${value.properties.join(', ')}).` : '')
  );
}
export async function api<T>(path: string, method = 'GET', body?: unknown): Promise<T> {
  const response = await fetch(path, {
    method,
    credentials: 'same-origin',
    redirect: 'error',
    headers: body === undefined ? undefined : { 'Content-Type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  if (!response.ok) {
    if (response.status === 401) window.dispatchEvent(new Event('solidmailer:unauthorized'));
    const data = await response.json().catch(() => ({}));
    const retry = response.headers.get('Retry-After') || '';
    const seconds = Number(retry);
    const retryAfter =
      Math.max(
        0,
        Math.min(5000, Number.isFinite(seconds) ? seconds * 1000 : Date.parse(retry) - Date.now()),
      ) || 0;
    throw new RequestError(
      data.message ||
        (
          {
            401: 'Please sign in again.',
            403: 'Permission denied.',
            413: 'The request is too large.',
            503: 'The server is busy. Please try again shortly.',
          } as Record<number, string>
        )[response.status] ||
        'The server could not complete this request.',
      response.status,
      retryAfter,
    );
  }
  const content = await response.text();
  return content ? (JSON.parse(content) as T) : (undefined as T);
}
export const CORE = 'urn:ietf:params:jmap:core';
export const MAIL = 'urn:ietf:params:jmap:mail';
export const SUBMISSION = 'urn:ietf:params:jmap:submission';
export type Call = [string, Record<string, unknown>, string];
const readMethods = new Set([
  'Core/echo',
  'Identity/get',
  'Mailbox/get',
  'Mailbox/query',
  'Mailbox/changes',
  'Mailbox/queryChanges',
  'Email/get',
  'Email/query',
  'Email/changes',
  'Email/queryChanges',
  'EmailSubmission/get',
  'EmailSubmission/query',
  'EmailSubmission/changes',
  'EmailSubmission/queryChanges',
  'Thread/get',
  'Thread/changes',
]);
let activeBatches = 0;
const waitingBatches: (() => void)[] = [];
async function requestBatch(calls: Call[]): Promise<Call[]> {
  // Each server request reserves parsing and response memory. Keep enough room
  // for two ordinary batches, and bound work queued by rapid UI refreshes.
  if (activeBatches >= 2) {
    if (waitingBatches.length >= 32)
      throw new RequestError('The server is busy. Please try again shortly.', 503);
    await new Promise<void>((resolve) => waitingBatches.push(resolve));
  } else {
    activeBatches++;
  }
  try {
    const response = await api<{ methodResponses: Call[] }>('/jmap', 'POST', {
      using: [CORE, MAIL, SUBMISSION],
      methodCalls: calls,
    });
    return response.methodResponses;
  } finally {
    const next = waitingBatches.shift();
    if (next) next();
    else activeBatches--;
  }
}
export async function batch(calls: Call[]): Promise<Call[]> {
  const attempts = calls.every(([name]) => readMethods.has(name)) ? 3 : 1;
  for (let attempt = 0; attempt < attempts; attempt++) {
    let delay = 250 * (attempt + 1);
    try {
      const responses = await requestBatch(calls);
      if (
        attempt + 1 === attempts ||
        !responses.some(([name, value]) => name === 'error' && value.type === 'serverUnavailable')
      )
        return responses;
    } catch (reason) {
      if (attempt + 1 === attempts || !(reason instanceof RequestError) || reason.status !== 503)
        throw reason;
      delay = Math.max(delay, reason.retryAfter);
    }
    // Reads can safely repeat after temporary admission failures. Sends and
    // other mutations get one attempt, including when their outcome is unknown.
    await new Promise((resolve) => setTimeout(resolve, delay));
  }
  throw new RequestError('The server is busy. Please try again shortly.', 503);
}
export async function jmap<T>(
  owner: string,
  name: string,
  args: Record<string, unknown> = {},
): Promise<T> {
  const result = (await batch([[name, { accountId: owner, ...args }, 'one']]))[0];
  if (result?.[0] !== name) throw new RequestError(fault(result?.[1] as unknown as Fault));
  return result[1] as T;
}
export async function mailboxes(owner: string): Promise<Mailbox[]> {
  const found = new Map<string, Mailbox>();
  for (let position = 0; position < 1024; position += 256) {
    const query = await jmap<Query>(owner, 'Mailbox/query', {
      position,
      limit: 256,
      calculateTotal: true,
      sort: [{ property: 'sortOrder' }, { property: 'name' }],
    });
    const page = await jmap<Get<Mailbox>>(owner, 'Mailbox/get', { ids: query.ids });
    for (const folder of page.list) found.set(folder.id, folder);
    if (query.ids.length < 256 || position + query.ids.length >= (query.total || 0))
      return [...found.values()];
  }
  throw new RequestError('The account has too many folders to display.');
}
export function checkSet(result: SetResult): void {
  const error =
    Object.values(result.notCreated || {})[0] ||
    Object.values(result.notUpdated || {})[0] ||
    Object.values(result.notDestroyed || {})[0];
  if (error) throw new RequestError(fault(error));
}
export function download(
  owner: string,
  blob: string,
  name: string,
  type = 'application/octet-stream',
): string {
  return `/jmap/download/${encodeURIComponent(owner)}/${encodeURIComponent(blob)}/${encodeURIComponent(name || 'attachment')}?type=${encodeURIComponent(type)}`;
}
export async function upload(owner: string, file: File): Promise<{ blobId: string; size: number }> {
  const response = await fetch(`/jmap/upload/${encodeURIComponent(owner)}`, {
    method: 'POST',
    credentials: 'same-origin',
    redirect: 'error',
    headers: { 'Content-Type': file.type || 'application/octet-stream' },
    body: file,
  });
  if (!response.ok)
    throw new RequestError(
      response.status === 413
        ? 'This attachment is too large.'
        : 'The attachment could not be uploaded.',
    );
  return response.json();
}
export function bytes(value: number): string {
  if (value < 1024) return `${value} B`;
  const unit = Math.min(Math.floor(Math.log(value) / Math.log(1024)), 3);
  return `${(value / 1024 ** unit).toFixed(unit > 1 ? 1 : 0)} ${['B', 'KiB', 'MiB', 'GiB'][unit]}`;
}
export function address(value?: Address[] | null): string {
  return (
    value?.map((item) => (item.name ? `${item.name} <${item.email}>` : item.email)).join(', ') ||
    'Unknown sender'
  );
}
export function date(value: string): string {
  const parsed = new Date(value);
  return Number.isNaN(parsed.getTime())
    ? ''
    : parsed.toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' });
}
