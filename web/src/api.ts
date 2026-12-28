export interface User {
  teamRights?: string;
  id: string;
  email: string;
  display_name: string;
  role: 'admin' | 'user';
  active: boolean;
  quota_bytes: number;
  used_bytes: number;
  managed_domains: string[];
  editable: boolean;
  default_sender?: string;
  username?: string;
  recovery_email?: string;
  recovery_verified?: boolean;
  two_factor?: boolean;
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
  status: number;
  retryAfter: number;
  constructor(message: string, status = 0, retryAfter = 0) {
    super(message);
    this.status = status;
    this.retryAfter = retryAfter;
  }
}
// Only the account identifier is tab-local. Secrets stay in HttpOnly cookies.
let profile = '';
try {
  if (location.pathname !== '/admin/') {
    profile =
      sessionStorage.getItem('solidmailer:profile') ||
      localStorage.getItem('solidmailer:last-profile') ||
      '';
  }
} catch {}
export function selectProfile(id: string) {
  profile = id;
  try {
    if (id) sessionStorage.setItem('solidmailer:profile', id);
    else sessionStorage.removeItem('solidmailer:profile');
  } catch {}
}
export function currentProfile() {
  return profile;
}
export function profileHeader(id = profile): Record<string, string> {
  return id ? { 'X-solidMailer-Profile': id } : {};
}
let session = 0;
let authentication: number | undefined;
const sessionRequests = new Set<AbortController>();
const downloadUrls = new Map<string, ReturnType<typeof setTimeout>>();
function releaseDownloadUrl(url: string): void {
  const timer = downloadUrls.get(url);
  if (timer === undefined) return;
  clearTimeout(timer);
  downloadUrls.delete(url);
  URL.revokeObjectURL(url);
}
export function sessionVersion(): number {
  return session;
}
export function isCurrentSession(version: number): boolean {
  return version === session;
}
export function invalidateSession(): void {
  session++;
  for (const controller of sessionRequests) controller.abort();
  sessionRequests.clear();
  for (const url of downloadUrls.keys()) releaseDownloadUrl(url);
}
function ensureSession(version: number): void {
  if (!isCurrentSession(version)) throw new RequestError('Your sign-in changed. Please try again.');
}
function ensureResponseSession(version: number, response: Response): void {
  if (!isCurrentSession(version)) {
    void response.body?.cancel().catch(() => undefined);
    ensureSession(version);
  }
}
export function fault(value?: Fault): string {
  if (!value) return /*i18n*/ 'The server returned an incomplete response.';
  if (
    value.type === 'serverUnavailable' &&
    value.description === 'Antivirus temporarily unavailable'
  )
    return /*i18n*/ 'The antivirus scanner is unavailable. Try again after service is restored.';
  const messages: Record<string, string> = {
    overQuota: /*i18n*/ 'The account has reached its storage or item limit.',
    serverUnavailable: /*i18n*/ 'The server is busy. Please try again shortly.',
    serverFail: /*i18n*/ 'The server could not complete this operation.',
    stateMismatch: /*i18n*/ 'This item changed on another device. Refresh and try again.',
    forbidden: /*i18n*/ 'Your account does not have permission for this action.',
    forbiddenFrom: /*i18n*/ 'Choose a sender address assigned to your account.',
    forbiddenMailFrom: /*i18n*/ 'The return address must belong to the selected sender.',
    invalidRecipients: /*i18n*/ 'One or more recipients are invalid or unavailable.',
    noRecipients: /*i18n*/ 'Add at least one recipient.',
    tooManyRecipients: /*i18n*/ 'A message can have up to 100 recipients.',
    tooLarge: /*i18n*/ 'This message exceeds the server’s size limit.',
    requestTooLarge: /*i18n*/ 'This operation exceeds the server’s resource limit.',
    invalidProperties: /*i18n*/ 'Some fields are invalid',
    notFound: /*i18n*/ 'The item was removed or is unavailable.',
    mailboxHasEmail: /*i18n*/ 'Move the messages out of this folder before deleting it.',
    mailboxHasChild: /*i18n*/ 'Remove or move this folder’s subfolders first.',
  };
  return (
    (messages[value.type] || /*i18n*/ 'The operation could not be completed.') +
    (value.properties?.length ? ` (${value.properties.join(', ')}).` : '')
  );
}
export async function api<T>(
  path: string,
  method = 'GET',
  body?: unknown,
  asProfile?: string,
): Promise<T> {
  // Cookie changes have a beginning and an end. Do not let an old queued call
  // acquire the new cookie, or start another call while that cookie changes.
  const boundary =
    method !== 'GET' &&
    (path.startsWith('/api/mail/accounts/') ||
      [
        '/api/login',
        '/api/setup',
        '/api/logout',
        '/api/mail/signout',
        '/api/password',
        '/api/admin/login',
        '/api/admin/logout',
      ].includes(path));
  if (authentication !== undefined)
    throw new RequestError('Please wait for the account change to finish.');
  if (boundary) invalidateSession();
  const version = sessionVersion();
  if (boundary) authentication = version;
  const controller = new AbortController();
  sessionRequests.add(controller);
  try {
    const response = await fetch(path, {
      method,
      credentials: 'same-origin',
      redirect: 'error',
      signal: controller.signal,
      headers: {
        ...profileHeader(asProfile),
        ...(body === undefined
          ? {}
          : {
              'Content-Type':
                body instanceof Blob ? body.type || 'application/octet-stream' : 'application/json',
            }),
      },
      body: body === undefined || body instanceof Blob ? body : JSON.stringify(body),
    });
    ensureResponseSession(version, response);
    if (!response.ok) {
      const data = await response.json().catch(() => ({}));
      ensureSession(version);
      if (
        response.status === 401 &&
        !asProfile &&
        !(path === '/api/login' && (body as { add?: boolean })?.add)
      )
        window.dispatchEvent(new CustomEvent('solidmailer:unauthorized', { detail: version }));
      if (data.error === 'webmail_access_required')
        window.dispatchEvent(new CustomEvent('solidmailer:webmail-required', { detail: version }));
      if (data.error === 'management_access_required')
        window.dispatchEvent(
          new CustomEvent('solidmailer:management-required', { detail: version }),
        );
      const retry = response.headers.get('Retry-After') || '';
      const seconds = Number(retry);
      const retryAfter =
        Math.max(
          0,
          Math.min(
            5000,
            Number.isFinite(seconds) ? seconds * 1000 : Date.parse(retry) - Date.now(),
          ),
        ) || 0;
      throw new RequestError(
        data.message ||
          (
            {
              401: /*i18n*/ 'Please sign in again.',
              403: /*i18n*/ 'Permission denied.',
              413: /*i18n*/ 'The request is too large.',
              503: /*i18n*/ 'The server is busy. Please try again shortly.',
            } as Record<number, string>
          )[response.status] ||
          'The server could not complete this request.',
        response.status,
        retryAfter,
      );
    }
    const content = await response.text();
    ensureSession(version);
    return content ? (JSON.parse(content) as T) : (undefined as T);
  } catch (reason) {
    if (!(reason instanceof RequestError)) ensureSession(version);
    throw reason;
  } finally {
    sessionRequests.delete(controller);
    if (boundary && authentication === version) {
      authentication = undefined;
      invalidateSession();
    }
  }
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
let exclusiveBatch = false;
const waitingBatches: { exclusive: boolean; ready: () => void }[] = [];
function canStart(exclusive: boolean): boolean {
  return !exclusiveBatch && activeBatches < (exclusive ? 1 : 2);
}
function startBatch(exclusive: boolean): void {
  activeBatches++;
  exclusiveBatch = exclusive;
}
function drainBatches(): void {
  while (waitingBatches.length) {
    const next = waitingBatches[0];
    if (!canStart(next.exclusive)) break;
    waitingBatches.shift();
    startBatch(next.exclusive);
    next.ready();
  }
}
async function requestWork<T>(
  exclusive: boolean,
  version: number,
  work: () => Promise<T>,
): Promise<T> {
  ensureSession(version);
  if (waitingBatches.length || !canStart(exclusive)) {
    if (waitingBatches.length >= 32)
      throw new RequestError('The server is busy. Please try again shortly.', 503);
    await new Promise<void>((ready) => waitingBatches.push({ exclusive, ready }));
  } else {
    startBatch(exclusive);
  }
  try {
    ensureSession(version);
    return await work();
  } finally {
    activeBatches--;
    if (exclusive) exclusiveBatch = false;
    drainBatches();
  }
}
async function requestBatch(calls: Call[], version: number, asProfile?: string): Promise<Call[]> {
  // Result references and mutations stay exclusive. FIFO prevents background
  // reads, including file preparation, from starving a pending mutation.
  const exclusive = calls.some(
    ([name, args]) =>
      !readMethods.has(name) || Object.keys(args).some((key) => key.startsWith('#')),
  );
  return requestWork(exclusive, version, async () => {
    const response = await api<{ methodResponses: Call[] }>(
      '/jmap',
      'POST',
      {
        using: [CORE, MAIL, SUBMISSION],
        methodCalls: calls,
      },
      asProfile,
    );
    return response.methodResponses;
  });
}
export async function batch(calls: Call[], asProfile?: string): Promise<Call[]> {
  const version = sessionVersion();
  const attempts = calls.every(([name]) => readMethods.has(name)) ? 3 : 1;
  for (let attempt = 0; attempt < attempts; attempt++) {
    let delay = 250 * (attempt + 1);
    try {
      const responses = await requestBatch(calls, version, asProfile);
      ensureSession(version);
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
  const version = sessionVersion();
  const found = new Map<string, Mailbox>();
  for (let position = 0; position < 1024; position += 256) {
    const query = await jmap<Query>(owner, 'Mailbox/query', {
      position,
      limit: 256,
      calculateTotal: true,
      sort: [{ property: 'sortOrder' }, { property: 'name' }],
    });
    ensureSession(version);
    const page = await jmap<Get<Mailbox>>(owner, 'Mailbox/get', { ids: query.ids });
    ensureSession(version);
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
let downloading = false;
const waitingDownloads: (() => void)[] = [];
function retryAfter(response: Response): number {
  const value = response.headers.get('Retry-After') || '';
  const seconds = Number(value);
  return (
    Math.max(
      0,
      Math.min(5000, Number.isFinite(seconds) ? seconds * 1000 : Date.parse(value) - Date.now()),
    ) || 0
  );
}
function pause(milliseconds: number, signal: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    if (signal.aborted) {
      reject(signal.reason);
      return;
    }
    const canceled = () => {
      clearTimeout(timer);
      reject(signal.reason);
    };
    const timer = setTimeout(() => {
      signal.removeEventListener('abort', canceled);
      resolve();
    }, milliseconds);
    signal.addEventListener('abort', canceled, { once: true });
  });
}
function saveDownload(blob: Blob, name: string): void {
  // Keep HTML/SVG and other active attachments inert if a browser treats the
  // download attribute as a hint. The slice preserves the attachment bytes.
  const url = URL.createObjectURL(blob.slice(0, blob.size, 'application/octet-stream'));
  // Allow the browser to acquire its own blob reference before retiring the
  // URL. Bound retained URLs and clear them immediately at account changes.
  downloadUrls.set(
    url,
    setTimeout(() => releaseDownloadUrl(url), 5000),
  );
  try {
    const link = document.createElement('a');
    link.href = url;
    link.download = name || 'attachment';
    document.body.append(link);
    try {
      link.click();
    } finally {
      link.remove();
    }
  } catch (reason) {
    releaseDownloadUrl(url);
    throw reason;
  }
}
export async function downloadFile(
  owner: string,
  blob: string,
  name: string,
  type = 'application/octet-stream',
): Promise<void> {
  if (authentication !== undefined)
    throw new RequestError('Please wait for the account change to finish.');
  const version = sessionVersion();
  if (downloading) {
    if (waitingDownloads.length >= 8)
      throw new RequestError(
        'The browser is handling several downloads. Please try again shortly.',
      );
    await new Promise<void>((ready) => waitingDownloads.push(ready));
  } else {
    downloading = true;
  }
  try {
    ensureSession(version);
    if (downloadUrls.size >= 8)
      throw new RequestError(
        'The browser is handling several downloads. Please try again shortly.',
      );
    for (let attempt = 0; attempt < 3; attempt++) {
      const controller = new AbortController();
      sessionRequests.add(controller);
      try {
        const response = await requestWork(false, version, async () => {
          const response = await fetch(download(owner, blob, name, type), {
            headers: profileHeader(),
            credentials: 'same-origin',
            redirect: 'error',
            signal: controller.signal,
          });
          ensureResponseSession(version, response);
          if (!response.ok) {
            void response.body?.cancel().catch(() => undefined);
            if (response.status === 401)
              window.dispatchEvent(
                new CustomEvent('solidmailer:unauthorized', { detail: version }),
              );
            throw new RequestError(
              response.status === 401
                ? 'Please sign in again.'
                : response.status === 429 || response.status === 503
                  ? 'The server is busy. Please try again shortly.'
                  : response.status === 404
                    ? 'This file is no longer available. Refresh the message and try again.'
                    : 'The file could not be downloaded. Please try again.',
              response.status,
              retryAfter(response),
            );
          }
          return response;
        });
        // Server preparation is complete at the headers. Slow file bodies
        // have a separate one-download limit and must not block sending mail.
        const file = await response.blob();
        ensureSession(version);
        saveDownload(file, name);
        return;
      } catch (reason) {
        ensureSession(version);
        if (
          !(reason instanceof RequestError) ||
          ![429, 503].includes(reason.status) ||
          attempt === 2
        )
          throw reason;
        try {
          await pause(Math.max(250 * (attempt + 1), reason.retryAfter), controller.signal);
        } catch (reason) {
          ensureSession(version);
          throw reason;
        }
      } finally {
        sessionRequests.delete(controller);
      }
    }
  } finally {
    const next = waitingDownloads.shift();
    if (next) next();
    else downloading = false;
  }
}
export async function resourceBlob(path: string, name?: string) {
  const version = sessionVersion(),
    controller = new AbortController();
  sessionRequests.add(controller);
  try {
    const response = await fetch(path, {
      headers: profileHeader(),
      credentials: 'same-origin',
      redirect: 'error',
      signal: controller.signal,
    });
    ensureResponseSession(version, response);
    if (!response.ok) throw new RequestError('The file is unavailable.', response.status);
    const blob = await response.blob();
    ensureSession(version);
    if (name) saveDownload(blob, name);
    return blob;
  } finally {
    sessionRequests.delete(controller);
  }
}
export async function upload(owner: string, file: File): Promise<{ blobId: string; size: number }> {
  if (authentication !== undefined)
    throw new RequestError('Please wait for the account change to finish.');
  const version = sessionVersion();
  const controller = new AbortController();
  sessionRequests.add(controller);
  try {
    const response = await fetch(`/jmap/upload/${encodeURIComponent(owner)}`, {
      method: 'POST',
      credentials: 'same-origin',
      redirect: 'error',
      signal: controller.signal,
      headers: { ...profileHeader(), 'Content-Type': file.type || 'application/octet-stream' },
      body: file,
    });
    ensureResponseSession(version, response);
    if (!response.ok)
      throw new RequestError(
        response.status === 413
          ? 'This attachment is too large.'
          : 'The attachment could not be uploaded.',
      );
    const result = await response.json();
    ensureSession(version);
    return result;
  } catch (reason) {
    if (!(reason instanceof RequestError)) ensureSession(version);
    throw reason;
  } finally {
    sessionRequests.delete(controller);
  }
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
