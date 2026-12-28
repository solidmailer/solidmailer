import assert from 'node:assert/strict';
import { test } from 'node:test';
import { setImmediate } from 'node:timers/promises';

let instance = 0;
async function fixture(t, abortable = true) {
  // Node's native TypeScript loader exercises the actual browser API module.
  // Separate module instances keep queue/session state independent per test.
  const api = await import(`../src/api.ts?session-test=${instance++}`);
  const savedFetch = globalThis.fetch;
  const savedWindow = globalThis.window;
  globalThis.window = new EventTarget();
  const requests = [];
  globalThis.fetch = (url, options) =>
    new Promise((resolve, reject) => {
      requests.push({ url, options, resolve, reject });
      if (abortable)
        options?.signal?.addEventListener('abort', () => reject(options.signal.reason), {
          once: true,
        });
    });
  t.after(() => {
    globalThis.fetch = savedFetch;
    globalThis.window = savedWindow;
  });
  return { api, requests };
}
const response = (value, status = 200) =>
  new Response(JSON.stringify(value), { status, headers: { 'Content-Type': 'application/json' } });
const read = [['Mailbox/get', { accountId: 'old-account' }, 'read']];
const changed = (error) => error.status === 0 && /sign-in changed/.test(error.message);

async function downloadFixture(t, abortable = true) {
  const state = await fixture(t, abortable);
  const previousDocument = globalThis.document;
  const previousCreate = URL.createObjectURL;
  const previousRevoke = URL.revokeObjectURL;
  const files = new Map();
  const downloads = [];
  let next = 0;
  URL.createObjectURL = (blob) => {
    const url = `blob:test-${next++}`;
    files.set(url, blob);
    return url;
  };
  URL.revokeObjectURL = (url) => files.delete(url);
  globalThis.document = {
    body: {
      append: (link) => {
        link.attached = true;
      },
    },
    createElement: () => ({
      href: '',
      download: '',
      attached: false,
      click() {
        assert(this.attached);
        downloads.push({ name: this.download, file: files.get(this.href) });
      },
      remove() {
        this.attached = false;
      },
    }),
  };
  t.after(() => {
    state.api.invalidateSession();
    assert.equal(files.size, 0, 'download URLs survived account cleanup');
    globalThis.document = previousDocument;
    URL.createObjectURL = previousCreate;
    URL.revokeObjectURL = previousRevoke;
  });
  return { ...state, downloads, files };
}
async function requested(requests, count) {
  for (let attempt = 0; attempt < 200; attempt++) {
    if (requests.length >= count) return;
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
  assert.fail(`Expected ${count} requests, got ${requests.length}`);
}

test('download capacity errors retry, preserve bytes, and release URL references at sign-out', async (t) => {
  const { api, requests, downloads, files } = await downloadFixture(t);
  const pending = api.downloadFile('owner', 'blob', 'mail.bin');
  requests[0].resolve(response({}, 429));
  await requested(requests, 2);
  requests[1].resolve(new Response(new Uint8Array([0, 1, 2, 255])));
  await pending;
  assert.equal(requests.length, 2);
  assert.equal(downloads[0].name, 'mail.bin');
  assert.deepEqual([...new Uint8Array(await downloads[0].file.arrayBuffer())], [0, 1, 2, 255]);
  assert.equal(files.size, 1);
  api.invalidateSession();
  assert.equal(files.size, 0);
});

test('active attachment content is saved with an inert MIME type and unchanged bytes', async (t) => {
  const { api, requests, downloads } = await downloadFixture(t);
  const pending = api.downloadFile('owner', 'blob', 'attachment.html', 'text/html');
  const html = '<script>privateAccount()</script>';
  requests[0].resolve(new Response(html, { headers: { 'Content-Type': 'text/html' } }));
  await pending;
  assert.equal(downloads[0].name, 'attachment.html');
  assert.equal(downloads[0].file.type, 'application/octet-stream');
  assert.equal(await downloads[0].file.text(), html);
});

test('a slow download body does not block a queued mail mutation', async (t) => {
  const { api, requests, downloads } = await downloadFixture(t);
  let body;
  const pending = api.downloadFile('owner', 'blob', 'slow.bin');
  requests[0].resolve(
    new Response(
      new ReadableStream({
        start(controller) {
          body = controller;
        },
      }),
    ),
  );
  await setImmediate();
  const mutation = api.batch([['Email/set', { accountId: 'owner', destroy: ['old'] }, 'write']]);
  assert.equal(requests.length, 2, 'file body retained the mutation queue');
  requests[1].resolve(
    response({ methodResponses: [['Email/set', { destroyed: ['old'] }, 'write']] }),
  );
  await mutation;
  assert.equal(downloads.length, 0);
  body.enqueue(new Uint8Array([1, 2, 3]));
  body.close();
  await pending;
  assert.equal(downloads.length, 1);
});

for (const status of [200, 401]) {
  test(`a late download ${status} cannot save or sign out a replacement account`, async (t) => {
    const { api, requests, downloads } = await downloadFixture(t, false);
    let expired = 0;
    window.addEventListener('solidmailer:unauthorized', () => expired++);
    const pending = assert.rejects(api.downloadFile('old', 'blob', 'private.bin'), changed);
    const login = api.api('/api/login', 'POST', {});
    requests[1].resolve(response({ user: { id: 'new' } }));
    await login;
    requests[0].resolve(new Response(new Uint8Array([1, 2, 3]), { status }));
    await pending;
    assert.equal(downloads.length, 0);
    assert.equal(expired, 0);
  });
}

test('an account change while consuming a download discards its private body', async (t) => {
  const { api, requests, downloads } = await downloadFixture(t, false);
  let body;
  const pending = assert.rejects(api.downloadFile('old', 'blob', 'private.bin'), changed);
  requests[0].resolve(
    new Response(
      new ReadableStream({
        start(controller) {
          body = controller;
        },
      }),
    ),
  );
  await setImmediate();
  const login = api.api('/api/login', 'POST', {});
  requests[1].resolve(response({ user: { id: 'new' } }));
  await login;
  body.enqueue(new Uint8Array([4, 5, 6]));
  body.close();
  await pending;
  assert.equal(downloads.length, 0);
});

test('download attempts and waiting work are bounded and cancel without stranding admission', async (t) => {
  const { api, requests, downloads } = await downloadFixture(t);
  const pending = assert.rejects(
    api.downloadFile('owner', 'blob', 'busy.bin'),
    (error) => error.status === 503,
  );
  for (let index = 0; index < 3; index++) {
    await requested(requests, index + 1);
    requests[index].resolve(response({}, 503));
  }
  await pending;
  assert.equal(downloads.length, 0);
  const waiting = Array.from({ length: 9 }, (_, i) =>
    assert.rejects(api.downloadFile('old', 'blob', `${i}.bin`), changed),
  );
  assert.equal(requests.length, 4, 'more than one file body started');
  await assert.rejects(api.downloadFile('old', 'blob', 'overflow.bin'), /several downloads/);
  api.invalidateSession();
  await Promise.all(waiting);
  const current = api.downloadFile('new', 'blob', 'current.bin');
  assert.equal(requests.length, 5);
  requests[4].resolve(new Response(new Uint8Array([9])));
  await current;
  assert.equal(downloads[0].name, 'current.bin');
});

test('a current download 401 expires its session without saving its body', async (t) => {
  const { api, requests, downloads } = await downloadFixture(t);
  const expired = [];
  window.addEventListener('solidmailer:unauthorized', (event) => expired.push(event.detail));
  const version = api.sessionVersion();
  const pending = assert.rejects(
    api.downloadFile('owner', 'blob', 'private.bin'),
    (error) => error.status === 401,
  );
  requests[0].resolve(response({}, 401));
  await pending;
  assert.deepEqual(expired, [version]);
  assert.equal(downloads.length, 0);
  assert.equal(requests.length, 1);
});

test('switching accounts cancels download backoff and immediately frees the next file', async (t) => {
  const { api, requests, downloads } = await downloadFixture(t);
  const pending = assert.rejects(api.downloadFile('old', 'blob', 'private.bin'), changed);
  requests[0].resolve(new Response('{}', { status: 429, headers: { 'Retry-After': '5' } }));
  await setImmediate();
  const login = api.api('/api/login', 'POST', {});
  requests[1].resolve(response({ user: { id: 'new' } }));
  await login;
  await pending;
  assert.equal(requests.length, 2, 'old download retried with the replacement cookie');
  const current = api.downloadFile('new', 'blob', 'current.bin');
  assert.equal(requests.length, 3, 'canceled backoff retained download admission');
  requests[2].resolve(new Response(new Uint8Array([9])));
  await current;
  assert.equal(downloads[0].name, 'current.bin');
});

test('ready download references are bounded and account cleanup frees their admission', async (t) => {
  const { api, requests, files } = await downloadFixture(t);
  for (let index = 0; index < 8; index++) {
    const pending = api.downloadFile('owner', 'blob', `${index}.bin`);
    requests[index].resolve(new Response(new Uint8Array([index])));
    await pending;
  }
  assert.equal(files.size, 8);
  await assert.rejects(api.downloadFile('owner', 'blob', 'overflow.bin'), /several downloads/);
  assert.equal(requests.length, 8, 'a retained-file limit fetched another body');
  api.invalidateSession();
  assert.equal(files.size, 0);
  const current = api.downloadFile('new', 'blob', 'current.bin');
  requests[8].resolve(new Response(new Uint8Array([9])));
  await current;
});

for (const status of [200, 401]) {
  test(`late ${status} belongs to the old session`, async (t) => {
    const { api, requests } = await fixture(t, false);
    let expired = 0;
    window.addEventListener('solidmailer:unauthorized', () => expired++);
    const old = assert.rejects(api.api('/api/me'), changed);
    const login = api.api('/api/login', 'POST', {});
    requests[1].resolve(response({ user: { id: 'new-account' } }));
    await login;
    requests[0].resolve(response({ id: 'old-account' }, status));
    await old;
    assert.equal(expired, 0, 'an old response dispatched session expiration');
    const current = api.api('/api/me');
    requests[2].resolve(response({ id: 'new-account' }));
    assert.equal((await current).id, 'new-account');
  });

  test(`session change while consuming a ${status} response body`, async (t) => {
    const { api, requests } = await fixture(t, false);
    let body;
    let expired = 0;
    window.addEventListener('solidmailer:unauthorized', () => expired++);
    const old = assert.rejects(api.api('/api/me'), changed);
    requests[0].resolve(
      new Response(
        new ReadableStream({
          start(controller) {
            body = controller;
          },
        }),
        { status },
      ),
    );
    await setImmediate();
    const login = api.api('/api/login', 'POST', {});
    requests[1].resolve(response({ user: { id: 'new-account' } }));
    await login;
    body.enqueue(new TextEncoder().encode('{"id":"old-account"}'));
    body.close();
    await old;
    assert.equal(expired, 0);
  });
}

test('a queued mutation cannot acquire a replacement session cookie', async (t) => {
  const { api, requests } = await fixture(t);
  const first = assert.rejects(api.batch(read), changed);
  const second = assert.rejects(api.batch(read), changed);
  const mutation = assert.rejects(
    api.batch([['Email/set', { accountId: 'old-account', destroy: ['old-message'] }, 'write']]),
    changed,
  );
  assert.equal(requests.length, 2);
  const logout = api.api('/api/logout', 'POST');
  await assert.rejects(api.api('/api/me'), /account change/);
  await assert.rejects(api.api('/api/login', 'POST', {}), /account change/);
  await assert.rejects(api.upload('old-account', new File(['mail'], 'old.txt')), /account change/);
  assert.equal(requests.length, 3, 'a request started while the cookie was changing');
  await Promise.all([first, second, mutation]);
  assert(requests.slice(0, 2).every((request) => request.options.signal.aborted));
  requests[2].resolve(response({}));
  await logout;
  assert.equal(requests.length, 3, 'an old queued mutation was sent');
  const current = api.batch([['Mailbox/get', { accountId: 'new-account' }, 'current']]);
  assert.equal(requests.length, 4, 'canceling old work stranded the queue admission');
  requests[3].resolve(response({ methodResponses: [['Mailbox/get', { list: [] }, 'current']] }));
  assert.deepEqual(await current, [['Mailbox/get', { list: [] }, 'current']]);
});

for (const calls of [
  [['Email/set', { accountId: 'old-account', destroy: ['message'] }, 'write']],
  [
    [
      'Email/get',
      {
        accountId: 'old-account',
        '#ids': { resultOf: 'query', name: 'Email/query', path: '/ids' },
      },
      'reference',
    ],
  ],
]) {
  test(`${calls[0][0]} ${calls[0][2]} waits for reads and keeps its admission exclusive`, async (t) => {
    const { api, requests } = await fixture(t);
    const first = api.batch(read);
    const second = api.batch(read);
    const exclusive = api.batch(calls);
    const following = api.batch(read);
    assert.equal(requests.length, 2);
    requests[0].resolve(response({ methodResponses: read }));
    await first;
    assert.equal(requests.length, 2, 'exclusive work overlapped an unfinished read');
    requests[1].resolve(response({ methodResponses: read }));
    await second;
    await setImmediate();
    assert.equal(requests.length, 3);
    assert.deepEqual(
      JSON.parse(requests[2].options.body).methodCalls,
      calls,
      'background reads bypassed pending exclusive work',
    );
    requests[2].resolve(response({ methodResponses: calls }));
    await exclusive;
    await setImmediate();
    assert.equal(requests.length, 4);
    requests[3].resolve(response({ methodResponses: read }));
    await following;
  });
}

for (const methodError of [false, true]) {
  test(`a ${methodError ? 'method' : 'HTTP'} busy retry cannot cross session change`, async (t) => {
    const { api, requests } = await fixture(t);
    const old = assert.rejects(api.batch(read), changed);
    requests[0].resolve(
      methodError
        ? response({ methodResponses: [['error', { type: 'serverUnavailable' }, 'read']] })
        : response({ status: 503 }, 503),
    );
    await setImmediate();
    const logout = api.api('/api/logout', 'POST');
    requests[1].resolve(response({}));
    await logout;
    await old;
    assert.equal(requests.length, 2, 'an old read retried with a different login');
  });
}

test('failed authentication releases the boundary and current 401 still expires', async (t) => {
  const { api, requests } = await fixture(t);
  const versions = [];
  window.addEventListener('solidmailer:unauthorized', (event) => versions.push(event.detail));
  const login = assert.rejects(api.api('/api/login', 'POST', {}), (error) => error.status === 401);
  requests[0].resolve(response({ status: 401 }, 401));
  await login;
  const version = api.sessionVersion();
  const current = assert.rejects(api.api('/api/me'), (error) => error.status === 401);
  requests[1].resolve(response({ status: 401 }, 401));
  await current;
  assert.equal(versions.length, 2);
  assert.equal(versions[1], version);
  const recovered = api.api('/api/me');
  requests[2].resolve(response({ id: 'current-account' }));
  assert.equal((await recovered).id, 'current-account');
});

test('an upload response cannot attach an old-session blob to the new view', async (t) => {
  const { api, requests } = await fixture(t, false);
  const old = assert.rejects(api.upload('old-account', new File(['mail'], 'old.txt')), changed);
  const login = api.api('/api/login', 'POST', {});
  requests[1].resolve(response({ user: { id: 'new-account' } }));
  await login;
  requests[0].resolve(response({ blobId: 'old-private-blob', size: 4 }));
  await old;
});

test('Webmail distinguishes an antivirus outage from a busy server without echoing arbitrary errors', async () => {
  const { fault } = await import('../src/api.ts');
  assert.match(
    fault({ type: 'serverUnavailable', description: 'Antivirus temporarily unavailable' }),
    /antivirus scanner is unavailable/,
  );
  assert.equal(
    fault({ type: 'serverUnavailable', description: 'untrusted' }),
    'The server is busy. Please try again shortly.',
  );
});
