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
