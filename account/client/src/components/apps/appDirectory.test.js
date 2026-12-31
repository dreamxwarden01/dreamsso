import test from 'node:test';
import assert from 'node:assert/strict';
import { getEventListeners } from 'node:events';
import { getApps, getMe, getSessions, orgApi } from '../../api.js';
import { appIconUrl, appLaunchUrl, appInitials, parseAppDirectory, filterApps, createAppDirectoryStore } from './appDirectory.js';

const app = (id, name = id) => ({ client_id: id, name, launch_uri: `https://${id}.example.test/home`, icon_asset: null, description: 'Example purpose' });
const payload = (apps = [app('one')], welcome_dismissed = false) => ({ apps, welcome_dismissed });
const deferred = () => { let resolve, reject; const promise = new Promise((a, b) => { resolve = a; reject = b; }); return { promise, resolve, reject }; };
const tick = () => new Promise(resolve => setImmediate(resolve));

test('only fixed same-origin asset/launch paths are constructed', () => {
  const hash = 'a'.repeat(64) + '.webp';
  assert.equal(appIconUrl(hash), '/api/app-icons/' + hash);
  for (const value of ['https://example.test/icon.png', '../avatar/a.webp', 'a'.repeat(64) + '.svg', null]) assert.equal(appIconUrl(value), null);
  assert.equal(appLaunchUrl('my-app'), '/api/apps/my-app/launch');
  for (const value of ['//evil.test', '../admin', 'a/b', null]) assert.equal(appLaunchUrl(value), null);
  assert.equal(appInitials('DreamProxy'), 'DP'); assert.equal(appInitials('中文 应用'), '中应');
});

test('catalog projection drops direct navigation URLs, sorts names, and validates unexpected metadata', () => {
  const result = parseAppDirectory(payload([app('b', 'Zebra'), app('a', 'Alpha')]));
  assert.deepEqual(result.apps.map(row => row.client_id), ['a', 'b']);
  assert.equal(result.apps[0].host, 'a.example.test'); assert.equal('launch_uri' in result.apps[0], false);
  for (const launch_uri of ['javascript:alert(1)', 'http://example.test', 'https://user:pass@example.test', '//example.test']) {
    assert.throws(() => parseAppDirectory(payload([{ ...app('one'), launch_uri }])));
  }
  assert.throws(() => parseAppDirectory(payload([app('one'), app('one')])));
  assert.throws(() => parseAppDirectory(payload([{ ...app('one'), icon_asset: 'https://elsewhere/icon.webp' }])));
});

test('0/1/2/24/80 apps filter over the whole authorized set without changing order', () => {
  for (const n of [0, 1, 2, 24, 80]) {
    const rows = parseAppDirectory(payload(Array.from({ length: n }, (_, i) => app(`app-${i}`, `App ${String(i).padStart(2, '0')}`)))).apps;
    assert.equal(filterApps(rows, '').length, n);
    assert.equal(filterApps(rows, 'no match').length, 0);
    if (n) assert.equal(filterApps(rows, 'APP-0.EXAMPLE').length, 1);
  }
});

test('a superseded response cannot restore a revoked application', async () => {
  const first = deferred(), second = deferred(); let calls = 0;
  const store = createAppDirectoryStore({ fetchCatalog: () => (++calls === 1 ? first : second).promise, dismissWelcome: async () => ({ welcome_dismissed: true }) });
  const one = store.refresh(); await tick(); const two = store.refresh({ supersede: true }); await tick();
  second.resolve(payload([])); await two; first.resolve(payload([app('revoked')])); await one;
  assert.deepEqual(store.getSnapshot().apps, []); assert.equal(store.getSnapshot().status, 'ready');
});

test('refreshes coalesce; transient failures keep known entries, explicit denial clears them', async () => {
  let result = deferred(), calls = 0;
  const store = createAppDirectoryStore({ fetchCatalog: () => { calls++; return result.promise; }, dismissWelcome: async () => ({ welcome_dismissed: true }) });
  const first = store.refresh(), duplicate = store.refresh(); assert.equal(first, duplicate);
  result.resolve(payload()); await first; assert.equal(calls, 1);
  result = deferred(); const refresh = store.refresh(); result.reject(Object.assign(Error(), { status: 502 })); await refresh;
  assert.equal(store.getSnapshot().apps.length, 1); assert.equal(store.getSnapshot().status, 'ready'); assert.equal(store.getSnapshot().error, true);
  result = deferred(); const denial = store.refresh(); result.reject(Object.assign(Error(), { status: 403 })); await denial;
  assert.equal(store.getSnapshot().apps.length, 0); assert.equal(store.getSnapshot().status, 'error');
});

test('failed initial loads remain errors, distinct from an authoritative empty catalog', async () => {
  const store = createAppDirectoryStore({ fetchCatalog: async () => { throw Error('offline'); }, dismissWelcome: async () => ({ welcome_dismissed: true }) });
  await store.refresh(); assert.equal(store.getSnapshot().status, 'error'); assert.equal(store.getSnapshot().welcomeDismissed, null);
  const empty = createAppDirectoryStore({ fetchCatalog: async () => payload([]), dismissWelcome: async () => ({ welcome_dismissed: true }) });
  await empty.refresh(); assert.equal(empty.getSnapshot().status, 'ready'); assert.deepEqual(empty.getSnapshot().apps, []);
});

test('the API wrapper’s unauthenticated redirect signal clears a previously loaded catalog', async () => {
  let signedIn = true;
  const store = createAppDirectoryStore({ fetchCatalog: async () => {
    if (!signedIn) throw Error('unauthenticated'); return payload();
  }, dismissWelcome: async () => ({ welcome_dismissed: true }) });
  await store.refresh(); signedIn = false; await store.refresh();
  assert.equal(store.getSnapshot().status, 'error'); assert.deepEqual(store.getSnapshot().apps, []);
});

test('GETs started before or during successful dismissal cannot restore welcome', async () => {
  for (const during of [false, true]) {
    let next = null; const save = deferred();
    const store = createAppDirectoryStore({ fetchCatalog: () => next ? next.promise : Promise.resolve(payload()), dismissWelcome: () => save.promise });
    await store.refresh(); next = deferred();
    const pending = during ? store.dismiss() : store.refresh(); await tick();
    const other = during ? store.refresh() : store.dismiss(); await tick();
    save.resolve({ welcome_dismissed: true }); await (during ? pending : other);
    next.resolve(payload([app('new')])); await (during ? other : pending);
    assert.equal(store.getSnapshot().welcomeDismissed, true); assert.equal(store.getSnapshot().apps[0].client_id, 'new');
  }
});

test('failed dismissal stays retryable and is never fabricated as saved', async () => {
  let calls = 0;
  const store = createAppDirectoryStore({ fetchCatalog: async () => payload(), dismissWelcome: async () => {
    if (++calls === 1) throw Error('offline'); return { welcome_dismissed: true };
  } });
  await store.refresh(); await store.dismiss();
  assert.equal(store.getSnapshot().welcomeDismissed, false); assert.equal(store.getSnapshot().dismissError, true);
  await store.dismiss(); assert.equal(store.getSnapshot().welcomeDismissed, true); assert.equal(calls, 2);
});

test('disposed identity store ignores late GET/preference replies and aborts reads', async () => {
  const fetch = deferred(), save = deferred(); let signal, updates = 0;
  const store = createAppDirectoryStore({ fetchCatalog: options => { signal = options.signal; return fetch.promise; }, dismissWelcome: () => save.promise });
  store.subscribe(() => updates++); const get = store.refresh(), put = store.dismiss(); await tick();
  store.stop(); const before = updates; assert.equal(signal.aborted, true);
  fetch.resolve(payload([app('old-user')])); save.resolve({ welcome_dismissed: true }); await Promise.all([get, put]);
  assert.equal(updates, before); assert.equal(store.getSnapshot().apps.length, 0);
});

// Exercise the real API wrapper too. A store-only stub misses failures that
// happen while constructing the fetch options on older WebKit.
function browser(t, fetch, native = false) {
  if (!native) {
    const original = AbortSignal.any;
    t.after(() => { AbortSignal.any = original; });
    AbortSignal.any = undefined;
  }
  return t.mock.method(globalThis, 'fetch', fetch);
}

for (const native of [false, true]) {
  test(`directory loads after a grant, retry and revocation (native any: ${native})`, async t => {
    let catalog = payload([]);
    const requests = browser(t, async (url, init) => {
      assert.equal(init.credentials, 'same-origin');
      assert.ok(init.signal instanceof AbortSignal);
      if (url === '/api/me') return Response.json({ profile: { display_name: 'Test' } });
      assert.equal(url, '/api/apps');
      return catalog ? Response.json(catalog) : Response.json({}, { status: 502 });
    }, native);
    const store = createAppDirectoryStore({ fetchCatalog: getApps });
    t.after(() => store.stop());
    assert.equal((await getMe()).profile.display_name, 'Test');
    await store.refresh();
    assert.equal(store.getSnapshot().status, 'ready');
    assert.deepEqual(store.getSnapshot().apps, []);
    catalog = payload();
    await store.refresh();
    assert.equal(store.getSnapshot().apps[0].client_id, 'one');
    catalog = null;
    await store.refresh();
    assert.equal(store.getSnapshot().error, true);
    catalog = payload([]);
    await store.refresh();
    assert.equal(store.getSnapshot().error, false);
    assert.deepEqual(store.getSnapshot().apps, []);
    assert.equal(requests.mock.callCount(), 5);
  });
}

test('legacy signal composition forwards pre-cancellation and cancels a pending response body', async t => {
  const body = deferred();
  let aborted = false;
  browser(t, async (path, { signal }) => {
    if (signal.aborted) throw signal.reason;
    return { status: 200, ok: true, json: () => new Promise((resolve, reject) => {
      signal.addEventListener('abort', () => { aborted = true; reject(signal.reason); }, { once: true });
      body.resolve();
    }) };
  });
  const first = new AbortController();
  first.abort();
  await assert.rejects(getSessions({ signal: first.signal }), { name: 'AbortError' });
  const second = new AbortController();
  const request = orgApi('GET', '/roles', undefined, { signal: second.signal });
  await body.promise;
  second.abort();
  // Existing JSON reads normalize unreadable bodies to null. Cancellation
  // must still reach the stream, and superseded loads are ignored by the store.
  assert.equal(await request, null);
  assert.equal(aborted, true);
});

test('legacy composition keeps deadlines and removes both listeners on completion or error', async t => {
  const parent = new AbortController();
  const deadline = new AbortController();
  t.mock.method(AbortSignal, 'timeout', () => deadline.signal);
  let mode = 'success';
  browser(t, async (url, { signal }) => {
    if (mode === 'success') return Response.json(payload());
    if (mode === 'offline') throw new TypeError('network');
    return new Promise((resolve, reject) => {
      signal.addEventListener('abort', () => reject(signal.reason), { once: true });
    });
  });
  const options = { signal: parent.signal };
  const clean = () => {
    for (const s of [parent.signal, deadline.signal]) assert.equal(getEventListeners(s, 'abort').length, 0);
  };
  await getApps(options);
  clean();
  mode = 'offline';
  await assert.rejects(getApps(options), { code: 'network_error' });
  clean();
  mode = 'timeout';
  const request = getApps(options);
  deadline.abort(new DOMException('Timed out', 'TimeoutError'));
  await assert.rejects(request, { code: 'request_timeout', uncertain: true });
  clean();
});

for (const native of [false, true]) {
  test(`a 403 still clears a cached directory if its body times out (native any: ${native})`, async t => {
    const deadline = new AbortController();
    t.mock.method(AbortSignal, 'timeout', () => deadline.signal);
    let denied = false;
    browser(t, async () => {
      if (!denied) return Response.json(payload());
      return { status: 403, ok: false, async json() {
        deadline.abort();
        throw deadline.signal.reason;
      } };
    }, native);
    const store = createAppDirectoryStore({ fetchCatalog: getApps });
    t.after(() => store.stop());
    await store.refresh();
    assert.equal(store.getSnapshot().apps.length, 1);
    denied = true;
    await store.refresh();
    assert.equal(store.getSnapshot().status, 'error');
    assert.deepEqual(store.getSnapshot().apps, []);
  });
}
