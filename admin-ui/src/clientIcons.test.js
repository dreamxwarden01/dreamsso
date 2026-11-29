import test from 'node:test';
import assert from 'node:assert/strict';
import { iconAssetPath, iconInitials, iconOperation, iconSummary, observeIconRefresh, iconPollWait, iconFailure, validateAppUrl } from './clientIcons.js';
const id = '00000000-0000-4000-8000-000000000001';
const op = (status = 'complete', results = [{ client_id: 'app', status: 'ready', error: null }]) => ({ id, status, results });

test('cached artwork is a hash asset; custom or remote URLs never become image requests', () => {
  assert.equal(iconAssetPath('a'.repeat(64) + '.webp'), '/admin/api/client-icons/assets/' + 'a'.repeat(64) + '.webp');
  for (const value of [null, '//foreign.test/a', 'https://foreign.test/a', '../a.webp', 'a'.repeat(64) + '.svg', 'a'.repeat(64) + '.webp?x']) assert.equal(iconAssetPath(value), null);
  assert.equal(iconInitials('  Media Center '), 'MC'); assert.equal(iconInitials('📚'), '📚');
});
test('homepage validates its registered host while custom icon permits a public CDN URL', () => {
  assert.equal(validateAppUrl('', 'launch', 'app.test').error, null);
  assert.equal(validateAppUrl('https://app.test/start', 'launch', 'app.test').error, null);
  assert.ok(validateAppUrl('https://other.test/', 'launch', 'app.test').error);
  assert.equal(validateAppUrl('https://cdn.test/image.png', 'icon', 'app.test').error, null);
  for (const value of ['http://app.test/icon', 'https://user:secret@app.test/icon', 'https://app.test:444/icon', 'https://app.test/icon#fragment']) assert.ok(validateAppUrl(value, 'icon').error);
});
test('operation results are structurally checked and terminal counts stay distinct', () => {
  assert.equal(iconOperation(op()).status, 'complete');
  assert.equal(iconOperation(op('complete', [{ client_id: 'app', status: 'running' }])), null);
  assert.equal(iconOperation(op('running', [{ client_id: 'app', status: 'ready' }, { client_id: 'app', status: 'failed' }])), null);
  assert.deepEqual(iconSummary(op('running', [{ status: 'ready' }, { status: 'failed' }, { status: 'superseded' }, { status: 'queued' }])), { total: 4, ready: 1, failed: 1, superseded: 1, pending: 1 });
});
test('lost refresh submission never retries automatically; explicit check reads the same operation identity', async () => {
  const intent = { requestId: id }, keys = []; let first = true;
  const adapters = { submit: async key => { keys.push(key); if (first) { first = false; throw Error('lost response'); } return op(); }, read: async key => { assert.equal(key, id); return op(); } };
  await assert.rejects(observeIconRefresh(intent, adapters)); assert.deepEqual(keys, [id]);
  assert.equal((await observeIconRefresh(intent, adapters)).status, 'complete'); assert.deepEqual(keys, [id]);
});
test('metadata polling observes one operation and stops at a bounded unconfirmed state', async () => {
  let time = 0, reads = 0, submits = 0; const intent = { requestId: id };
  const result = await observeIconRefresh(intent, { now: () => time, maxMs: 3000, wait: async ms => { time += ms; return true; },
    submit: async () => { submits++; return op('pending', [{ client_id: 'app', status: 'queued' }]); },
    read: async key => { assert.equal(key, id); reads++; return op('running', [{ client_id: 'app', status: 'running' }]); } });
  assert.equal(submits, 1); assert.equal(reads, 3); assert.equal(result.status, 'running'); assert.equal(intent.operation.status, 'running');
});
test('operation mismatch is never accepted; an aborted observer starts no further polls', async () => {
  await assert.rejects(observeIconRefresh({ requestId: id }, { submit: async () => ({ ...op(), id: 'wrong' }) }), e => e.code === 'invalid_response');
  const controller = new AbortController(); let reads = 0;
  const result = await observeIconRefresh({ requestId: id }, { signal: controller.signal, submit: async () => op('running', [{ client_id: 'app', status: 'running' }]),
    wait: async () => { controller.abort(); return false; }, read: async () => { reads++; return op(); } });
  assert.equal(reads, 0); assert.equal(result.status, 'running');
});
test('unmount settles and clears a pending polling wait', async t => {
  t.mock.timers.enable({ apis: ['setTimeout'] }); const controller = new AbortController();
  const wait = iconPollWait(1000, controller.signal); controller.abort(); assert.equal(await wait, false);
  t.mock.timers.tick(2000);
});
test('Cloudflare, image, DNS and HTTP causes stay useful without upstream HTML or URLs', () => {
  assert.match(iconFailure({ code: 'cloudflare_challenge', http_status: 403 }).message, /Cloudflare/);
  assert.equal(iconFailure({ code: 'cloudflare_challenge', http_status: 403 }).technical, 'HTTP 403 · Code: cloudflare_challenge');
  assert.match(iconFailure({ code: 'image_invalid' }).message, /image/);
  assert.match(iconFailure({ code: 'dns_failed' }).message, /hostname/);
  assert.doesNotMatch(iconFailure({ code: 'unknown', message: '<script>https://secret.test</script>' }).message, /script|secret/);
});


test('an operation from another client cannot be reused or accepted after polling', async () => {
  await assert.rejects(observeIconRefresh({ requestId: id, clientId: 'different', operation: op() }, { read: async () => op() }), e => e.code === 'invalid_response');
  await assert.rejects(observeIconRefresh({ requestId: id, clientId: 'app', operation: op('running', [{ client_id: 'app', status: 'running' }]) },
    { wait: async () => true, read: async () => op('complete', [{ client_id: 'different', status: 'ready' }]) }), e => e.code === 'invalid_response');
});
