import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';
import ts from 'typescript';
import { ActiveTasks } from '../src/lifecycle.js';

function deferred<T = unknown>() {
  let resolve!: (value: T) => void, reject!: (reason: unknown) => void;
  return { promise: new Promise<T>((yes, no) => { resolve = yes; reject = no; }), resolve, reject };
}
const tick = () => new Promise<void>(resolve => setImmediate(resolve));
function fixture() {
  const timers = new Map<number, { fn: () => void; ms: number }>(), logs: unknown[][] = [];
  let timer = 0;
  const exports: Record<string, any> = {};
  const source = readFileSync(new URL('../src/mailReservationCleanup.ts', import.meta.url), 'utf8');
  vm.runInNewContext(ts.transpileModule(source, { compilerOptions: { target: ts.ScriptTarget.ES2022,
    module: ts.ModuleKind.CommonJS, esModuleInterop: true } }).outputText,
  { exports, require(name: string) { assert.equal(name, './lifecycle.js'); return { ActiveTasks }; },
    setTimeout(fn: () => void, ms: number) { const id = ++timer; timers.set(id, { fn, ms }); return id; },
    clearTimeout(id: number) { timers.delete(id); }, console: { warn: (...args: unknown[]) => logs.push(args) } },
  { filename: 'mailReservationCleanup.ts', timeout: 2000 });
  return { ...exports, timers, logs,
    fire() { const current = [...timers.values()]; timers.clear(); current.forEach(value => value.fn()); } } as any;
}

for (const outcome of ['committed', 'unknown']) test(outcome + ' never compensates an observed or late admission', async () => {
  const h = fixture(), connection = {}, late = deferred<number>(); let refunds = 0;
  h.beginMailReservationScope(connection);
  await h.watchMailReservation(connection, Promise.resolve(1), () => async () => { refunds++; });
  h.watchMailReservation(connection, late.promise, () => async () => { refunds++; });
  await h.finishMailReservationScope(connection, outcome);
  late.resolve(1); await h.settleMailReservationCleanup();
  assert.equal(refunds, 0);
  await h.finishMailReservationScope(connection, 'rolled_back'); assert.equal(refunds, 0);
});

test('confirmed rollback compensates exactly its observed admissions once', async () => {
  const h = fixture(), connection = {}; const returned: number[] = [];
  h.beginMailReservationScope(connection);
  await h.watchMailReservation(connection, Promise.resolve({ ok: true, value: 1 }), (r: any) => r.ok ? async () => { returned.push(r.value); } : null);
  await h.watchMailReservation(connection, Promise.resolve({ ok: false }), () => null);
  await h.finishMailReservationScope(connection, 'rolled_back'); await h.settleMailReservationCleanup();
  assert.deepEqual(returned, [1]);
  await h.finishMailReservationScope(connection, 'rolled_back'); assert.deepEqual(returned, [1]);
});

test('a caller timeout leaves the real pending promise tracked through late rollback compensation', async () => {
  const h = fixture(), connection = {}, pending = deferred<number>(); let refunded = 0, settled = false;
  h.beginMailReservationScope(connection);
  assert.equal(h.watchMailReservation(connection, pending.promise, () => async () => { refunded++; }), pending.promise);
  await h.finishMailReservationScope(connection, 'rolled_back');
  const draining = h.settleMailReservationCleanup().then(() => { settled = true; });
  await tick(); assert.equal(settled, false); assert.equal(refunded, 0);
  pending.resolve(1); await draining;
  assert.equal(refunded, 1); assert.equal(settled, true);
});

test('a reused connection cannot reassign late compensation to its newer scope', async () => {
  const h = fixture(), connection = {}, old = deferred<number>(); const refunds: string[] = [];
  h.beginMailReservationScope(connection);
  h.watchMailReservation(connection, old.promise, () => async () => { refunds.push('old'); });
  const ending = h.finishMailReservationScope(connection, 'rolled_back');
  // Matches detach-before-release: a pool waiter may reuse this object now.
  h.beginMailReservationScope(connection);
  await h.watchMailReservation(connection, Promise.resolve(2), () => async () => { refunds.push('new'); });
  await h.finishMailReservationScope(connection, 'committed'); await ending;
  old.resolve(1); await h.settleMailReservationCleanup();
  assert.deepEqual(refunds, ['old']);
});

test('bounded finish detaches synchronously and cleanup runs after the caller releases SQL', async () => {
  const h = fixture(), connection = {}, blocked = deferred<void>(); let released = false, invoked = false, drained = false;
  h.beginMailReservationScope(connection);
  await h.watchMailReservation(connection, Promise.resolve(1), () => async () => {
    assert.equal(released, true); invoked = true; await blocked.promise;
  });
  const finishing = h.finishMailReservationScope(connection, 'rolled_back');
  released = true; await tick(); assert.equal(invoked, true);
  assert.equal([...h.timers.values()][0].ms, 3000);
  h.fire(); await finishing;
  const drain = h.settleMailReservationCleanup().then(() => { drained = true; });
  await tick(); assert.equal(drained, false);
  blocked.resolve(); await drain; assert.equal(drained, true);
});

test('failed reservations and failed compensation never become extra refunds or leak diagnostics', async () => {
  const h = fixture(), connection = {}, rejected = deferred<number>(); let refunds = 0;
  h.beginMailReservationScope(connection);
  const watched = h.watchMailReservation(connection, rejected.promise, () => async () => { refunds++; });
  rejected.reject(new Error('synthetic admission failure')); await assert.rejects(watched);
  await h.watchMailReservation(connection, Promise.resolve(1), () => async () => { throw Error('private recipient and receipt contents'); });
  await h.finishMailReservationScope(connection, 'rolled_back'); await h.settleMailReservationCleanup();
  assert.equal(refunds, 0); assert.deepEqual(h.logs, [['mail_reservation_cleanup_unavailable']]);
});

test('unscoped callers are not retrospectively assigned ownership', async () => {
  const h = fixture(), connection = {}, pending = deferred<number>(); let refunds = 0;
  const watched = h.watchMailReservation(connection, pending.promise, () => async () => { refunds++; });
  h.beginMailReservationScope(connection); await h.finishMailReservationScope(connection, 'rolled_back');
  pending.resolve(1); await watched; await h.settleMailReservationCleanup(); assert.equal(refunds, 0);
});

test('actual email-change response builder never exposes the private receipt or authentication token', async () => {
  const file = readFileSync(new URL('../src/routes/emailChangeRoutes.ts', import.meta.url), 'utf8');
  const tree = ts.createSourceFile('emailChangeRoutes.ts', file, ts.ScriptTarget.ES2022, true);
  const fn = tree.statements.find(node => ts.isFunctionDeclaration(node) && node.name?.text === 'sendChangeEmail');
  assert.ok(fn);
  const source = fn!.getText(tree) + '\nexports.sendChangeEmail=sendChangeEmail;';
  const op = { newEmail: 'member@example.invalid', kind: 'change', token: 'synthetic-private-token',
    expiresAt: '2030-01-01T00:00:00Z', requestId: 'request', revision: '2', resendBackoff: 60,
    sendReceipt: { windowId: 'synthetic-private-window', reservationId: 'synthetic-private-reservation' } };
  for (const result of [{ ok: true }, { ok: false, reason: 'rejected' }, { ok: false, reason: 'unknown' }]) {
    const exports: Record<string, any> = {}; let releases = 0;
    vm.runInNewContext(ts.transpileModule(source, { compilerOptions: { target: ts.ScriptTarget.ES2022,
      module: ts.ModuleKind.CommonJS } }).outputText, { exports, siteName: async () => 'Fixture',
      portalUrl: async () => 'https://account.example.invalid', renderEmailVerifyEmail: () => ({ text: 'Synthetic message' }),
      sendEmail: async () => result, isDefiniteMailFailure: (value: any) => value.reason === 'rejected',
      releaseRegistrationSend: async (_email: string, receipt: unknown) => { assert.equal(receipt, op.sendReceipt); releases++; return { retryAfter: 60 }; } });
    const res: any = { code: 200, body: null, headers: {}, status(code: number) { this.code = code; return this; },
      json(body: unknown) { this.body = body; return this; }, setHeader(key: string, value: unknown) { this.headers[key] = value; } };
    await exports.sendChangeEmail(res, op);
    const serialized = JSON.stringify(res.body);
    assert.ok(!/receipt|windowId|reservationId|synthetic-private/.test(serialized));
    assert.equal(releases, result.ok || result.reason === 'unknown' ? 0 : 1);
  }
});
