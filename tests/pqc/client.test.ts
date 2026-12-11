import assert from 'node:assert/strict';
import test from 'node:test';
import { DirectoryClient, DirectoryUnavailable, type DirectoryClientOptions } from '../../src/pqc/client.js';
import { signDirectoryReply } from '../../src/pqc/directory.js';
import { advancePublisherFloor, raisePeerFloor } from '../../src/pqc/policy.js';
import { MAX_DIRECTORY_TOKEN_BYTES } from '../../src/pqc/schema.js';
import { FixtureClock, MemoryFloors, material, snapshot } from './fixtures.js';

const keys = await material();

function serverFixture() {
  const clock = new FixtureClock(), floors = new MemoryFloors();
  let value = snapshot(keys), calls = 0, lastToken = '';
  let mode: 'ok' | 'fail' | 'redirect' | 'challenge' | 'html' | 'oversized' | 'replay' = 'ok';
  let confirmFails = false;
  const stages: string[] = [];
  const config = { issuer: value.issuer, anchor: { issuer: value.issuer, epoch: '1', publicKey: keys.directoryPublic },
    challengeUrl: 'https://issuer.example/pq-directory/v1/challenge' };
  const transport: DirectoryClientOptions['transport'] = async (url, init) => {
    calls++;
    assert.equal(url, config.challengeUrl); assert.equal(init.method, 'POST'); assert.equal(init.redirect, 'manual');
    assert.equal(init.credentials, 'omit');
    assert.deepEqual(Object.keys(init.headers!), ['content-type', 'accept']);
    const request = JSON.parse(init.body as string);
    assert.equal(request.requester, 'account'); assert.equal(request.issuer, config.issuer);
    assert(Buffer.byteLength(init.body as string) <= 1024);
    if (mode === 'fail') throw Error('Synthetic transport failure');
    if (mode === 'redirect') return new Response('', { status: 302, headers: { location: 'https://other.example/' } });
    if (mode === 'challenge') return new Response('<html>challenge</html>', { status: 403, headers: { 'cf-mitigated': 'challenge' } });
    if (mode === 'html') return new Response('<html>fixture</html>', { status: 200, headers: { 'content-type': 'text/html' } });
    if (mode === 'oversized') return new Response('x'.repeat(MAX_DIRECTORY_TOKEN_BYTES + 1), { headers: { 'content-type': 'application/jose' } });
    if (mode === 'replay') return new Response(lastToken, { headers: { 'content-type': 'application/jose' } });
    clock.advance(10);
    lastToken = await signDirectoryReply(value, request, { issuer: value.issuer, anchorEpoch: '1',
      publicKey: keys.directoryPublic, key: keys.directory.privateKey, serving: { build: 'fixture-build', instance: 'fixture-instance' } }, advancePublisherFloor(null, value), Math.floor(clock.value.wallTimeMs / 1000));
    return new Response(lastToken, { status: 200, headers: { 'content-type': 'application/jose' } });
  };
  const options: DirectoryClientOptions = { requester: 'account', issuers: [config], transport, floors, clock,
    async confirmClock() {
      assert(floors.floor, 'floor persisted before clock confirmation');
      stages.push('clock');
      if (confirmFails) throw Error('Synthetic clock store failure');
      return clock.value.wallTimeTrusted ? 'confirmed' : 'uncertain';
    } };
  return { options, clock, floors, stages, config, get calls() { return calls; },
    get snapshot() { return value; }, set snapshot(next) { value = next; }, set mode(next: typeof mode) { mode = next; },
    set confirmFails(next: boolean) { confirmFails = next; } };
}

test('directory client is cold at startup, singleflights requests and persists before clock/cache', async () => {
  const f = serverFixture(), client = new DirectoryClient(f.options);
  assert.equal(f.calls, 0);
  const values = await Promise.all([client.getVerified(f.config.issuer), client.getVerified(f.config.issuer), client.refresh(f.config.issuer)]);
  assert.equal(f.calls, 1); assert.equal(f.floors.writes, 1); assert.equal(f.stages.length, 1);
  assert(values.every(value => value === values[0]));
  assert.equal(await client.getVerified(f.config.issuer), values[0]); assert.equal(f.calls, 1);
  await client.close(); await assert.rejects(client.getVerified(f.config.issuer), DirectoryUnavailable);
});

test('failed refresh can use only the original still-current hard lease; never extend it or fall back after600s', async () => {
  const f = serverFixture(), client = new DirectoryClient(f.options);
  const first = await client.getVerified(f.config.issuer); f.mode = 'fail'; f.clock.advance(120_000);
  assert.equal(await client.getVerified(f.config.issuer), first); assert.equal(f.calls, 2);
  assert.equal(first.lease.expiresAtMonotonicMs, 601_000);
  f.clock.advance(480_001);
  await assert.rejects(client.getVerified(f.config.issuer), DirectoryUnavailable);
  assert.equal(f.floors.floor?.revision, '1');
  await client.close();
});

test('new process nonce defeats replay; redirects/challenges/HTML/oversize never persist trust', async () => {
  for (const mode of ['redirect', 'challenge', 'html', 'oversized'] as const) {
    const f = serverFixture(); f.mode = mode;
    const client = new DirectoryClient(f.options);
    await assert.rejects(client.getVerified(f.config.issuer), DirectoryUnavailable);
    assert.equal(f.floors.writes, 0); await client.close();
  }
  const f = serverFixture(), first = new DirectoryClient(f.options);
  await first.getVerified(f.config.issuer); await first.close();
  f.mode = 'replay'; const cold = new DirectoryClient(f.options);
  await assert.rejects(cold.getVerified(f.config.issuer), DirectoryUnavailable);
  assert.equal(f.floors.writes, 1); await cold.close();
});

test('URLs come only from exact configuration; unknown issuer and unsafe URL never fetch', async () => {
  const f = serverFixture(), client = new DirectoryClient(f.options);
  assert.throws(() => new DirectoryClient({ ...f.options, selfTransport: 'in-process' }));
  await assert.rejects(client.getVerified('https://untrusted.example/jku'), DirectoryUnavailable);
  assert.equal(f.calls, 0);
  for (const challengeUrl of ['http://issuer.example/pq-directory/v1/challenge', 'https://name:secret@issuer.example/pq-directory/v1/challenge',
    'https://issuer.example/wrong', 'https://issuer.example/pq-directory/v1/challenge?key=untrusted']) {
    assert.throws(() => new DirectoryClient({ ...f.options, issuers: [{ ...f.config, challengeUrl }] }));
  }
  await client.close();
});

test('transport timer expiry after verified durable ingestion does not discard completed trust work', async () => {
  const f = serverFixture(), timedOut = new AbortController();
  const original = Object.getOwnPropertyDescriptor(AbortSignal, 'timeout')!;
  Object.defineProperty(AbortSignal, 'timeout', { configurable: true, value: () => timedOut.signal });
  const client = new DirectoryClient({ ...f.options, confirmClock: async () => {
    assert.ok(f.floors.floor); timedOut.abort(new Error('Synthetic transport timeout after ingestion'));
  } });
  try { const result = await client.getVerified(f.config.issuer); assert.equal(result.snapshot.revision, '1'); }
  finally { Object.defineProperty(AbortSignal, 'timeout', original); await client.close(); }
});

test('fresh readiness directory waits only the remaining remote cooldown and is cancellable on close', async () => {
  const f = serverFixture(); const waits: number[] = [];
  const client = new DirectoryClient({ ...f.options, wait: async (delay, signal) => {
    assert.equal(signal.aborted, false); waits.push(delay); f.clock.advance(delay);
  } });
  const old = await client.getVerified(f.config.issuer), after = f.clock.read();
  const fresh = await client.refreshAfter(f.config.issuer, { bootId: after.bootId, monotonicMs: after.monotonicMs });
  assert.deepEqual(waits, [4_990]); assert.ok(fresh.lease.sentAtMonotonicMs >= after.monotonicMs);
  assert.notEqual(fresh, old); await client.close();
  const other = serverFixture(); let entered!: () => void;
  const waiting = new Promise<void>(resolve => { entered = resolve; });
  const closing = new DirectoryClient({ ...other.options, wait: async (_delay, signal) => new Promise((_resolve, reject) => {
    signal.addEventListener('abort', () => reject(new Error('Fixture cancelled')), { once: true }); entered();
  }) });
  await closing.getVerified(other.config.issuer);
  const attempt = closing.refreshAfter(other.config.issuer, { bootId: other.clock.value.bootId, monotonicMs: other.clock.value.monotonicMs });
  const rejected = assert.rejects(attempt); await waiting; await closing.close(); await rejected;
});

test('unknown kid refresh is bounded; post-policy checks observe the latest durable pq_only floor', async () => {
  const f = serverFixture(), client = new DirectoryClient(f.options);
  await client.getVerified(f.config.issuer); const next = await material();
  f.snapshot = { ...f.snapshot, revision: '2', keys: [{ publicKey: next.operationalPublic, state: 'active', purposes: ['event-envelope', 'key-readiness'] }] };
  f.clock.advance(5000);
  const request = { issuer: f.config.issuer, peer: 'account', purpose: 'event-envelope', operation: 'verify',
    channel: 'backchannel-v2', algorithm: 'ML-DSA-65', kid: next.operationalPublic.kid } as const;
  assert.equal((await client.permission(request)).key?.publicKey.kid, next.operationalPublic.kid);
  assert.equal(f.calls, 2);
  await assert.rejects(client.permission({ ...request, kid: keys.operationalPublic.kid }), DirectoryUnavailable);
  assert.equal(f.calls, 2);
  f.floors.floor = raisePeerFloor(f.floors.floor!, 'account', 'pq_only');
  await assert.rejects(client.permission({ ...request, algorithm: 'EdDSA' }));
  assert.equal(f.calls, 2);
  await client.close();
});

test('a newly persisted floor prevents fallback to old cache even if later clock persistence fails', async () => {
  const f = serverFixture(), client = new DirectoryClient(f.options);
  await client.getVerified(f.config.issuer);
  f.snapshot = { ...f.snapshot, revision: '2', peers: { account: { policy: 'pq_only' } } };
  f.confirmFails = true; f.clock.advance(120_000);
  await assert.rejects(client.getVerified(f.config.issuer), DirectoryUnavailable);
  assert.equal(f.floors.floor?.revision, '2'); assert.equal(f.floors.floor?.peers.account.policy, 'pq_only');
  await client.close();
});

test('uncertain time still ingests safe ratchets but cannot authorize business', async () => {
  const f = serverFixture(); f.clock.value.wallTimeTrusted = false;
  const client = new DirectoryClient(f.options);
  const value = await client.getVerified(f.config.issuer);
  assert.equal(value.snapshot.revision, '1'); assert.equal(f.floors.floor?.revision, '1');
  await assert.rejects(client.permission({ issuer: f.config.issuer, peer: 'account', purpose: 'event-envelope',
    operation: 'verify', channel: 'backchannel-v2', algorithm: 'ML-DSA-65', kid: keys.operationalPublic.kid }), DirectoryUnavailable);
  assert.equal(f.calls, 1); await client.close();
});

test('clock recovery re-confirms within the5s cadence even while the directory cache is younger than120s', async () => {
  const f = serverFixture(); f.clock.value.wallTimeTrusted = false;
  let osRecovered = false;
  f.options.confirmClock = async () => {
    assert(f.floors.floor);
    if (osRecovered) f.clock.value.wallTimeTrusted = true;
    return osRecovered ? 'confirmed' : 'uncertain';
  };
  const client = new DirectoryClient(f.options);
  await client.getVerified(f.config.issuer);
  const request = { issuer: f.config.issuer, peer: 'account', purpose: 'event-envelope', operation: 'verify',
    channel: 'backchannel-v2', algorithm: 'ML-DSA-65', kid: keys.operationalPublic.kid } as const;
  await assert.rejects(client.permission(request), (error: unknown) => error instanceof DirectoryUnavailable && error.reason === 'time_uncertain');
  assert.equal(f.calls, 1);
  osRecovered = true; f.clock.advance(5000);
  assert.equal((await client.permission(request)).algorithm, 'ML-DSA-65');
  assert.equal(f.calls, 2); await client.close();
});

test('ClockGuard non-PQC time_uncertain errors are consistently retryable, never algorithm fallback', async () => {
  const f = serverFixture();
  f.clock.assertBusinessTime = () => { throw Object.assign(new Error('synthetic clock error'), { code: 'time_uncertain' }); };
  const client = new DirectoryClient(f.options); await client.getVerified(f.config.issuer);
  await assert.rejects(client.permission({ issuer: f.config.issuer, peer: 'account', purpose: 'event-envelope', operation: 'verify',
    channel: 'backchannel-v2', algorithm: 'ML-DSA-65', kid: keys.operationalPublic.kid }),
  (error: unknown) => error instanceof DirectoryUnavailable && error.reason === 'time_uncertain');
  assert.equal(f.calls, 1); await client.close();
});
