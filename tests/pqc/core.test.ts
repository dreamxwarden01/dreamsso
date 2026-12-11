import assert from 'node:assert/strict';
import test from 'node:test';
import { calculateJwkThumbprint, CompactSign } from 'jose';
import { canonicalDigest, canonicalJson } from '../../src/pqc/canonical.js';
import { publicKeyForRole, publicKeyThumbprint } from '../../src/pqc/publicKey.js';
import { ChallengeBook } from '../../src/pqc/challenge.js';
import { requireFreshDirectory, wallProgressDiverged } from '../../src/pqc/clock.js';
import { signDirectoryReply, verifyDirectoryReply } from '../../src/pqc/directory.js';
import { advancePublisherFloor, advanceReceiverFloor, persistReceiverFloor, raisePeerFloor,
  publisherReconciliation, signaturePermission } from '../../src/pqc/policy.js';
import { DIRECTORY_CHALLENGE_TYPE, directoryDigest, validateDirectorySnapshot } from '../../src/pqc/schema.js';
import { FixtureClock, MemoryFloors, material, snapshot, verifiedFixture } from './fixtures.js';

const keys = await material();

test('AKP65/87 public roles and RFC9964 thumbprints match the installed JOSE implementation', async () => {
  for (const [role, key] of [['directory', keys.directoryPublic], ['operational', keys.operationalPublic]] as const) {
    assert.deepEqual(publicKeyForRole(key, role), key);
    assert.equal(publicKeyThumbprint({ kty: key.kty, alg: key.alg, pub: key.pub }), await calculateJwkThumbprint(key));
    assert.equal(Buffer.from(key.pub, 'base64url').length, role === 'directory' ? 2592 : 1952);
  }
  assert.throws(() => publicKeyForRole(keys.operationalPublic, 'directory'));
  for (const field of ['priv', 'd', 'seed', 'unknown']) assert.throws(() => publicKeyForRole({ ...keys.directoryPublic, [field]: 'never-export' }, 'directory'));
  assert.throws(() => publicKeyForRole({ ...keys.directoryPublic, kid: 'alias' }, 'directory'));
  assert.throws(() => publicKeyForRole({ ...keys.directoryPublic, pub: keys.directoryPublic.pub + '=' }, 'directory'));
});

test('canonical data rejects ambiguous non-JSON values without invoking accessors', () => {
  assert.equal(canonicalJson({ z: 1, a: ['🙂', true] }), '{"a":["🙂",true],"z":1}');
  for (const value of [-0, 1.5, NaN, undefined, '\u0000', '\ud800', new Date(), [, 1]]) assert.throws(() => canonicalJson(value));
  const cycle: any = {}; cycle.self = cycle; assert.throws(() => canonicalJson(cycle));
  let invoked = false; const getter = Object.defineProperty({}, 'a', { enumerable: true, get() { invoked = true; return 1; } });
  assert.throws(() => canonicalJson(getter)); assert.equal(invoked, false);
  assert.throws(() => canonicalJson({ a: 'long' }, { maxBytes: 3 }));
});

test('directory state has explicit bounded keys, peers and tombstones', () => {
  const value = snapshot(keys);
  assert.equal(directoryDigest(value), canonicalDigest(validateDirectorySnapshot(value)));
  assert.throws(() => validateDirectorySnapshot({ ...value, keys: [...value.keys, ...value.keys] }));
  assert.throws(() => validateDirectorySnapshot({ ...value, revokedKids: [keys.operationalPublic.kid] }));
  const peers = Object.fromEntries(Array.from({ length: 9 }, (_, i) => ['peer-' + i, { policy: 'legacy' }]));
  assert.throws(() => validateDirectorySnapshot({ ...value, peers }));
  assert.throws(() => validateDirectorySnapshot({ ...value, policyEpoch: '1' }));
});

test('fresh directory proof is single-use and cache age starts at send, not receive', async () => {
  const fixture = await verifiedFixture(keys);
  assert.equal(fixture.verified.lease.expiresAtMonotonicMs, fixture.context.pending.sentAtMonotonicMs + 600_000);
  await assert.rejects(verifyDirectoryReply(fixture.token, fixture.context));
  fixture.clock.advance(600_000);
  assert.throws(() => requireFreshDirectory(fixture.verified.lease, fixture.clock.read()));
});

test('wrong issuer, requester, nonce, anchor epoch and directory type cannot establish trust', async () => {
  const value = snapshot(keys), clock = new FixtureClock();
  const book = new ChallengeBook(); const pending = book.issue(value.issuer, 'account', clock.read());
  const signer = { issuer: value.issuer, anchorEpoch: '1', publicKey: keys.directoryPublic, key: keys.directory.privateKey, serving: { build: 'fixture-build', instance: 'fixture-instance' } };
  const valid = await signDirectoryReply(value, pending.request, signer, advancePublisherFloor(null, value), Math.floor(clock.value.wallTimeMs / 1000));
  const payload = JSON.parse(Buffer.from(valid.split('.')[1], 'base64url').toString());
  const context = { anchor: { issuer: value.issuer, epoch: '1', publicKey: keys.directoryPublic }, pending, challenges: book, clock };
  for (const patch of [{ iss: 'other-issuer' }, { aud: 'other-peer' }, { nonce: 'a'.repeat(43) }, { anchor_epoch: '2' }]) {
    const token = await new CompactSign(Buffer.from(canonicalJson({ ...payload, ...patch })))
      .setProtectedHeader({ alg: 'ML-DSA-87', kid: keys.directoryPublic.kid, typ: DIRECTORY_CHALLENGE_TYPE }).sign(keys.directory.privateKey);
    await assert.rejects(verifyDirectoryReply(token, context));
  }
  const wrongType = await new CompactSign(Buffer.from(canonicalJson(payload)))
    .setProtectedHeader({ alg: 'ML-DSA-87', kid: keys.directoryPublic.kid, typ: 'events-v2+jwt' }).sign(keys.directory.privateKey);
  await assert.rejects(verifyDirectoryReply(wrongType, context));
  assert.equal((await verifyDirectoryReply(valid, context)).snapshot.issuer, value.issuer);
});

test('30-second outstanding bound, changed boot and one-per-five-second rechallenge are enforced', async () => {
  const fixture = await verifiedFixture(keys);
  assert.throws(() => fixture.book.issue(fixture.verified.snapshot.issuer, 'account', fixture.clock.read()));
  fixture.clock.advance(5000);
  const pending = fixture.book.issue(fixture.verified.snapshot.issuer, 'account', fixture.clock.read());
  const token = await signDirectoryReply(fixture.verified.snapshot, pending.request, fixture.signer,
    advancePublisherFloor(null, fixture.verified.snapshot), Math.floor(fixture.clock.value.wallTimeMs / 1000));
  fixture.clock.advance(30_001);
  await assert.rejects(verifyDirectoryReply(token, { ...fixture.context, pending }));
  fixture.clock.value.bootId = 'new-boot';
  assert.throws(() => requireFreshDirectory(fixture.verified.lease, fixture.clock.read()));
});

test('no live cache can be restored from JSON, and unsigned directory objects are not capabilities', async () => {
  const fixture = await verifiedFixture(keys); const store = new MemoryFloors();
  await assert.rejects(persistReceiverFloor(JSON.parse(JSON.stringify(fixture.verified)), store, fixture.clock));
  assert.equal(store.writes, 0);
  assert.throws(() => { fixture.verified.snapshot.peers.account.policy = 'legacy'; });
});

test('receivers persist before use; failed durable write cannot grant verification', async () => {
  const fixture = await verifiedFixture(keys), store = new MemoryFloors();
  const context = { peer: 'account', purpose: 'event-envelope', operation: 'verify', channel: 'backchannel-v2', algorithm: 'ML-DSA-65', kid: keys.operationalPublic.kid } as const;
  await assert.rejects(signaturePermission(fixture.verified, store, context, fixture.clock));
  store.failWrites = true;
  await assert.rejects(persistReceiverFloor(fixture.verified, store, fixture.clock));
  assert.equal(store.floor, null);
  store.failWrites = false;
  await persistReceiverFloor(fixture.verified, store, fixture.clock);
  assert.equal((await signaturePermission(fixture.verified, store, context, fixture.clock)).algorithm, 'ML-DSA-65');
});

test('local policy ratchet defeats published lowering and forbids Ed/protocol1 after pq_only', async () => {
  const fixture = await verifiedFixture(keys), store = new MemoryFloors();
  await persistReceiverFloor(fixture.verified, store, fixture.clock);
  await assert.rejects(signaturePermission(fixture.verified, store, { peer: 'account', purpose: 'event-envelope',
    operation: 'verify', channel: 'backchannel-v1', algorithm: 'ML-DSA-65', kid: keys.operationalPublic.kid }, fixture.clock));
  store.floor = raisePeerFloor(store.floor!, 'account', 'pq_only');
  assert.throws(() => raisePeerFloor(store.floor!, 'account', 'both'));
  const verify = { peer: 'account', purpose: 'event-envelope', operation: 'verify', channel: 'backchannel-v2', algorithm: 'EdDSA' } as const;
  await assert.rejects(signaturePermission(fixture.verified, store, verify, fixture.clock));
  await assert.rejects(signaturePermission(fixture.verified, store, { ...verify, algorithm: 'ML-DSA-65', kid: keys.operationalPublic.kid, channel: 'backchannel-v1' }, fixture.clock));
  assert.equal(advanceReceiverFloor(store.floor, fixture.verified.snapshot).peers.account.policy, 'pq_only');
});

test('revoke-all directory remains verifiable and durable, while every business algorithm fails closed', async () => {
  const value = snapshot(keys); value.keys = []; value.revokedKids = [keys.operationalPublic.kid];
  const fixture = await verifiedFixture(keys, value), store = new MemoryFloors();
  await persistReceiverFloor(fixture.verified, store, fixture.clock);
  assert.deepEqual(store.floor?.revokedKids, [keys.operationalPublic.kid]);
  for (const algorithm of ['EdDSA', 'ML-DSA-65'] as const) for (const operation of ['sign', 'verify'] as const) {
    await assert.rejects(signaturePermission(fixture.verified, store,
      { peer: 'account', purpose: 'event-envelope', operation, channel: 'backchannel-v2', algorithm, kid: keys.operationalPublic.kid }, fixture.clock));
  }
});

test('self nonce uses real directory signatures and creates no extra peer or readiness permission', async () => {
  const value = snapshot(keys);
  const fixture = await verifiedFixture(keys, value, new FixtureClock(), value.issuer);
  assert.equal(fixture.verified.snapshot.peers[value.issuer], undefined);
  const store = new MemoryFloors(); await persistReceiverFloor(fixture.verified, store, fixture.clock);
  await assert.rejects(signaturePermission(fixture.verified, store, { peer: value.issuer, purpose: 'event-envelope', operation: 'verify',
    channel: 'backchannel-v2', algorithm: 'ML-DSA-65', kid: keys.operationalPublic.kid }, fixture.clock));
});

test('staged and retiring keys never issue business, and wrong purposes are rejected', async () => {
  for (const state of ['staged', 'retiring'] as const) {
    const value = snapshot(keys); value.keys[0].state = state;
    const fixture = await verifiedFixture(keys, value), store = new MemoryFloors();
    await persistReceiverFloor(fixture.verified, store, fixture.clock);
    const context = { peer: 'account', purpose: 'event-envelope', operation: 'sign', channel: 'backchannel-v2', algorithm: 'ML-DSA-65', kid: keys.operationalPublic.kid } as const;
    await assert.rejects(signaturePermission(fixture.verified, store, context, fixture.clock));
    if (state === 'staged') assert.equal((await signaturePermission(fixture.verified, store, { ...context, purpose: 'key-readiness', channel: 'readiness' }, fixture.clock)).key?.state, 'staged');
  }
  const fixture = await verifiedFixture(keys), store = new MemoryFloors(); await persistReceiverFloor(fixture.verified, store, fixture.clock);
  await assert.rejects(signaturePermission(fixture.verified, store, { peer: 'account', purpose: 'client-assertion', operation: 'verify', channel: 'oidc', algorithm: 'ML-DSA-65', kid: keys.operationalPublic.kid }, fixture.clock));
});

test('same revision different digest, revision rollback and policy downgrade fail at publisher', () => {
  const value = snapshot(keys), floor = advancePublisherFloor(null, value);
  const changed = structuredClone(value); changed.keys[0].state = 'retiring';
  assert.throws(() => advanceReceiverFloor(floor, changed));
  const next = structuredClone(value); next.revision = '2'; next.peers.account.policy = 'pq_only';
  const high = advancePublisherFloor(floor, next);
  assert.throws(() => advanceReceiverFloor(high, value));
  const lower = structuredClone(next); lower.revision = '3'; lower.peers.account.policy = 'both';
  assert.throws(() => advancePublisherFloor(high, lower));
  assert.equal(advanceReceiverFloor(high, lower).peers.account.policy, 'pq_only');
  assert.equal(publisherReconciliation(value, null), 'advance_floor');
  assert.equal(publisherReconciliation(value, floor), 'serve');
});

test('persisted tombstones cannot be removed or reintroduced as an operational key', async () => {
  const other = await material();
  const first = snapshot(keys), floor = advancePublisherFloor(null, first);
  const revoked = snapshot(other); revoked.revision = '2'; revoked.revokedKids = [keys.operationalPublic.kid];
  const next = advancePublisherFloor(floor, revoked);
  const resurrected = snapshot(keys); resurrected.revision = '3';
  assert.throws(() => advanceReceiverFloor(next, resurrected));
  const removed = structuredClone(revoked); removed.revision = '3'; removed.revokedKids = [];
  assert.throws(() => advancePublisherFloor(next, removed));
});

test('directory liveness can be ingested during bad UTC, but business admission fails', async () => {
  const clock = new FixtureClock(); clock.value.wallTimeMs = 0; clock.value.wallTimeTrusted = false;
  const fixture = await verifiedFixture(keys, snapshot(keys), clock), store = new MemoryFloors();
  await persistReceiverFloor(fixture.verified, store, clock);
  await assert.rejects(signaturePermission(fixture.verified, store, { peer: 'account', purpose: 'event-envelope', operation: 'verify', channel: 'backchannel-v2', algorithm: 'ML-DSA-65', kid: keys.operationalPublic.kid }, clock));
  const before = clock.read(); clock.value.wallTimeMs += 60_000;
  assert.equal(wallProgressDiverged(before, clock.read()), true);
});

test('directory codec refuses signing without its matching publisher floor', async () => {
  const fixture = await verifiedFixture(keys);
  const pending = new ChallengeBook().issue(fixture.verified.snapshot.issuer, 'account', fixture.clock.read());
  await assert.rejects(signDirectoryReply(fixture.verified.snapshot, pending.request, fixture.signer, null as any, 0));
  const wrong = advancePublisherFloor(null, fixture.verified.snapshot); wrong.contentDigest = '0'.repeat(64);
  await assert.rejects(signDirectoryReply(fixture.verified.snapshot, pending.request, fixture.signer, wrong, 0));
});

test('serving metadata is authenticated but does not change stable directory revision/digest', async () => {
  const value = snapshot(keys), clock = new FixtureClock();
  const first = await verifiedFixture(keys, value, clock, 'account', { build: 'build-a', instance: 'instance-a' });
  const second = await verifiedFixture(keys, value, clock, 'account', { build: 'build-b', instance: 'instance-b' });
  assert.equal(first.verified.contentDigest, second.verified.contentDigest);
  assert.equal(first.verified.snapshot.revision, second.verified.snapshot.revision);
  assert.deepEqual(second.verified.serving, { build: 'build-b', instance: 'instance-b' });
  assert.throws(() => { second.verified.serving.instance = 'unverified'; });
});
