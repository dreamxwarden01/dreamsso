import assert from 'node:assert/strict';
import test from 'node:test';
import { CompactSign } from 'jose';
import { canonicalJson } from '../../src/pqc/canonical.js';
import { ChallengeBook } from '../../src/pqc/challenge.js';
import { advancePublisherFloor, issuanceReady, persistReceiverFloor } from '../../src/pqc/policy.js';
import { READINESS_REPLY_TYPE, READINESS_REQUEST_TYPE, beginReadiness, signReadinessReply,
  verifyReadinessReply, verifyReadinessRequest, requireVerifiedReadinessProof, requireFreshVerifiedReadinessProof } from '../../src/pqc/readiness.js';
import type { DirectorySnapshot } from '../../src/pqc/types.js';
import { FixtureClock, MemoryFloors, material, snapshot, verifiedFixture } from './fixtures.js';

const issuerKeys = await material(), responderKeys = await material();
const requesterInstance = { build: 'issuer-build-1', instance: 'issuer-instance-1' };
const responderInstance = { build: 'rp-build-1', instance: 'rp-instance-1' };

async function setup() {
  const clock = new FixtureClock();
  const issuer = snapshot(issuerKeys); issuer.keys[0].state = 'staged'; issuer.peers.account.policy = 'legacy';
  const responder: DirectorySnapshot = { ...snapshot(responderKeys), issuer: 'account',
    peers: { [issuer.issuer]: { policy: 'legacy' } } };
  const issuerDirectory = (await verifiedFixture(issuerKeys, issuer, clock, responder.issuer, requesterInstance)).verified;
  const responderDirectory = (await verifiedFixture(responderKeys, responder, clock, issuer.issuer, responderInstance)).verified;
  const issuerFloors = new MemoryFloors(), responderFloors = new MemoryFloors();
  await persistReceiverFloor(issuerDirectory, issuerFloors, clock);
  await persistReceiverFloor(responderDirectory, responderFloors, clock);
  const signer = { issuer: issuer.issuer, publicKey: issuerKeys.operationalPublic, key: issuerKeys.operational.privateKey };
  const replySigner = { issuer: responder.issuer, publicKey: responderKeys.operationalPublic, key: responderKeys.operational.privateKey };
  const book = new ChallengeBook();
  const pending = await beginReadiness(issuer, advancePublisherFloor(null, issuer), signer, responder.issuer,
    'staged', requesterInstance, book, clock);
  const requestContext = { directory: issuerDirectory, floors: issuerFloors, clock,
    expectedIssuer: issuer.issuer, expectedAudience: responder.issuer, expectedRequester: requesterInstance };
  const request = await verifyReadinessRequest(pending.requestToken, requestContext);
  const reply = await signReadinessReply(request, responder, advancePublisherFloor(null, responder), replySigner, responderInstance);
  const replyContext = { pending, challenges: book, directory: responderDirectory, floors: responderFloors, clock, expectedResponder: responderInstance };
  return { clock, issuer, responder, issuerFloors, responderFloors, signer, replySigner, book, pending, request,
    requestContext, reply, replyContext };
}

test('ACK1 and exact active-revision ACK2 are distinct and both required for issuance', async () => {
  const f = await setup();
  const ack1 = await verifyReadinessReply(f.reply, f.replyContext);
  requireVerifiedReadinessProof(ack1);
  assert.throws(() => requireVerifiedReadinessProof(JSON.parse(JSON.stringify(ack1))));
  assert.equal(ack1.binding.phase, 'staged');
  assert.deepEqual(ack1.requester, requesterInstance); assert.deepEqual(ack1.responder, responderInstance);
  const active = structuredClone(f.issuer); active.revision = '2'; active.keys[0].state = 'active'; active.peers.account.policy = 'both';
  assert.equal(issuanceReady(active, 'account', issuerKeys.operationalPublic.kid, ack1.binding, ack1.binding), false);
  f.clock.advance(5000);
  const fresh = (await verifiedFixture(issuerKeys, active, f.clock, 'account', requesterInstance)).verified;
  await persistReceiverFloor(fresh, f.issuerFloors, f.clock);
  const pending = await beginReadiness(active, advancePublisherFloor(null, active), f.signer, 'account', 'active', requesterInstance, f.book, f.clock);
  const request = await verifyReadinessRequest(pending.requestToken, { ...f.requestContext, directory: fresh });
  const reply = await signReadinessReply(request, f.responder, advancePublisherFloor(null, f.responder), f.replySigner, responderInstance);
  const ack2 = await verifyReadinessReply(reply, { ...f.replyContext, pending });
  assert.equal(issuanceReady(active, 'account', issuerKeys.operationalPublic.kid, ack1.binding, ack2.binding), true);
  assert.equal(issuanceReady(active, 'account', issuerKeys.operationalPublic.kid, ack1.binding, { ...ack2.binding, digest: '0'.repeat(64) }), false);
  await assert.rejects(verifyReadinessReply(reply, { ...f.replyContext, pending }));
});

test('signed reply cannot swap issuer/audience, phase, key, nonce, request hash, revision or deployment instance', async () => {
  const f = await setup(); const payload = JSON.parse(Buffer.from(f.reply.split('.')[1], 'base64url').toString());
  const variants = [{ iss: 'other' }, { aud: 'other' }, { phase: 'active' }, { key_kid: responderKeys.operationalPublic.kid },
    { key_thumbprint: responderKeys.operationalPublic.kid }, { nonce: 'a'.repeat(43) }, { request_hash: '0'.repeat(64) },
    { issuer_revision: '2' }, { issuer_digest: '0'.repeat(64) }, { responder_revision: '2' }, { responder_digest: '0'.repeat(64) },
    { build: 'old-build' }, { instance: 'other-instance' }];
  for (const patch of variants) {
    const token = await new CompactSign(Buffer.from(canonicalJson({ ...payload, ...patch })))
      .setProtectedHeader({ alg: 'ML-DSA-65', typ: READINESS_REPLY_TYPE, kid: responderKeys.operationalPublic.kid }).sign(responderKeys.operational.privateKey);
    await assert.rejects(verifyReadinessReply(token, f.replyContext));
  }
  assert.equal((await verifyReadinessReply(f.reply, f.replyContext)).binding.phase, 'staged');
});

test('stage/active requests and expected build/instance cannot be interchanged', async () => {
  const f = await setup();
  await assert.rejects(verifyReadinessRequest(f.pending.requestToken, { ...f.requestContext, expectedRequester: { ...requesterInstance, build: 'other' } }));
  await assert.rejects(beginReadiness(f.issuer, advancePublisherFloor(null, f.issuer), f.signer, 'account', 'active', requesterInstance, new ChallengeBook(), f.clock));
  const payload = JSON.parse(Buffer.from(f.pending.requestToken.split('.')[1], 'base64url').toString());
  const wrong = await new CompactSign(Buffer.from(canonicalJson({ ...payload, phase: 'active' })))
    .setProtectedHeader({ alg: 'ML-DSA-65', typ: READINESS_REQUEST_TYPE, kid: issuerKeys.operationalPublic.kid }).sign(issuerKeys.operational.privateKey);
  await assert.rejects(verifyReadinessRequest(wrong, f.requestContext));
});

test('caller cannot adopt ACK-self-declared metadata that disagrees with its fresh directory', async () => {
  const f = await setup();
  const payload = JSON.parse(Buffer.from(f.reply.split('.')[1], 'base64url').toString());
  const claimed = { build: 'old-or-other-build', instance: 'unseen-instance' };
  const token = await new CompactSign(Buffer.from(canonicalJson({ ...payload, ...claimed })))
    .setProtectedHeader({ alg: 'ML-DSA-65', typ: READINESS_REPLY_TYPE, kid: responderKeys.operationalPublic.kid }).sign(responderKeys.operational.privateKey);
  await assert.rejects(verifyReadinessReply(token, { ...f.replyContext, expectedResponder: claimed }));
  assert.equal((await verifyReadinessReply(f.reply, f.replyContext)).binding.instance, responderInstance.instance);
});

test('wrong token purpose, unsigned204 and forged request object never authorize an ACK', async () => {
  const f = await setup();
  await assert.rejects(verifyReadinessReply('204', f.replyContext));
  await assert.rejects(verifyReadinessReply(f.pending.requestToken, f.replyContext));
  await assert.rejects(signReadinessReply(JSON.parse(JSON.stringify(f.request)), f.responder,
    advancePublisherFloor(null, f.responder), f.replySigner, responderInstance));
  const payload = JSON.parse(Buffer.from(f.reply.split('.')[1], 'base64url').toString());
  const wrong = await new CompactSign(Buffer.from(canonicalJson(payload)))
    .setProtectedHeader({ alg: 'ML-DSA-87', typ: READINESS_REPLY_TYPE, kid: responderKeys.directoryPublic.kid }).sign(responderKeys.directory.privateKey);
  await assert.rejects(verifyReadinessReply(wrong, f.replyContext));
});

test('pointer-switch proof requires a responder directory nonce from this readiness attempt, not an older live cache', async () => {
  const cached = await setup();
  const normal = await verifyReadinessReply(cached.reply, cached.replyContext);
  requireVerifiedReadinessProof(normal);
  assert.throws(() => requireFreshVerifiedReadinessProof(normal));
  const fresh = await setup();
  const directory = (await verifiedFixture(responderKeys, fresh.responder, fresh.clock, fresh.issuer.issuer, responderInstance)).verified;
  await persistReceiverFloor(directory, fresh.responderFloors, fresh.clock);
  const proof = await verifyReadinessReply(fresh.reply, { ...fresh.replyContext, directory });
  requireFreshVerifiedReadinessProof(proof);
  assert.throws(() => requireFreshVerifiedReadinessProof(structuredClone(proof)));
});

test('reply after the nonce deadline or current-directory revision change is unavailable', async () => {
  const f = await setup(); f.clock.advance(30_001);
  await assert.rejects(verifyReadinessReply(f.reply, f.replyContext));
  const g = await setup();
  g.responderFloors.floor = { ...g.responderFloors.floor!, revision: '2', contentDigest: '0'.repeat(64) };
  await assert.rejects(verifyReadinessReply(g.reply, g.replyContext));
});
