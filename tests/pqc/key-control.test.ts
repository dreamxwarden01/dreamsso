import test from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { SignJWT, decodeJwt } from 'jose';
import { createKeyControlRequest, verifyKeyControlRequest, signKeyControlResponse, verifyKeyControlResponse,
  readKeyControlToken, KEY_CONTROL_RESPONSE_TYPE, KEY_CONTROL_REQUEST_TYPE } from '../../src/pqc/keyControl.js';
import type { PublicKeyManagementStatus } from '../../src/pqc/keyManagement.js';
import { runtimePair } from './runtime-fixtures.js';

const path = '/internal/rotate-client-key', legacy = async () => { throw Error('Unexpected legacy lookup'); };
async function fixture() {
  const f = await runtimePair(); f.clock.value.wallTimeMs = Date.now();
  const clock = () => Math.floor(f.clock.value.wallTimeMs / 1000);
  const aSigner = await f.a.runtime.signer(f.b.issuer, 'key-control'), bSigner = await f.b.runtime.signer(f.a.issuer, 'key-control');
  if (aSigner.kind !== 'pq' || bSigner.kind !== 'pq') throw Error('fixture');
  const requestPolicy = await f.b.runtime.verification(f.a.issuer, 'key-control', { legacyKeys: legacy });
  const replyPolicy = await f.a.runtime.verification(f.b.issuer, 'key-control', { legacyKeys: legacy });
  const status: PublicKeyManagementStatus = { profile: 'pq', issuer: f.b.issuer, anchorEpoch: '1', revision: '1',
    keys: [{ kid: f.b.keys.operationalPublic.kid, alg: 'ML-DSA-65', status: 'active', purposes: ['key-control'] }], rotation: null };
  const request = () => createKeyControlRequest({ issuer: f.a.issuer, audience: f.b.issuer, action: 'status', path, signer: aSigner, clock });
  const verify = (token: string) => verifyKeyControlRequest(token, { issuer: f.a.issuer, audience: f.b.issuer, path,
    method: 'GET', policy: requestPolicy, clock });
  return { ...f, clock, aSigner, bSigner, requestPolicy, replyPolicy, status, request, verify };
}

test('key-control request/reply uses real pinned ML signatures, exact binding and one-use pending evidence', async t => {
  const f = await fixture(); t.after(f.close);
  const pending = await f.request(), request = await f.verify(pending.token);
  const reply = await signKeyControlResponse(request, f.status, f.bSigner, f.clock);
  assert.deepEqual(await verifyKeyControlResponse(reply, pending, { policy: f.replyPolicy, clock: f.clock }), f.status);
  await assert.rejects(verifyKeyControlResponse(reply, pending, { policy: f.replyPolicy, clock: f.clock }));
  await assert.rejects(signKeyControlResponse(structuredClone(request), f.status, f.bSigner, f.clock));
  const second = await f.request();
  await assert.rejects(verifyKeyControlResponse(reply, second, { policy: f.replyPolicy, clock: f.clock }));
  await assert.rejects(verifyKeyControlResponse(reply, structuredClone(second), { policy: f.replyPolicy, clock: f.clock }));
});

test('signed response cannot swap issuer/audience/type/jti/hash/action/method/path/operation or result identity', async t => {
  const f = await fixture(); t.after(f.close);
  const pending = await f.request(), request = await f.verify(pending.token), good = await signKeyControlResponse(request, f.status, f.bSigner, f.clock);
  const body = decodeJwt(good);
  for (const edit of [
    { iss: 'another' }, { aud: 'another' }, { request_jti: randomUUID() }, { request_hash: '0'.repeat(64) },
    { action: 'rotate' }, { method: 'POST' }, { path: '/different' }, { operation_id: randomUUID() },
    { result: { ...f.status, issuer: 'another' } }, { extra: 'PRIVATE_MUST_NOT_FORWARD' },
    { result: { ...f.status, privateKey: 'PRIVATE_MUST_NOT_FORWARD' } }, { exp: pending.expiresAt + 1 },
  ]) {
    const bad = await new SignJWT({ ...body, ...edit }).setProtectedHeader({ alg: 'ML-DSA-65', kid: f.bSigner.kid, typ: KEY_CONTROL_RESPONSE_TYPE }).sign(f.bSigner.key);
    await assert.rejects(verifyKeyControlResponse(bad, pending, { policy: f.replyPolicy, clock: f.clock }));
  }
  for (const typ of [KEY_CONTROL_REQUEST_TYPE, 'event-receipt-v2+jwt', 'JWT']) {
    const bad = await new SignJWT(body).setProtectedHeader({ alg: 'ML-DSA-65', kid: f.bSigner.kid, typ }).sign(f.bSigner.key);
    await assert.rejects(verifyKeyControlResponse(bad, pending, { policy: f.replyPolicy, clock: f.clock }));
  }
  assert.deepEqual(await verifyKeyControlResponse(good, pending, { policy: f.replyPolicy, clock: f.clock }), f.status);
});

test('rotation request requires a UUID and response must confirm that exact operation', async t => {
  const f = await fixture(); t.after(f.close);
  await assert.rejects(createKeyControlRequest({ issuer: f.a.issuer, audience: f.b.issuer, action: 'rotate', path, signer: f.aSigner, clock: f.clock }));
  const id = randomUUID(), pending = await createKeyControlRequest({ issuer: f.a.issuer, audience: f.b.issuer,
    action: 'rotate', operationId: id, path, signer: f.aSigner, clock: f.clock });
  await assert.rejects(f.verify(pending.token));
  const request = await verifyKeyControlRequest(pending.token, { issuer: f.a.issuer, audience: f.b.issuer, path,
    method: 'POST', policy: f.requestPolicy, clock: f.clock });
  await assert.rejects(signKeyControlResponse(request, f.status, f.bSigner, f.clock));
  const result = { ...f.status, rotation: { operationId: id, kid: f.b.keys.operationalPublic.kid, phase: 'prepared' as const,
    pendingStep: null, peers: [], retryable: true, reason: 'pending' as const, previous: null } };
  const reply = await signKeyControlResponse(request, result, f.bSigner, f.clock);
  assert.equal((await verifyKeyControlResponse(reply, pending, { policy: f.replyPolicy, clock: f.clock })).rotation?.operationId, id);
});

test('key-control time/currentness is checked after async verification and never accepts unbounded lifetimes', async t => {
  const f = await fixture(); t.after(f.close);
  const pending = await f.request(), body = decodeJwt(pending.token);
  for (const edit of [{ exp: Number(body.iat) + 91 }, { iat: Number(body.iat) + 10 }, { iat: Number(body.iat) + 0.5 }, { exp: f.clock() }]) {
    const bad = await new SignJWT({ ...body, ...edit }).setProtectedHeader({ alg: 'ML-DSA-65', kid: f.aSigner.kid, typ: KEY_CONTROL_REQUEST_TYPE }).sign(f.aSigner.key);
    await assert.rejects(f.verify(bad));
  }
  await assert.rejects(verifyKeyControlRequest(pending.token, { issuer: f.a.issuer, audience: f.b.issuer, path, method: 'GET',
    clock: f.clock, policy: { ...f.requestPolicy, assertCurrent: async header => { await f.requestPolicy.assertCurrent(header); f.clock.advance(61_000); } } }));
});

test('key-control transport rejects unsigned JSON/204/HTML/redirect/challenge/oversize; never forwards arbitrary error bytes', async () => {
  for (const response of [Response.json({ privateKey: 'SECRET' }), new Response(null, { status: 204 }),
    new Response('SECRET', { headers: { 'content-type': 'text/html' } }),
    new Response('SECRET', { status: 302, headers: { location: 'https://untrusted.example' } }),
    new Response('SECRET', { status: 403, headers: { 'cf-mitigated': 'challenge' } }),
    new Response('x'.repeat(32 * 1024 + 1), { headers: { 'content-type': 'application/jose' } })]) {
    await assert.rejects(readKeyControlToken(response), error => !String(error).includes('SECRET'));
  }
});
