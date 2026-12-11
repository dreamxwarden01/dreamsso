import test from 'node:test';
import assert from 'node:assert/strict';
import express from 'express';
import { randomUUID } from 'node:crypto';
import type { AddressInfo } from 'node:net';
import { createClientKeyRouter } from '../../account/server/src/routes/client-key.js';
import { createKeyControlRequest, readKeyControlToken, verifyKeyControlResponse } from '../../src/pqc/keyControl.js';
import { relayKeyControl } from '../../src/pqc/keyControlRelay.js';
import type { PublicKeyManagementStatus } from '../../src/pqc/keyManagement.js';
import { runtimePair } from './runtime-fixtures.js';

const path = '/internal/rotate-client-key', legacy = async () => { throw Error('Legacy must not run'); };
test('actual Account PQ route and SSO relay authenticate signed status/start, replay guard and exact operation', async t => {
  const f = await runtimePair(); t.after(f.close); f.clock.value.wallTimeMs = Date.now();
  const a = await f.a.runtime.signer(f.b.issuer, 'key-control'), b = await f.b.runtime.signer(f.a.issuer, 'key-control');
  if (a.kind !== 'pq' || b.kind !== 'pq') throw Error('fixture');
  let starts = 0, reads = 0, failNonce = false, failState = false, denyAfterNonce = false, deny = false;
  const nonces = new Set<string>();
  let status: PublicKeyManagementStatus = { profile: 'pq', issuer: f.b.issuer, anchorEpoch: '1', revision: '1',
    keys: [{ kid: f.b.keys.operationalPublic.kid, alg: 'ML-DSA-65', status: 'active', purposes: ['key-control'] }], rotation: null };
  const app = express(); app.use(express.json());
  app.use(createClientKeyRouter({ issuer: () => f.a.issuer, audience: () => f.b.issuer,
    verification: async () => {
      const policy = await f.b.runtime.verification(f.a.issuer, 'key-control', { legacyKeys: legacy });
      return { ...policy, assertCurrent: async header => { await policy.assertCurrent(header); if (deny) throw Error('PRIVATE_FAILURE'); } };
    }, claimNonce: async nonce => {
      if (failNonce) throw Error('PRIVATE_REDIS'); if (nonces.has(nonce)) return false;
      nonces.add(nonce); if (denyAfterNonce) deny = true; return true;
    }, schedule: async () => { throw Error('Legacy must not run'); }, status: async () => { throw Error('Legacy must not run'); },
    pq: () => ({ signer: async () => b, runtime: {
      async startRotation(id) { starts++; if (failState) throw Error('PRIVATE_STATE');
        status = { ...status, rotation: { operationId: id, kid: f.b.keys.operationalPublic.kid, phase: 'prepared',
          pendingStep: null, peers: [], retryable: true, reason: 'pending', previous: null } }; return status.rotation!; },
      async keyStatus() { reads++; if (failState) throw Error('PRIVATE_STATE'); return status; },
    } }) }));
  const server = app.listen(0, '127.0.0.1'); await new Promise<void>(resolve => server.once('listening', resolve));
  t.after(async () => { server.closeAllConnections(); await new Promise<void>(resolve => server.close(() => resolve())); });
  const url = `http://127.0.0.1:${(server.address() as AddressInfo).port}${path}`;
  const input = { issuer: f.a.issuer, audience: f.b.issuer, origin: f.b.issuer, path, signer: a,
    verification: () => f.a.runtime.verification(f.b.issuer, 'key-control', { legacyKeys: legacy }),
    transport: async (target: string, init: RequestInit) => {
      assert.equal(target, f.b.issuer + path); assert.equal(init.redirect, 'manual'); assert.equal(init.credentials, 'omit');
      return fetch(url, init);
    } };
  assert.deepEqual(await relayKeyControl({ ...input, action: 'status' }), status); assert.equal(starts, 0); assert.equal(reads, 1);
  const id = randomUUID(); assert.equal((await relayKeyControl({ ...input, action: 'rotate', operationId: id })).rotation?.operationId, id);
  assert.equal(starts, 1);
  const request = await createKeyControlRequest({ ...input, action: 'status' });
  const first = await fetch(url, { headers: { authorization: 'Bearer ' + request.token } });
  assert.equal(first.status, 200); assert.equal(first.headers.get('cache-control'), 'no-store');
  assert.deepEqual(await verifyKeyControlResponse(await readKeyControlToken(first), request, { policy: await input.verification() }), status);
  assert.equal((await fetch(url, { headers: { authorization: 'Bearer ' + request.token } })).status, 401);
  for (const method of ['PUT', 'DELETE', 'HEAD']) {
    const response = await fetch(url, { method }); assert.equal(response.status, 405); assert.equal(response.headers.get('allow'), 'GET, POST');
  }
  await assert.rejects(relayKeyControl({ ...input, action: 'status', transport: async () => Response.json(status) }));
  failNonce = true; await assert.rejects(relayKeyControl({ ...input, action: 'rotate', operationId: randomUUID() })); assert.equal(starts, 1);
  failNonce = false; denyAfterNonce = true;
  await assert.rejects(relayKeyControl({ ...input, action: 'rotate', operationId: randomUUID() })); assert.equal(starts, 1);
  denyAfterNonce = false; deny = false; failState = true;
  const failed = await createKeyControlRequest({ ...input, action: 'status' });
  const response = await fetch(url, { headers: { authorization: 'Bearer ' + failed.token } });
  assert.equal(response.status, 503); assert.deepEqual(await response.json(), { error: 'client_key_unavailable' });
});
