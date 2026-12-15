import test from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { PqRuntime, type RuntimePorts } from '../../src/pqc/runtime.js';
import { ManagedPeers } from '../../src/pqc/managedPeers.js';
import { ScopedLinks } from '../../src/pqc/scopedLinks.js';
import { RequestVerifier, signRequest } from '../../src/pqc/scopedChallenge.js';
import { ChallengeBook } from '../../src/pqc/challenge.js';
import { advancePublisherFloor, persistReceiverFloor } from '../../src/pqc/policy.js';
import { signDirectoryReply, verifyDirectoryReply } from '../../src/pqc/directory.js';
import { signReadinessReply, verifyReadinessRequest } from '../../src/pqc/readiness.js';
import { requiredSigningPurposes } from '../../src/pqc/serviceProfile.js';
import type { DirectorySnapshot, TrustFloorStore } from '../../src/pqc/types.js';
import { material, MemoryFloors } from './fixtures.js';
import { publisherFixture, signedAck } from './rotation-fixtures.js';

const linux = { skip: process.platform !== 'linux' };
const id = 'board', ok = async () => {};

// One existing static client and a new web-managed RP. Use the real registry,
// signed v2 exchange and publisher. All transport stays inside this fixture.
async function fixture(t: test.TestContext) {
  const directory = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), 'activation-'));
  const key = randomBytes(32);
  const owner = await publisherFixture('sso', ['bootstrap']);
  const initial = await publisherFixture('bootstrap', [owner.issuer]);
  const { pub, clock, issuer } = owner;
  let sso: PqRuntime;
  t.after(async () => {
    await sso?.close();
    owner.close();
    initial.close();
    key.fill(0);
    fs.rmSync(directory, { recursive: true, force: true });
  });
  const purposes = [...requiredSigningPurposes('sso')];
  const { input: { operationId: rotationId } } = await owner.stage(purposes);
  await initial.stage();
  await pub.recordVerifiedAck({ ...await owner.expectation(), proof: await signedAck(owner, initial, 'staged') });
  await pub.activate({ ...await owner.expectation(), rotationId });
  await pub.switchIssuance({ ...await owner.expectation(), rotationId, peer: initial.issuer,
    activeProof: await signedAck(owner, initial, 'active') });
  await pub.raisePolicy({ ...await owner.expectation(), peer: initial.issuer, policy: 'pq_only', inUsePurposes: ['event-envelope'] });

  const config: RuntimePorts['config'] = {
    version: 1, issuer, storeId: owner.binding.storeId, ownAnchor: owner.options.anchorPin.anchor,
    peers: [{ issuer: initial.issuer, origin: 'https://bootstrap.invalid', anchor: initial.options.anchorPin.anchor }],
    privateSealing: 'os-protected', bootstrapAssurance: 'local-filesystem',
  };
  const keys = await material();
  const pin = { issuer: id, origin: 'https://board.invalid', anchor: { issuer: id, epoch: '1', publicKey: keys.directoryPublic } };
  const snapshot: DirectorySnapshot = {
    version: 2, issuer: id, revision: '2', anchorEpoch: '1', revokedKids: [], peers: { [issuer]: { policy: 'pq_only' } },
    keys: [{ publicKey: keys.operationalPublic, state: 'active', purposes: ['key-readiness', ...requiredSigningPurposes('videosite')] }],
  };
  const floor = advancePublisherFloor(null, snapshot);
  const serving = { build: 'build-board', instance: 'instance-board' };
  const verifier = new RequestVerifier();
  const state = { registered: true, online: true, readiness: 0, activated: [] as string[], beforeReply: ok };
  const transport: RuntimePorts['transport'] = async (url, init) => {
    assert.equal(new URL(url).origin, pin.origin);
    const reply = (token: string) => new Response(token, { headers: { 'content-type': 'application/jose' } });
    if (url.endsWith('/challenge')) {
      const req = await verifier.verify(String(init.body), config.ownAnchor, id, () => clock.read());
      return reply(await signDirectoryReply(snapshot, req, { issuer: id, anchorEpoch: '1', serving,
        publicKey: keys.directoryPublic, key: keys.directory.privateKey }, floor, Math.floor(clock.read().wallTimeMs / 1000)));
    }
    assert.ok(url.endsWith('/readiness'));
    state.readiness++;
    if (!state.online) return new Response(null, { status: 503 });
    const challenges = new ChallengeBook();
    const pending = challenges.issue(issuer, id, clock.read(), 2);
    const challenge = await signRequest(pending.request, pin.anchor, keys.directory.privateKey, clock.read());
    const admitted: string[] = [];
    const view = await verifyDirectoryReply(await sso.answerScopedChallenge(challenge, peer => admitted.push(peer)),
      { clock, anchor: config.ownAnchor, challenges, pending });
    assert.deepEqual(admitted, [id]);
    const floors = new MemoryFloors();
    await persistReceiverFloor(view, floors, clock);
    const proof = await verifyReadinessRequest(String(init.body), { directory: view, floors, clock,
      expectedIssuer: issuer, expectedAudience: id, expectedRequester: owner.serving });
    const response = await signReadinessReply(proof, snapshot, floor,
      { issuer: id, publicKey: keys.operationalPublic, key: keys.operational.privateKey }, serving);
    await state.beforeReply();
    return reply(response);
  };

  async function open() {
    const managed = new ManagedPeers(directory, config, key);
    const floors: TrustFloorStore = {
      async read(peer) {
        if (managed.has(peer)) {
          const row = managed.read(peer);
          return { floor: row.value.floor, generation: row.generation };
        }
        const row = (peer === issuer ? owner : initial).floor.read();
        return { floor: row.value, generation: row.generation };
      },
      compareAndSwap: async () => { throw Error('unexpected static change'); },
    };
    const shared = { config, publisher: pub, floors, clock, transport, confirmClock: ok };
    const links = new ScopedLinks({ ...shared, managed, registration: () => transport });
    sso = new PqRuntime({ ...shared, links, serviceProfile: 'sso', origin: 'https://sso.invalid',
      serving: owner.serving, publisherFloor: owner.floor, channelForPurpose: owner.options.channelForPurpose,
      async authorizeManagedBusiness(peer, origin) {
        assert.equal(peer, id);
        assert.equal(origin, pin.origin);
        if (!state.registered) throw Error('managed_client_inactive');
      },
      onPeerActivated(peer) { state.activated.push(peer); },
    });
    await sso.initializeLocal();
    return sso;
  }
  const runtime = await open();
  await runtime.enrollPeer(pin, 'operator', ok);
  return { runtime, state, clock, restart: async () => { await sso.close(); clock.advance(10_000); return open(); } };
}

test('an offline registration survives restart, activates once and wakes the queued destination only on commit', linux, async t => {
  const { runtime, state, restart } = await fixture(t);
  assert.equal(runtime.awaitingActivation(id), true);
  assert.equal(runtime.awaitingActivation('bootstrap'), false);
  assert.equal(runtime.awaitingActivation('unknown'), false);
  await runtime.activatePending('unknown');
  await runtime.activatePending('bootstrap');
  state.registered = false;
  await assert.rejects(runtime.activatePending(id), /managed_client_inactive/);
  assert.equal(state.readiness, 0);
  state.registered = true;
  state.online = false;
  await assert.rejects(runtime.activatePending(id));
  assert.equal(state.readiness, 1);
  assert.equal(runtime.awaitingActivation(id), true);
  assert.deepEqual(state.activated, []);

  state.online = true;
  const reopened = await restart();
  assert.equal(reopened.awaitingActivation(id), true);
  await Promise.all([reopened.activatePending(id), reopened.activatePending(id), reopened.verification(id, 'client-assertion')]);
  assert.equal(state.readiness, 2);
  assert.deepEqual(state.activated, [id]);
  assert.equal(reopened.awaitingActivation(id), false);
  assert.equal((await reopened.peerStatus(id)).ready, true);
  const active = await restart();
  await active.activatePending(id);
  assert.equal((await active.signer(id, 'event-envelope')).kind, 'pq');
  assert.equal(state.readiness, 2);
  assert.deepEqual(state.activated, [id]);
});

test('background activation rechecks the OAuth registration after the signed reply', linux, async t => {
  const { runtime, state, clock } = await fixture(t);
  state.beforeReply = async () => { state.registered = false; };
  await assert.rejects(runtime.activatePending(id), /managed_client_inactive/);
  assert.equal(runtime.awaitingActivation(id), true);
  assert.deepEqual(state.activated, []);
  state.registered = true;
  state.beforeReply = ok;
  clock.advance(6_000);
  await runtime.activatePending(id);
  assert.equal((await runtime.peerStatus(id)).ready, true);
  assert.deepEqual(state.activated, [id]);
});

test('manual refresh and first business contact both notify the event pump', linux, async t => {
  const { runtime, state, clock } = await fixture(t);
  assert.equal((await runtime.refreshPeer(id, ok)).ready, true);
  assert.deepEqual(state.activated, [id]);
  await runtime.suspendPeer(id, 'operator');
  await runtime.resumePeer(id, ok);
  clock.advance(6_000); // The first readiness exchange consumed the challenge cooldown.
  await assert.rejects(runtime.signer(id, 'event-envelope'), { code: 'managed_activation_pending' });
  assert.equal(state.readiness, 1);
  assert.equal((await runtime.signer(id, 'oidc-id-token')).kind, 'pq');
  assert.equal((await runtime.signer(id, 'event-envelope')).kind, 'pq');
  assert.deepEqual(state.activated, [id, id]);
});

test('suspending an RP during a proof prevents late activation and retirement prevents further attempts', linux, async t => {
  const { runtime, state, restart } = await fixture(t);
  state.beforeReply = () => runtime.suspendPeer(id, 'operator');
  await assert.rejects(runtime.activatePending(id));
  assert.equal(runtime.awaitingActivation(id), false);
  const suspended = await restart();
  await suspended.activatePending(id);
  assert.equal((await suspended.peerStatus(id)).state, 'suspended');
  await suspended.retirePeer(id, 'operator');
  await suspended.activatePending(id);
  assert.equal(state.readiness, 1);
  assert.deepEqual(state.activated, []);
});
