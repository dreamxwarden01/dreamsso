import test from 'node:test';
import assert from 'node:assert/strict';
import crypto, { randomUUID, randomBytes, createHash } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { CompactSign, compactVerify, decodeProtectedHeader } from 'jose';
import { LocalPublisher, initialPublisherState, RETIRING_KEY_RETENTION_MS, type PublisherFileIO, type PublisherFloor, type MutationInput } from '../../src/pqc/localPublisher.js';
import { generatePrivateSlot, encodePrivateStore, decodePrivateStore, clearPrivateStore, type PrivateStore, type PrivateBinding, type PrivateSlot } from '../../src/pqc/privateStore.js';
import { canonicalDigest } from '../../src/pqc/canonical.js';
import { directoryDigest } from '../../src/pqc/schema.js';
import { StateFileError } from '../../src/pqc/stateFile.js';
import { ChallengeBook } from '../../src/pqc/challenge.js';
import { verifyDirectoryReply } from '../../src/pqc/directory.js';
import { persistReceiverFloor } from '../../src/pqc/policy.js';
import { beginReadiness, verifyReadinessRequest, signReadinessReply, verifyReadinessReply } from '../../src/pqc/readiness.js';
import { importPublicKey } from '../../src/pqc/publicKey.js';
import { FixtureClock, MemoryFloors } from './fixtures.js';
import type { TrustFloor, DirectorySnapshot, SignaturePurpose, VerifiedDirectory } from '../../src/pqc/types.js';

const hash = (value: Buffer) => createHash('sha256').update(value).digest('hex');
class Files implements PublisherFileIO {
  bytes: Buffer | undefined; writes = 0; failAfter = false;
  read() { if (!this.bytes) throw new StateFileError('state_unavailable'); return { bytes: Buffer.from(this.bytes), digest: hash(this.bytes) }; }
  async compareAndSwap(_file: string, expected: string | null, bytes: Buffer) {
    if (this.bytes?.equals(bytes)) return;
    if (expected === null ? this.bytes !== undefined : !this.bytes || hash(this.bytes) !== expected) throw new StateFileError('state_conflict');
    this.bytes?.fill(0); this.bytes = Buffer.from(bytes); this.writes++;
    if (this.failAfter) { this.failAfter = false; throw new StateFileError('state_unavailable'); }
  }
}
class Floor implements PublisherFloor {
  file = '/synthetic/publisher-floor';
  generation = '0'; writes = 0; fail = false;
  binding: PublisherFloor['binding']; value: TrustFloor;
  constructor(issuer: string, storeId: string) {
    this.binding = { issuer, storeId, kind: 'publisher-floor' };
    this.value = { version: 1, issuer, anchorEpoch: '1', revision: '0', contentDigest: null, peers: {}, revokedKids: [] };
  }
  read() { return { generation: this.generation, value: structuredClone(this.value), digest: canonicalDigest(this.value) }; }
  async compareAndSwap(generation: string, value: TrustFloor) {
    if (this.fail) throw new StateFileError('state_unavailable');
    if (generation !== this.generation) return false;
    this.value = structuredClone(value); this.generation = String(BigInt(generation) + 1n); this.writes++; return true;
  }
}
async function fixture(issuer: string, peers: string[], inUse:SignaturePurpose[]=['event-envelope'], encrypted=false) {
  const root = await generatePrivateSlot('directory'), storeId = randomUUID(), files = new Files(), floor = new Floor(issuer, storeId), clock = new FixtureClock();
  const snapshot: DirectorySnapshot = { version: 1, issuer, anchorEpoch: '1', revision: '1', keys: [],
    peers: Object.fromEntries(peers.map(peer => [peer, { policy: 'legacy' as const }])), revokedKids: [] };
  const sealingKey=encrypted?randomBytes(32):undefined;
  const binding: PrivateBinding = { issuer, storeId, sealing: sealingKey?{mode:'aes-256-gcm',key:sealingKey}:{ mode: 'os-protected' } };
  const store: PrivateStore = { version: 1, issuer, storeId, generation: '0', state: initialPublisherState(snapshot), slots: [root] };
  const serving = { build: 'synthetic-build', instance: 'instance-' + issuer };
  const options = { file: '/synthetic/private-store', binding, anchorPin: { storeId, anchor: { issuer, epoch: '1', publicKey: root.publicJwk } },
    publisherFloor: floor, clock, serving, io: files, inUsePurposes:(_peer:string)=>[...inUse],
    channelForPurpose: (purpose: SignaturePurpose) => purpose === 'key-readiness' ? 'readiness' as const
      : ['oidc-id-token', 'oidc-access-token', 'client-assertion', 'verdict'].includes(purpose) ? 'oidc' as const : 'backchannel-v2' as const };
  const prepared = await encodePrivateStore(store, binding), pub = new LocalPublisher(options);
  await LocalPublisher.provision(options, prepared);
  const slots: PrivateSlot[] = [];
  async function expectation(): Promise<MutationInput> { const current = await pub.inspect(); return { operationId: randomUUID(), expectedGeneration: current.generation, expectedDigest: current.digest }; }
  async function stage(allowed: SignaturePurpose[] = ['event-envelope'], targets = peers) {
    const slot = await generatePrivateSlot('operational'); slots.push(slot); const input = { ...await expectation(), slot, purposes: allowed, peers: targets };
    const result = await pub.stage(input); return { slot, input, result };
  }
  return { issuer, options, files, floor, clock, pub, serving, root, prepared, binding, expectation, stage, sealingKey,
    close() { sealingKey?.fill(0); files.bytes?.fill(0); prepared.fill(0); clearPrivateStore(store); for (const slot of slots) slot.privateDer.fill(0); } };
}
type Fixture = Awaited<ReturnType<typeof fixture>>;
async function directory(publisher: Fixture, requester: Fixture) {
  const challenges = new ChallengeBook(), pending = challenges.issue(publisher.issuer, requester.issuer, requester.clock.read());
  const token = await publisher.pub.answerChallenge(pending.request);
  return verifyDirectoryReply(token, { anchor: publisher.options.anchorPin.anchor, pending, challenges, clock: requester.clock });
}
async function ack(publisher: Fixture, peer: Fixture, phase: 'staged' | 'active', responderDirectory?:VerifiedDirectory) {
  const own = await publisher.pub.readPublic(), selected = await publisher.pub.signer(peer.issuer, 'key-readiness');
  assert.equal(selected.kind, 'pq'); if (selected.kind !== 'pq') throw Error('fixture');
  const book = new ChallengeBook(), pending = await beginReadiness(own, publisher.floor.read().value,
    { issuer: publisher.issuer, publicKey: selected.permission.key!.publicKey, key: selected.key }, peer.issuer, phase, publisher.serving, book, publisher.clock);
  await selected.assertCurrent();
  const incoming = await directory(publisher, peer), receiverFloors = new MemoryFloors();
  await persistReceiverFloor(incoming, receiverFloors, peer.clock);
  const request = await verifyReadinessRequest(pending.requestToken, { directory: incoming, floors: receiverFloors, clock: peer.clock,
    expectedIssuer: publisher.issuer, expectedAudience: peer.issuer, expectedRequester: publisher.serving });
  const responder = await peer.pub.signer(publisher.issuer, 'key-readiness');
  assert.equal(responder.kind, 'pq'); if (responder.kind !== 'pq') throw Error('fixture');
  const response = await signReadinessReply(request, await peer.pub.readPublic(), peer.floor.read().value,
    { issuer: peer.issuer, publicKey: responder.permission.key!.publicKey, key: responder.key }, peer.serving);
  await responder.assertCurrent();
  const remote = responderDirectory ?? await directory(peer, publisher), responseFloors = new MemoryFloors();
  await persistReceiverFloor(remote, responseFloors, publisher.clock);
  return verifyReadinessReply(response, { pending, challenges: book, directory: remote, floors: responseFloors, clock: publisher.clock, expectedResponder: peer.serving });
}
const code = (wanted: string) => (error: any) => error?.code === wanted;

test('startup is local and non-mutating; every directory reply advances the durable floor first', async () => {
  const f = await fixture('a', ['b']);
  try {
    assert.throws(()=>new LocalPublisher({...f.options,inUsePurposes:undefined as any}),code('publisher_binding_invalid'));
    assert.equal((await f.pub.inspectLocal()).reconciliation, 'advance_floor'); assert.equal(f.floor.writes, 0);
    assert.equal(JSON.stringify(f.pub), '{}'); assert.deepEqual(Object.keys(f.pub), []);
    const book = new ChallengeBook(), pending = book.issue('a', 'b', f.clock.read());
    f.floor.fail = true; await assert.rejects(f.pub.answerChallenge(pending.request), StateFileError); assert.equal(f.floor.value.revision, '0');
    f.floor.fail = false; const token = await f.pub.answerChallenge(pending.request);
    assert.equal(f.floor.value.revision, '1'); assert.equal(decodeProtectedHeader(token).alg, 'ML-DSA-87');
    const verified = await verifyDirectoryReply(token, { anchor: f.options.anchorPin.anchor, pending, challenges: book, clock: f.clock });
    assert.equal(verified.snapshot.keys.length, 0); assert.deepEqual(verified.serving, f.serving);
    await assert.rejects(f.pub.signer('b', 'event-envelope'), code('operational_keys_unavailable'));
    assert.equal(f.files.writes, 1, 'reads never create an operational key or rewrite the private store');
  } finally { f.close(); }
});

test('store rollback, same-revision fork, wrong root pin and missing files fail closed', async () => {
  const f = await fixture('a', ['b']), original = Buffer.from(f.prepared); let changed: Buffer | undefined;
  try {
    await f.stage(); await f.pub.readPublic(); const current = Buffer.from(f.files.bytes!);
    f.files.bytes = Buffer.from(original); await assert.rejects(f.pub.readPublic(), code('directory_revision_rollback'));
    f.files.bytes.fill(0); f.files.bytes = current;
    const loaded = await decodePrivateStore(current, f.binding);
    try {
      (loaded.state.snapshot as DirectorySnapshot).peers.b!.policy = 'both';
      const forkDigest = directoryDigest(loaded.state.snapshot as DirectorySnapshot), rotation = loaded.state.rotation as any;
      rotation.staged.digest = forkDigest; rotation.publications.staged[0].digest = forkDigest;
      changed = await encodePrivateStore(loaded, f.binding);
    } finally { clearPrivateStore(loaded); }
    f.files.bytes = Buffer.from(changed); await assert.rejects(f.pub.readPublic(), code('directory_revision_conflict'));
    const other = await generatePrivateSlot('directory');
    try { await assert.rejects(new LocalPublisher({ ...f.options, anchorPin: { storeId: f.binding.storeId, anchor: { ...f.options.anchorPin.anchor, publicKey: other.publicJwk } } }).readPublic(), code('publisher_anchor_mismatch')); } finally { other.privateDer.fill(0); }
    f.files.bytes.fill(0); f.files.bytes = undefined; await assert.rejects(f.pub.readPublic(), StateFileError);
  } finally { original.fill(0); changed?.fill(0); f.close(); }
});

test('stage CAS has one winner; a lost write reply confirms only the original input without another write', async () => {
  const f = await fixture('a', ['b']), first = await generatePrivateSlot('operational'), second = await generatePrivateSlot('operational');
  try {
    const base = await f.expectation(), input = { ...base, slot: first, purposes: ['event-envelope' as const], peers: ['b'] };
    f.files.failAfter = true; await assert.rejects(f.pub.stage(input), StateFileError); const writes = f.files.writes;
    assert.equal((await f.pub.stage(input)).outcome, 'confirmed'); assert.equal(f.files.writes, writes);
    await assert.rejects(f.pub.stage({ ...input, slot: second }), code('publisher_operation_conflict'));
    await assert.rejects(f.pub.stage({ ...input, operationId: randomUUID() }), StateFileError);
  } finally { first.privateDer.fill(0); second.privateDer.fill(0); f.close(); }
  const concurrent = await fixture('x', ['b']), a = await generatePrivateSlot('operational'), b = await generatePrivateSlot('operational');
  try {
    const expected = await concurrent.expectation();
    const result = await Promise.allSettled([a, b].map(slot => concurrent.pub.stage({ ...expected, operationId: randomUUID(), slot, purposes: ['event-envelope'], peers: ['b'] })));
    assert.equal(result.filter(x => x.status === 'fulfilled').length, 1); assert.equal((await concurrent.pub.readPublic()).keys.length, 1);
  } finally { a.privateDer.fill(0); b.privateDer.fill(0); concurrent.close(); }
});

test('branded ACK1/ACK2 gates per-peer issuance; policy publication cannot strand remaining peers', async () => {
  const a = await fixture('a', ['b', 'c'], ['event-envelope','client-assertion']), b = await fixture('b', ['a']), c = await fixture('c', ['a']);
  try {
    const staged = await a.stage(['event-envelope', 'client-assertion']); await b.stage(); await c.stage();
    const rotationId = staged.input.operationId;
    assert.equal((await a.pub.signer('b', 'event-envelope')).kind, 'legacy');
    await assert.rejects(a.pub.activate({ ...await a.expectation(), rotationId }), code('publisher_ack1_required'));
    const first = await ack(a, b, 'staged');
    await assert.rejects(a.pub.recordVerifiedAck({ ...await a.expectation(), proof: JSON.parse(JSON.stringify(first)) }), code('readiness_proof_not_verified'));
    await a.pub.recordVerifiedAck({ ...await a.expectation(), proof: first });
    const publicStatus = JSON.stringify(await a.pub.status());
    assert.equal(publicStatus.includes(first.requestToken) || publicStatus.includes(first.responseToken), false);
    assert.equal(/privateDer|slots|options|sealing|requestToken|responseToken/.test(publicStatus), false);
    await assert.rejects(a.pub.activate({ ...await a.expectation(), rotationId }), code('publisher_ack1_required'));
    await a.pub.recordVerifiedAck({ ...await a.expectation(), proof: await ack(a, c, 'staged') });
    await a.pub.activate({ ...await a.expectation(), rotationId });
    await assert.rejects(a.pub.switchIssuance({ ...await a.expectation(), rotationId, peer: 'b', activeProof:first }), code('publisher_switch_proof_binding'));
    await a.pub.recordVerifiedAck({ ...await a.expectation(), proof: await ack(a, b, 'active') });
    const activeRevision = (await a.pub.readPublic()).revision;
    await a.pub.switchIssuance({ ...await a.expectation(), rotationId, peer: 'b', activeProof:await ack(a,b,'active') });
    assert.equal((await a.pub.readPublic()).revision, activeRevision);
    const selected = await a.pub.signer('b', 'event-envelope'); assert.equal(selected.kind, 'pq');
    assert.equal((await a.pub.signer('c', 'event-envelope')).kind, 'legacy');
    await a.pub.raisePolicy({ ...await a.expectation(), peer: 'b', policy: 'pq_only', inUsePurposes: ['event-envelope','client-assertion'] });
    await assert.rejects(selected.assertCurrent(), code('publisher_signer_obsolete'));
    const newerAck = await ack(a, c, 'active'); assert.notEqual(newerAck.binding.revision, activeRevision);
    await a.pub.recordVerifiedAck({ ...await a.expectation(), proof: newerAck });
    await a.pub.switchIssuance({ ...await a.expectation(), rotationId, peer: 'c', activeProof:await ack(a,c,'active') });
    assert.equal((await a.pub.inspect()).rotation?.status, 'complete');
    const signer = await a.pub.signer('b', 'event-envelope'); assert.equal(signer.kind, 'pq');
    if (signer.kind === 'pq') {
      const token = await new CompactSign(Buffer.from('synthetic-business')).setProtectedHeader({ alg: signer.algorithm }).sign(signer.key);
      await signer.assertCurrent(); await compactVerify(token, await importPublicKey(staged.slot.publicJwk, 'operational'), { algorithms: ['ML-DSA-65'] });
    }
  } finally { a.close(); b.close(); c.close(); }
});

test('old active key cannot retire until pointers move; revoke-all retains only the independent root', async () => {
  const a = await fixture('a', ['b']), b = await fixture('b', ['a']);
  try {
    await b.stage();
    async function complete() {
      const staged = await a.stage(); const rotationId = staged.input.operationId;
      await a.pub.recordVerifiedAck({ ...await a.expectation(), proof: await ack(a, b, 'staged') });
      await a.pub.activate({ ...await a.expectation(), rotationId });
      await a.pub.recordVerifiedAck({ ...await a.expectation(), proof: await ack(a, b, 'active') });
      return { staged, rotationId };
    }
    const first = await complete(); await a.pub.switchIssuance({ ...await a.expectation(), rotationId: first.rotationId, peer: 'b', activeProof:await ack(a,b,'active') });
    await a.pub.raisePolicy({ ...await a.expectation(), peer: 'b', policy: 'pq_only', inUsePurposes: ['event-envelope'] });
    const second = await complete();
    await assert.rejects(a.pub.retire({ ...await a.expectation(), kid: first.staged.slot.publicJwk.kid }), code('publisher_key_still_issuing'));
    assert.equal((await a.pub.readPublic()).keys.find(k => k.publicKey.kid === first.staged.slot.publicJwk.kid)?.state, 'active');
    const old = await a.pub.signer('b', 'event-envelope');
    await a.pub.switchIssuance({ ...await a.expectation(), rotationId: second.rotationId, peer: 'b', activeProof:await ack(a,b,'active') });
    await assert.rejects(old.assertCurrent(), code('publisher_signer_obsolete'));
    await a.pub.retire({ ...await a.expectation(), kid: first.staged.slot.publicJwk.kid });
    let loaded = await decodePrivateStore(a.files.bytes!, a.binding);
    try { assert.equal(loaded.slots.some(slot => slot.publicJwk.kid === first.staged.slot.publicJwk.kid), false); } finally { clearPrivateStore(loaded); }
    for (const target of [first.staged.slot.publicJwk.kid, second.staged.slot.publicJwk.kid]) await a.pub.revoke({ ...await a.expectation(), kid: target });
    assert.equal((await a.pub.readPublic()).keys.length, 0);
    loaded = await decodePrivateStore(a.files.bytes!, a.binding); try { assert.equal(loaded.slots.length, 1); assert.equal(loaded.slots[0]!.role, 'directory'); } finally { clearPrivateStore(loaded); }
    await assert.rejects(a.pub.signer('b', 'event-envelope'));
    const book = new ChallengeBook(); assert.ok(await a.pub.answerChallenge(book.issue('a', 'b', a.clock.read()).request));
  } finally { a.close(); b.close(); }
});

test('clock uncertainty and cached self-time require an explicit fresh confirmation without floor resets', async () => {
  const f = await fixture('a', ['b']);
  try {
    await f.stage(); const selected = await f.pub.signer('b', 'event-envelope');
    f.clock.value.wallTimeTrusted = false; await assert.rejects(selected.assertCurrent(), code('time_uncertain'));
    f.clock.value.wallTimeTrusted = true; f.clock.value.wallTimeMs += 60000;
    await assert.rejects(f.pub.signer('b', 'event-envelope'), code('time_disagreement'));
    const revision = f.floor.value.revision; f.pub.invalidateDirectoryCache();
    assert.equal((await f.pub.signer('b', 'event-envelope')).kind, 'legacy'); assert.equal(f.floor.value.revision, revision);
  } finally { f.close(); }
});


test('production durable reader rejects unsafe leaf permissions, parent permissions and symlinks', async () => {
  const f = await fixture('a', ['b']);
  const parent = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), 'publisher-private-'));
  fs.chmodSync(parent, 0o700);
  const file = path.join(parent, 'purpose.bin');
  try {
    fs.writeFileSync(file, f.prepared, { mode: 0o600 });
    const pub = new LocalPublisher({ ...f.options, file, io: undefined });
    assert.equal((await pub.inspectLocal()).snapshot.revision, '1');
    fs.chmodSync(file, 0o644); await assert.rejects(pub.inspectLocal(), StateFileError);
    fs.chmodSync(file, 0o600); fs.chmodSync(parent, 0o750); await assert.rejects(pub.inspectLocal(), StateFileError);
    fs.chmodSync(parent, 0o700); fs.renameSync(file, file + '.retained'); fs.symlinkSync(file + '.retained', file);
    await assert.rejects(pub.inspectLocal(), StateFileError);
    assert.equal(f.floor.writes, 0);
  } finally { fs.rmSync(parent, { recursive: true, force: true }); f.close(); }
});

test('directory-only slots, invalid targets and purpose changes cannot enter a business rotation', async () => {
  const f = await fixture('a', ['b']), slot = await generatePrivateSlot('operational');
  try {
    const base = await f.expectation(), input = { ...base, slot, purposes: ['event-envelope' as const], peers: ['b'] };
    await assert.rejects(f.pub.stage({ ...input, slot: f.root }), code('publisher_operational_slot_required'));
    await assert.rejects(f.pub.stage({ ...input, purposes: ['key-readiness'] }), code('publisher_purposes_invalid'));
    await assert.rejects(f.pub.stage({ ...input, peers: ['unknown'] }), code('publisher_peer_missing'));
    await assert.rejects(f.pub.stage({ ...input, peers: ['b', 'b'] }), code('publisher_rotation_peers'));
    await assert.rejects(f.pub.raisePolicy({ ...base, peer: 'b', policy: 'pq_only', inUsePurposes: ['event-envelope'] }), code('publisher_ack2_required'));
    assert.equal(f.files.writes, 1);
    const pending = f.pub.stage(input);
    input.operationId = randomUUID(); input.expectedGeneration = '99'; input.expectedDigest = '0'.repeat(64);
    const result = await pending; assert.equal(result.operationId, base.operationId);
    assert.equal(result.generation, '1');
    const stored = await decodePrivateStore(f.files.bytes!, f.binding);
    try {
      const state = stored.state as any;
      state.issuance.b['event-envelope'] = slot.publicJwk.kid;
      const encoded = await encodePrivateStore(stored, f.binding);
      try { f.files.bytes!.fill(0); f.files.bytes = Buffer.from(encoded); }
      finally { encoded.fill(0); }
    } finally { clearPrivateStore(stored); }
    await assert.rejects(f.pub.signer('b', 'event-envelope'), code('publisher_issuance_key'));
  } finally { slot.privateDer.fill(0); f.close(); }
});

test('full signed ACK evidence survives a completed rotation; corrupted tokens and excess history fail closed', async () => {
  const a = await fixture('a', ['b']), b = await fixture('b', ['a']);
  let healthy: Buffer | undefined;
  try {
    await b.stage(); const candidate = await a.stage(), rotationId = candidate.input.operationId;
    const first = await ack(a, b, 'staged');
    await a.pub.recordVerifiedAck({ ...await a.expectation(), proof: first });
    await a.pub.activate({ ...await a.expectation(), rotationId });
    const second = await ack(a, b, 'active');
    await a.pub.recordVerifiedAck({ ...await a.expectation(), proof: second });
    await a.pub.switchIssuance({ ...await a.expectation(), rotationId, peer: 'b', activeProof:second });
    healthy = Buffer.from(a.files.bytes!);
    async function alter(change: (state: any) => void) {
      const loaded = await decodePrivateStore(healthy!, a.binding);
      try {
        change(loaded.state); const bytes = await encodePrivateStore(loaded, a.binding);
        try { a.files.bytes!.fill(0); a.files.bytes = Buffer.from(bytes); } finally { bytes.fill(0); }
      } finally { clearPrivateStore(loaded); }
    }
    const loaded = await decodePrivateStore(healthy, a.binding);
    try {
      const state = loaded.state as any;
      assert.equal(state.rotation, null);
      // Compare booleans so a regression cannot dump complete signed proofs.
      assert.equal(state.lastRotation.acks.b.staged.requestToken === first.requestToken, true);
      assert.equal(state.lastRotation.acks.b.active.responseToken === second.responseToken, true);
    } finally { clearPrivateStore(loaded); }
    await alter(state => { state.lastRotation.acks.b.active.responseToken += 'A'; });
    await assert.rejects(a.pub.inspectLocal(), code('publisher_proof_digest'));
    await alter(state => { state.lastRotation.publications.active = Array.from({ length: 32 }, () => state.lastRotation.active); });
    await assert.rejects(a.pub.inspectLocal(), code('publisher_publication_limit'));
    await alter(state => { state.lastRotation.acks.b.active.binding.digest = '0'.repeat(64); });
    await assert.rejects(a.pub.inspectLocal(), code('publisher_proof_request'));
  } finally { healthy?.fill(0); a.close(); b.close(); }
});


async function completeRotation(publisher:Fixture,peer:Fixture) {
 const staged=await publisher.stage(),rotationId=staged.input.operationId;
 await publisher.pub.recordVerifiedAck({...await publisher.expectation(),proof:await ack(publisher,peer,'staged')});
 await publisher.pub.activate({...await publisher.expectation(),rotationId});
 await publisher.pub.recordVerifiedAck({...await publisher.expectation(),proof:await ack(publisher,peer,'active')});
 await publisher.pub.switchIssuance({...await publisher.expectation(),rotationId,peer:peer.issuer,activeProof:await ack(publisher,peer,'active')});
 return staged.slot.publicJwk.kid;
}

test('explicit 24-hour retirement pruning frees the four-key capacity without revocation or key regeneration',async()=>{
 const a=await fixture('a',['b']),b=await fixture('b',['a']),prepared=await generatePrivateSlot('operational');
 try{
  await b.stage();const issued:string[]=[];
  for(let i=0;i<4;i++){
   issued.push(await completeRotation(a,b));
   if(i)await a.pub.retire({...await a.expectation(),kid:issued[i-1]!});
  }
  const before=await a.pub.inspect(),oldest=issued[0]!,history=before.retirements[oldest]!;
  assert.equal(before.snapshot.keys.length,4);assert.equal(Object.keys(before.retirements).length,3);
  const stageInput={...await a.expectation(),slot:prepared,purposes:['event-envelope' as const],peers:['b']};
  await assert.rejects(a.pub.stage(stageInput),code('publisher_rotation_busy'));
  const input={...await a.expectation(),kid:oldest},writes=a.files.writes;
  // A wall jump alone is insufficient even when a synthetic clock says trusted.
  a.clock.value.wallTimeMs=history.retainUntilWallMs;
  await assert.rejects(a.pub.pruneRetired(input),code('publisher_retention_pending'));
  a.clock.value.wallTimeMs=history.retainUntilWallMs-1;
  a.clock.value.monotonicMs=history.retiredAtMonotonicMs+RETIRING_KEY_RETENTION_MS;
  await assert.rejects(a.pub.pruneRetired(input),code('publisher_retention_pending'));
  assert.equal(a.files.writes,writes);assert.deepEqual((await a.pub.inspect()).retirements[oldest],history);
  a.clock.value.wallTimeMs=history.retainUntilWallMs;
  a.files.failAfter=true;await assert.rejects(a.pub.pruneRetired(input),StateFileError);
  assert.equal((await a.pub.pruneRetired(input)).outcome,'confirmed');assert.equal(a.files.writes,writes+1);
  const pruned=await a.pub.inspect();assert.equal(pruned.snapshot.keys.length,3);assert.equal(pruned.retirements[oldest],undefined);
  assert.equal(pruned.snapshot.revokedKids.includes(oldest),false);assert.equal(pruned.issuance.b!['event-envelope'],issued[3]);
  const staged=await a.pub.stage({...await a.expectation(),slot:prepared,purposes:['event-envelope'],peers:['b']});
  assert.equal(staged.snapshot.keys.length,4);assert.equal(staged.snapshot.keys.some(key=>key.publicKey.kid===prepared.publicJwk.kid),true);
 }finally{prepared.privateDer.fill(0);a.close();b.close();}
});

test('retirement deadlines are immutable and pruning requires trusted time through the final CAS boundary',async()=>{
 const a=await fixture('a',['b']),b=await fixture('b',['a']);let healthy:Buffer|undefined;
 try{
  await b.stage();const old=await completeRotation(a,b);await completeRotation(a,b);
  a.clock.value.wallTimeTrusted=false;await assert.rejects(a.pub.retire({...await a.expectation(),kid:old}),code('time_uncertain'));
  a.clock.value.wallTimeTrusted=true;await a.pub.retire({...await a.expectation(),kid:old});
  const retired=await a.pub.inspect(),history=retired.retirements[old]!;
  await assert.rejects(a.pub.retire({...await a.expectation(),kid:old}),code('publisher_retirement_invalid'));
  assert.deepEqual((await a.pub.inspect()).retirements[old],history);
  healthy=Buffer.from(a.files.bytes!);const state=await decodePrivateStore(healthy,a.binding);
  try{
   (state.state.retirements as any)[old].retainUntilWallMs--;
   const corrupt=await encodePrivateStore(state,a.binding);try{a.files.bytes!.fill(0);a.files.bytes=Buffer.from(corrupt);}finally{corrupt.fill(0);}
  }finally{clearPrivateStore(state);}
  await assert.rejects(a.pub.inspectLocal(),code('publisher_retirement_time_invalid'));
  a.files.bytes!.fill(0);a.files.bytes=Buffer.from(healthy);
  a.clock.advance(RETIRING_KEY_RETENTION_MS);const input={...await a.expectation(),kid:old},writes=a.files.writes;
  const original=a.clock.read.bind(a.clock);let reads=0;
  a.clock.read=()=>{const value=original();if(++reads>=2)value.wallTimeTrusted=false;return value;};
  await assert.rejects(a.pub.pruneRetired(input),code('time_uncertain'));assert.equal(a.files.writes,writes);a.clock.read=original;
  // A new boot does not inherit its predecessor's monotonic elapsed time.
  a.clock.value.bootId='new-fixture-boot';a.clock.value.monotonicMs=100;a.clock.value.wallTimeTrusted=false;
  await assert.rejects(a.pub.pruneRetired(input),code('time_uncertain'));assert.equal(a.files.writes,writes);
  a.clock.value.wallTimeTrusted=true;assert.equal((await a.pub.pruneRetired(input)).outcome,'committed');
  assert.equal((await a.pub.readPublic()).keys.some(key=>key.publicKey.kid===old),false);
 }finally{healthy?.fill(0);a.close();b.close();}
});

test('PQ-only requires the exact trusted directional inventory and an active pointer for every purpose',async()=>{
 const a=await fixture('a',['b'],['event-envelope','client-assertion']),b=await fixture('b',['a']);
 try{
  await b.stage();await completeRotation(a,b);
  const unchanged=hash(a.files.bytes!);
  await assert.rejects(a.pub.raisePolicy({...await a.expectation(),peer:'b',policy:'pq_only',inUsePurposes:['event-envelope']}),code('publisher_purpose_policy_mismatch'));
  await assert.rejects(a.pub.raisePolicy({...await a.expectation(),peer:'b',policy:'pq_only',inUsePurposes:['event-envelope','client-assertion']}),code('publisher_ack2_required'));
  assert.equal(hash(a.files.bytes!),unchanged);assert.equal(a.floor.value.peers.b!.policy,'both');
  const staged=await a.stage(['event-envelope','client-assertion']),rotationId=staged.input.operationId;
  await a.pub.recordVerifiedAck({...await a.expectation(),proof:await ack(a,b,'staged')});await a.pub.activate({...await a.expectation(),rotationId});
  await a.pub.recordVerifiedAck({...await a.expectation(),proof:await ack(a,b,'active')});await a.pub.switchIssuance({...await a.expectation(),rotationId,peer:'b',activeProof:await ack(a,b,'active')});
  let inventoryReads=0;const originalInventory=a.options.inUsePurposes;
  a.options.inUsePurposes=()=>++inventoryReads===1?['event-envelope','client-assertion']:['event-envelope'];
  const beforeRaise=hash(a.files.bytes!);await assert.rejects(a.pub.raisePolicy({...await a.expectation(),peer:'b',policy:'pq_only',inUsePurposes:['client-assertion','event-envelope']}),code('publisher_purpose_policy_mismatch'));
  assert.equal(hash(a.files.bytes!),beforeRaise);a.options.inUsePurposes=originalInventory;
  await a.pub.raisePolicy({...await a.expectation(),peer:'b',policy:'pq_only',inUsePurposes:['client-assertion','event-envelope']});
  assert.equal(a.floor.value.peers.b!.policy,'pq_only');assert.equal((await a.pub.signer('b','client-assertion')).kind,'pq');
 }finally{a.close();b.close();}
});

test('lost floor CAS and old in-flight snapshots reload once, while real stored rollback still rejects',async()=>{
 const f=await fixture('a',['b']);let future:Buffer|undefined;
 try{
  f.files.failAfter=true;await assert.rejects(f.stage(),StateFileError);
  const saved=f.floor.compareAndSwap.bind(f.floor);let entered=0,release!:()=>void;
  const wait=new Promise<void>(resolve=>release=resolve);
  f.floor.compareAndSwap=async(generation,value)=>{if(++entered===2)release();await wait;return saved(generation,value);};
  const book=new ChallengeBook(),challenge=book.issue('a','b',f.clock.read()).request;
  const [publicView,token,view]=await Promise.all([f.pub.readPublic(),f.pub.answerChallenge(challenge),f.pub.inspect()]);
  assert.equal(publicView.revision,'2');assert.equal(view.snapshot.revision,'2');assert.equal(decodeProtectedHeader(token).alg,'ML-DSA-87');assert(entered>=2);
  f.floor.compareAndSwap=saved;future=Buffer.from(f.files.bytes!);f.files.bytes!.fill(0);f.files.bytes=Buffer.from(f.prepared);
  const read=f.files.read.bind(f.files);let oldRead=true;
  f.files.read=()=>{const value=read();if(oldRead){oldRead=false;f.files.bytes!.fill(0);f.files.bytes=Buffer.from(future!);}return value;};
  assert.equal((await f.pub.readPublic()).revision,'2');f.files.read=read;
  f.files.bytes!.fill(0);f.files.bytes=Buffer.from(f.prepared);
  await assert.rejects(f.pub.readPublic(),code('directory_revision_rollback'));
 }finally{future?.fill(0);f.close();}
});

test('revocation blocks issuance under both, persists the floor immediately, and exact retry repairs a failed floor barrier',async()=>{
 const a=await fixture('a',['b']),b=await fixture('b',['a']);
 try{
  await b.stage();const old=await completeRotation(a,b),selected=await a.pub.signer('b','event-envelope');
  const input={...await a.expectation(),kid:old},writes=a.files.writes;
  a.floor.fail=true;await assert.rejects(a.pub.revoke(input),StateFileError);assert.equal(a.files.writes,writes+1);
  a.floor.fail=false;assert.equal((await a.pub.revoke(input)).outcome,'confirmed');assert.equal(a.files.writes,writes+1);
  assert.equal(a.floor.value.revokedKids.includes(old),true,'success cannot return before the tombstone floor is durable');
  assert.equal(a.floor.value.peers.b!.policy,'both');
  assert.deepEqual((await a.pub.inspect()).issuance.b!['event-envelope'],{blocked:old});
  await assert.rejects(a.pub.signer('b','event-envelope'),code('publisher_issuance_blocked'));await assert.rejects(selected.assertCurrent());
  const replacement=await completeRotation(a,b);const current=await a.pub.signer('b','event-envelope');assert.equal(current.kind,'pq');
  if(current.kind==='pq')assert.equal(current.kid,replacement);
 }finally{a.close();b.close();}
});

test('a pruned public kid can later be tombstoned for sessions without an operational private key',async()=>{
 const a=await fixture('a',['b']),b=await fixture('b',['a']);
 try{
  await b.stage();const old=await completeRotation(a,b);await completeRotation(a,b);
  await a.pub.retire({...await a.expectation(),kid:old});a.clock.advance(RETIRING_KEY_RETENTION_MS);
  await a.pub.pruneRetired({...await a.expectation(),kid:old});assert.equal(a.floor.value.revokedKids.includes(old),false);
  await a.pub.revoke({...await a.expectation(),kid:old});assert.equal(a.floor.value.revokedKids.includes(old),true);
  await assert.rejects(a.pub.revoke({...await a.expectation(),kid:a.root.publicJwk.kid}),code('publisher_directory_key_revocation_denied'));
 }finally{a.close();b.close();}
});

test('encoded ciphertext is decoded with the current explicit KEK before the private CAS',async t=>{
 const f=await fixture('a',['b'],['event-envelope'],true),slot=await generatePrivateSlot('operational');
 try{
  const input={...await f.expectation(),slot,purposes:['event-envelope' as const],peers:['b']},before=hash(f.files.bytes!),writes=f.files.writes;
  const original=crypto.createCipheriv.bind(crypto) as (...args:any[])=>any;
  t.mock.method(crypto,'createCipheriv',(...args:any[])=>{const cipher=original(...args);f.sealingKey!.fill(0);return cipher;});
  await assert.rejects(f.pub.stage(input),StateFileError);assert.equal(f.files.writes,writes);assert.equal(hash(f.files.bytes!),before);
 }finally{slot.privateDer.fill(0);f.close();}
});

async function fullyIssue(publisher:Fixture,peers:Fixture[]) {
 const staged=await publisher.stage(),rotationId=staged.input.operationId;
 for(const peer of peers)await publisher.pub.recordVerifiedAck({...await publisher.expectation(),proof:await ack(publisher,peer,'staged')});
 await publisher.pub.activate({...await publisher.expectation(),rotationId});
 for(const peer of peers){await publisher.pub.recordVerifiedAck({...await publisher.expectation(),proof:await ack(publisher,peer,'active')});await publisher.pub.switchIssuance({...await publisher.expectation(),rotationId,peer:peer.issuer,activeProof:await ack(publisher,peer,'active')});}
 return staged.slot.publicJwk.kid;
}
async function publicationAudit(f:Fixture){const store=await decodePrivateStore(f.files.bytes!,f.binding);try{
 const rotation=store.state.rotation as any,identity=(value:any)=>value.revision+':'+value.digest;
 return{all:[...rotation.publications.staged,...rotation.publications.active].map(identity) as string[],
  protected:[identity(rotation.staged),identity(rotation.active),...Object.values(rotation.acks).flatMap((row:any)=>[identity(row.staged.binding),identity(row.active.binding)])] as string[],
  proofHashes:Object.values(rotation.acks).flatMap((row:any)=>[row.staged.responseHash,row.active.responseHash]) as string[]};
}finally{clearPrivateStore(store);}}

test('security revoke at32 publications preserves all18 protected descriptors; ordinary mutation and33rd tombstone refuse',async()=>{
 const peers=await Promise.all(Array.from({length:8},(_,i)=>fixture('b'+i,['a']))),a=await fixture('a',peers.map(peer=>peer.issuer));
 const target=(n:number)=>createHash('sha256').update('synthetic-revocation-'+n).digest('base64url');
 try{
  for(const peer of peers)await peer.stage();const old=await fullyIssue(a,peers);
  const staged=await a.stage(),rotationId=staged.input.operationId;let revokeIndex=0;
  for(const peer of peers){await a.pub.revoke({...await a.expectation(),kid:target(revokeIndex++)});await a.pub.recordVerifiedAck({...await a.expectation(),proof:await ack(a,peer,'staged')});}
  await a.pub.activate({...await a.expectation(),rotationId});
  for(const peer of peers){await a.pub.revoke({...await a.expectation(),kid:target(revokeIndex++)});await a.pub.recordVerifiedAck({...await a.expectation(),proof:await ack(a,peer,'active')});}
  await a.pub.revoke({...await a.expectation(),kid:target(revokeIndex++)});const unsaved=await ack(a,peers[0]!,'active');
  for(let i=0;i<13;i++)await a.pub.revoke({...await a.expectation(),kid:target(revokeIndex++)});
  const before=await publicationAudit(a);assert.equal(before.all.length,32);assert.equal(new Set(before.protected).size,18);assert.equal(a.floor.value.revokedKids.length,30);
  const unchanged=hash(a.files.bytes!);await assert.rejects(a.pub.raisePolicy({...await a.expectation(),peer:peers[0]!.issuer,policy:'pq_only',inUsePurposes:['event-envelope']}),code('publisher_publication_limit'));assert.equal(hash(a.files.bytes!),unchanged);
  await a.pub.revoke({...await a.expectation(),kid:old});const after=await publicationAudit(a);
  assert.equal(after.all.length,32);assert.equal(before.protected.every(value=>after.all.includes(value)),true);assert.deepEqual(after.proofHashes,before.proofHashes);
  assert.equal(after.all.includes(unsaved.binding.revision+':'+unsaved.binding.digest),false);
  await assert.rejects(a.pub.recordVerifiedAck({...await a.expectation(),proof:unsaved}),code('publisher_ack_binding'));
  assert.equal(a.floor.value.revokedKids.includes(old),true);assert.equal(a.floor.value.peers[peers[0]!.issuer]!.policy,'both');
  await a.pub.revoke({...await a.expectation(),kid:target(revokeIndex++)});assert.equal(a.floor.value.revokedKids.length,32);
  const full=hash(a.files.bytes!);await assert.rejects(a.pub.revoke({...await a.expectation(),kid:target(revokeIndex++)}),code('publisher_revocation_capacity'));assert.equal(hash(a.files.bytes!),full);
 }finally{a.close();for(const peer of peers)peer.close();}
});


test('pointer switch requires a fresh-directory branded active ACK and atomically replaces historical ACK2',async()=>{
 const a=await fixture('a',['b']),b=await fixture('b',['a']);
 try{
  await b.stage();const staged=await a.stage(),rotationId=staged.input.operationId;
  await a.pub.recordVerifiedAck({...await a.expectation(),proof:await ack(a,b,'staged')});await a.pub.activate({...await a.expectation(),rotationId});
  const cached=await directory(b,a);a.clock.advance(1);
  const historical=await ack(a,b,'active',cached);await a.pub.recordVerifiedAck({...await a.expectation(),proof:historical});
  const unchanged=hash(a.files.bytes!);
  await assert.rejects(a.pub.switchIssuance({...await a.expectation(),rotationId,peer:'b',activeProof:historical}),code('readiness_directory_not_refreshed'));
  const fresh=await ack(a,b,'active');
  await assert.rejects(a.pub.switchIssuance({...await a.expectation(),rotationId,peer:'b',activeProof:JSON.parse(JSON.stringify(fresh))}),code('readiness_proof_not_verified'));
  assert.equal(hash(a.files.bytes!),unchanged);
  const input={...await a.expectation(),rotationId,peer:'b',activeProof:fresh},writes=a.files.writes;
  await a.pub.switchIssuance(input);assert.equal(a.files.writes,writes+1);assert.equal((await a.pub.switchIssuance(input)).outcome,'confirmed');assert.equal(a.files.writes,writes+1);
  const saved=await decodePrivateStore(a.files.bytes!,a.binding);try{
   assert.equal((saved.state.lastRotation as any).acks.b.active.responseHash,fresh.responseHash);
   assert.equal((saved.state.issuance as any).b['event-envelope'],staged.slot.publicJwk.kid);
  }finally{clearPrivateStore(saved);}
 }finally{a.close();b.close();}
});

test('stale-boot, aged, obsolete-revision and expiry-during-encoding ACKs cannot switch pointers',async t=>{
 const a=await fixture('a',['b']),b=await fixture('b',['a']);
 try{
  await b.stage();const staged=await a.stage(),rotationId=staged.input.operationId;
  await a.pub.recordVerifiedAck({...await a.expectation(),proof:await ack(a,b,'staged')});await a.pub.activate({...await a.expectation(),rotationId});
  const fresh=await ack(a,b,'active'),input={...await a.expectation(),rotationId,peer:'b',activeProof:fresh},before=hash(a.files.bytes!);
  const originalBoot=a.clock.value.bootId;a.clock.value.bootId='new-boot';await assert.rejects(a.pub.switchIssuance(input),code('publisher_switch_proof_stale'));a.clock.value.bootId=originalBoot;
  a.clock.advance(30001);await assert.rejects(a.pub.switchIssuance(input),code('publisher_switch_proof_stale'));assert.equal(hash(a.files.bytes!),before);
  const nextProof=await ack(a,b,'active');await a.pub.revoke({...await a.expectation(),kid:createHash('sha256').update('revision-change').digest('base64url')});
  await assert.rejects(a.pub.switchIssuance({...await a.expectation(),rotationId,peer:'b',activeProof:nextProof}),code('publisher_switch_proof_binding'));
  const current=await ack(a,b,'active'),currentInput={...await a.expectation(),rotationId,peer:'b',activeProof:current},writes=a.files.writes;
  const read=a.clock.read.bind(a.clock);let reads=0;t.mock.method(a.clock,'read',()=>{const value=read();if(++reads>=3)value.monotonicMs+=30001;return value;});
  await assert.rejects(a.pub.switchIssuance(currentInput),code('publisher_switch_proof_stale'));assert.equal(a.files.writes,writes);
 }finally{a.close();b.close();}
});
