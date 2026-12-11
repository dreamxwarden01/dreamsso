import { randomUUID, createHash } from 'node:crypto';
import { LocalPublisher, initialPublisherState, type PublisherFloor, type MutationInput } from '../../src/pqc/localPublisher.js';
import { generatePrivateSlot, encodePrivateStore, clearPrivateStore, type PrivateStore, type PrivateBinding, type PrivateSlot } from '../../src/pqc/privateStore.js';
import { canonicalDigest } from '../../src/pqc/canonical.js';
import { StateFileError } from '../../src/pqc/stateFile.js';
import { ChallengeBook } from '../../src/pqc/challenge.js';
import { verifyDirectoryReply } from '../../src/pqc/directory.js';
import { persistReceiverFloor } from '../../src/pqc/policy.js';
import { beginReadiness, verifyReadinessRequest, signReadinessReply, verifyReadinessReply } from '../../src/pqc/readiness.js';
import { PreparedRotationStore, type PreparedRotationIO } from '../../src/pqc/preparedRotation.js';
import { RotationDriver } from '../../src/pqc/rotationDriver.js';
import { FixtureClock, MemoryFloors } from './fixtures.js';
import type { TrustFloor, DirectorySnapshot, SignaturePurpose } from '../../src/pqc/types.js';

const hash = (value: Buffer) => createHash('sha256').update(value).digest('hex');
export class RotationFiles implements PreparedRotationIO {
  bytes: Buffer | undefined; writes = 0; failAfter = false; failBefore = false;
  read() { return this.bytes ? { bytes: Buffer.from(this.bytes), digest: hash(this.bytes) } : null; }
  async compareAndSwap(_file: string, expected: string | null, bytes: Buffer) {
    if (this.failBefore) { this.failBefore = false; throw new StateFileError('state_unavailable'); }
    if (expected === null ? this.bytes !== undefined : !this.bytes || hash(this.bytes) !== expected) throw new StateFileError('state_conflict');
    this.bytes?.fill(0); this.bytes = Buffer.from(bytes); this.writes++;
    if (this.failAfter) { this.failAfter = false; throw new StateFileError('state_unavailable'); }
  }
}
class Floor implements PublisherFloor {
  file = '/synthetic/publisher-floor'; generation = '0';
  binding: PublisherFloor['binding']; value: TrustFloor;
  constructor(issuer: string, storeId: string) {
    this.binding = { issuer, storeId, kind: 'publisher-floor' };
    this.value = { version: 1, issuer, anchorEpoch: '1', revision: '0', contentDigest: null, peers: {}, revokedKids: [] };
  }
  read() { return { generation: this.generation, value: structuredClone(this.value), digest: canonicalDigest(this.value) }; }
  async compareAndSwap(generation: string, value: TrustFloor) {
    if (generation !== this.generation) return false;
    this.value = structuredClone(value); this.generation = String(BigInt(generation) + 1n); return true;
  }
}
export async function publisherFixture(issuer: string, peers: string[]) {
  const root = await generatePrivateSlot('directory'), storeId = randomUUID(), files = new RotationFiles(), floor = new Floor(issuer, storeId), clock = new FixtureClock();
  const snapshot: DirectorySnapshot = { version: 1, issuer, anchorEpoch: '1', revision: '1', keys: [],
    peers: Object.fromEntries(peers.map(peer => [peer, { policy: 'legacy' as const }])), revokedKids: [] };
  const binding: PrivateBinding = { issuer, storeId, sealing: { mode: 'os-protected' } };
  const store: PrivateStore = { version: 1, issuer, storeId, generation: '0', state: initialPublisherState(snapshot), slots: [root] };
  const serving = { build: 'synthetic-build', instance: 'instance-' + issuer };
  const options = { file: '/synthetic/private-store', binding, anchorPin: { storeId, anchor: { issuer, epoch: '1', publicKey: root.publicJwk } },
    inUsePurposes: () => ['event-envelope'] as const,
    publisherFloor: floor, clock, serving, io: { compareAndSwap: files.compareAndSwap.bind(files),
      read() { const value = files.read(); if (!value) throw new StateFileError('state_unavailable'); return value; } },
    channelForPurpose: (purpose: SignaturePurpose) => purpose === 'key-readiness' ? 'readiness' as const
      : purpose.startsWith('oidc-') || purpose === 'client-assertion' ? 'oidc' as const : 'backchannel-v2' as const };
  const prepared = await encodePrivateStore(store, binding), pub = new LocalPublisher(options);
  await LocalPublisher.provision(options, prepared);
  const slots: PrivateSlot[] = [];
  async function expectation(): Promise<MutationInput> { const current = await pub.inspect(); return { operationId: randomUUID(), expectedGeneration: current.generation, expectedDigest: current.digest }; }
  async function stage(allowed: SignaturePurpose[] = ['event-envelope'], targets = peers) {
    const slot = await generatePrivateSlot('operational'); slots.push(slot);
    const input = { ...await expectation(), slot, purposes: allowed, peers: targets };
    return { slot, input, result: await pub.stage(input) };
  }
  return { issuer, options, files, floor, clock, pub, serving, root, prepared, binding, expectation, stage,
    close() { files.bytes?.fill(0); prepared.fill(0); clearPrivateStore(store); for (const slot of slots) slot.privateDer.fill(0); } };
}
type Fixture = Awaited<ReturnType<typeof publisherFixture>>;
async function directory(publisher: Fixture, requester: Fixture) {
  const challenges = new ChallengeBook(), pending = challenges.issue(publisher.issuer, requester.issuer, requester.clock.read());
  const token = await publisher.pub.answerChallenge(pending.request);
  return verifyDirectoryReply(token, { anchor: publisher.options.anchorPin.anchor, pending, challenges, clock: requester.clock });
}
export async function signedAck(publisher: Fixture, peer: Fixture, phase: 'staged' | 'active') {
  const own = await publisher.pub.readPublic(), selected = await publisher.pub.signer(peer.issuer, 'key-readiness');
  if (selected.kind !== 'pq') throw Error('fixture');
  const book = new ChallengeBook(), pending = await beginReadiness(own, publisher.floor.read().value,
    { issuer: publisher.issuer, publicKey: selected.permission.key!.publicKey, key: selected.key }, peer.issuer, phase, publisher.serving, book, publisher.clock);
  await selected.assertCurrent();
  const incoming = await directory(publisher, peer), receiverFloors = new MemoryFloors();
  await persistReceiverFloor(incoming, receiverFloors, peer.clock);
  const request = await verifyReadinessRequest(pending.requestToken, { directory: incoming, floors: receiverFloors, clock: peer.clock,
    expectedIssuer: publisher.issuer, expectedAudience: peer.issuer, expectedRequester: publisher.serving });
  const responder = await peer.pub.signer(publisher.issuer, 'key-readiness');
  if (responder.kind !== 'pq') throw Error('fixture');
  const response = await signReadinessReply(request, await peer.pub.readPublic(), peer.floor.read().value,
    { issuer: peer.issuer, publicKey: responder.permission.key!.publicKey, key: responder.key }, peer.serving);
  await responder.assertCurrent();
  const remote = await directory(peer, publisher), responseFloors = new MemoryFloors();
  await persistReceiverFloor(remote, responseFloors, publisher.clock);
  return verifyReadinessReply(response, { pending, challenges: book, directory: remote, floors: responseFloors, clock: publisher.clock, expectedResponder: peer.serving });
}
export async function rotationFixture() {
  const a = await publisherFixture('a', ['b', 'c']), b = await publisherFixture('b', ['a']), c = await publisherFixture('c', ['a']);
  await b.stage(); await c.stage();
  const files = new RotationFiles(), prepared = new PreparedRotationStore('/synthetic/rotation.bin', a.binding, files);
  let generated = 0, ackCalls = 0;
  const options = { publisher: a.pub, prepared,
    generate: async () => { generated++; return generatePrivateSlot('operational'); },
    performReadiness: async (peer: string, phase: 'staged' | 'active') => { ackCalls++; return signedAck(a, peer === 'b' ? b : c, phase); } };
  const driver = new RotationDriver(options);
  return { a, b, c, files, prepared, options, driver, get generated() { return generated; }, get ackCalls() { return ackCalls; },
    async close() { await driver.close(); a.close(); b.close(); c.close(); files.bytes?.fill(0); } };
}
