import { PqRuntime, type RuntimePorts } from '../../src/pqc/runtime.js';
import { signDirectoryReply } from '../../src/pqc/directory.js';
import { advancePublisherFloor, signaturePermission } from '../../src/pqc/policy.js';
import { directoryDigest } from '../../src/pqc/schema.js';
import type { DirectorySnapshot, SignatureContext, SignaturePurpose, TrustFloor, TrustFloorStore } from '../../src/pqc/types.js';
import type { PublisherSelection } from '../../src/pqc/localPublisher.js';
import { FixtureClock, material, verifiedFixture } from './fixtures.js';

export async function runtimePair(RuntimeClass = PqRuntime, rotation?: RuntimePorts['rotation']) {
  const clock = new FixtureClock();
  const nodes = await Promise.all(['https://a.example', 'https://b.example'].map(async issuer => ({ issuer, keys: await material(),
    serving: { build: 'build-' + issuer[8], instance: 'instance-' + issuer[8] },
    snapshot: null as unknown as DirectorySnapshot, floor: null as unknown as TrustFloor,
    runtime: null as unknown as PqRuntime, reads: 0, transports: 0, confirmed: 0,
    receiver: new Map<string, { generation: string; floor: TrustFloor }>(),
    transportOverride: null as null | RuntimePorts['transport'], disposeCalls: 0, failReadinessPost: false, failPublicationRead: false,
    beforeFloorRead: null as null | (() => Promise<void>) })));
  const channel = (purpose: SignaturePurpose): SignatureContext['channel'] => purpose === 'key-readiness'
    ? 'readiness' : purpose.startsWith('oidc-') || purpose === 'client-assertion' ? 'oidc' : 'backchannel-v2';
  for (const node of nodes) {
    const peer = nodes.find(value => value !== node)!;
    node.snapshot = { version: 1, issuer: node.issuer, anchorEpoch: '1', revision: '1',
      keys: [{ publicKey: node.keys.operationalPublic, state: 'active', purposes: ['key-readiness', 'oidc-id-token', 'event-envelope', 'key-control'] }],
      peers: { [peer.issuer]: { policy: 'both' } }, revokedKids: [] };
    node.floor = advancePublisherFloor(null, node.snapshot);
  }
  for (const node of nodes) {
    const peer = nodes.find(value => value !== node)!;
    node.receiver.set(peer.issuer, { generation: '1', floor: structuredClone(peer.floor) });
    const floors: TrustFloorStore = {
      read: async issuer => {
        await node.beforeFloorRead?.();
        return issuer === node.issuer ? { generation: '1', floor: node.floor } : structuredClone(node.receiver.get(issuer)!);
      },
      compareAndSwap: async (issuer, expected, floor) => {
        const previous = node.receiver.get(issuer)!;
        if (previous.generation !== expected) return false;
        node.receiver.set(issuer, { generation: String(BigInt(expected) + 1n), floor: structuredClone(floor) }); return true;
      } };
    const signer = async (peerIssuer: string, purpose: SignaturePurpose): Promise<PublisherSelection> => {
      const { verified } = await verifiedFixture(node.keys, node.snapshot, clock, peerIssuer, node.serving);
      const context = { peer: peerIssuer, purpose, operation: 'sign', channel: channel(purpose),
        algorithm: 'ML-DSA-65', kid: node.keys.operationalPublic.kid } as const;
      const permission = await signaturePermission(verified, floors, context, clock);
      return { kind: 'pq', algorithm: 'ML-DSA-65', kid: node.keys.operationalPublic.kid, key: node.keys.operational.privateKey,
        permission, assertCurrent: async () => {
          if (purpose === 'key-readiness' && node.failReadinessPost) throw Error('Synthetic post-sign failure');
          await signaturePermission(verified, floors, context, clock);
        } };
    };
    const publisher = {
      inspectLocal: async () => { node.reads++; return { generation: '1', digest: 'a'.repeat(64), snapshot: node.snapshot, reconciliation: 'serve' as const }; },
      readPublic: async () => { if (node.failPublicationRead) throw Error('Synthetic unreconciled publisher floor'); return node.snapshot; },
      answerChallenge: async (challenge: any) => signDirectoryReply(node.snapshot, challenge, {
        issuer: node.issuer, anchorEpoch: '1', publicKey: node.keys.directoryPublic, key: node.keys.directory.privateKey,
        serving: node.serving }, node.floor, Math.floor(clock.value.wallTimeMs / 1000)),
      signer, invalidateDirectoryCache() {}, privateFixtureMarker: 'SECRET_FIXTURE_NOT_PUBLIC',
    };
    node.runtime = new RuntimeClass({ ...(rotation ? { rotation } : {}),
      serviceProfile: node === nodes[0] ? 'sso' : 'account',
      config: { version: 1, issuer: node.issuer, storeId: '11111111-1111-4111-8111-111111111111',
        ownAnchor: { issuer: node.issuer, epoch: '1', publicKey: node.keys.directoryPublic },
        peers: [{ issuer: peer.issuer, anchor: { issuer: peer.issuer, epoch: '1', publicKey: peer.keys.directoryPublic }, origin: peer.issuer }],
        privateSealing: 'os-protected', bootstrapAssurance: 'local-filesystem' }, origin: node.issuer, serving: node.serving,
      publisher, publisherFloor: { read: () => ({ generation: '1', value: node.floor, digest: directoryDigest(node.snapshot) }) },
      floors, clock, channelForPurpose: channel, confirmClock: async () => { node.confirmed++; },
      wait: async (milliseconds, signal) => { if (signal.aborted) throw Error('Fixture aborted'); clock.advance(milliseconds); },
      transport: async (url, init) => {
        node.transports++;
        if (node.transportOverride) return node.transportOverride(url, init);
        const target = nodes.find(value => url.startsWith(value.issuer + '/'))!;
        if (url.endsWith('/challenge')) return new Response(await target.runtime.answerChallenge(JSON.parse(String(init.body))), {
          status: 200, headers: { 'content-type': 'application/jose' } });
        if (url.endsWith('/readiness')) return new Response(await target.runtime.answerReadiness(String(init.body)), {
          status: 200, headers: { 'content-type': 'application/jose' } });
        throw new Error('Unexpected fixture route');
      }, dispose: () => { node.disposeCalls++; } });
  }
  return { a: nodes[0]!, b: nodes[1]!, clock,
    publish(node: typeof nodes[number], edit: (snapshot: DirectorySnapshot) => void) {
      const next = structuredClone(node.snapshot); next.revision = String(BigInt(next.revision) + 1n); edit(next);
      node.snapshot = next; node.floor = advancePublisherFloor(node.floor, next);
    }, close: async () => { await Promise.all(nodes.map(node => node.runtime.close())); } };
}
