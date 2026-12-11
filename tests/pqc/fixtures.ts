import { generateKeyPair, exportJWK } from 'jose';
import { publicKeyFromMaterial } from '../../src/pqc/publicKey.js';
import { assertBusinessClock } from '../../src/pqc/clock.js';
import { ChallengeBook } from '../../src/pqc/challenge.js';
import { advancePublisherFloor } from '../../src/pqc/policy.js';
import { signDirectoryReply, verifyDirectoryReply } from '../../src/pqc/directory.js';
import type { ClockGuard, ClockReading, DirectoryLease, DirectorySnapshot, TrustFloor, TrustFloorStore } from '../../src/pqc/types.js';

export async function material() {
  const directory = await generateKeyPair('ML-DSA-87');
  const operational = await generateKeyPair('ML-DSA-65');
  const directoryJwk = await exportJWK(directory.publicKey);
  const operationalJwk = await exportJWK(operational.publicKey);
  return {
    directory, operational,
    directoryPublic: publicKeyFromMaterial({ kty: directoryJwk.kty, alg: directoryJwk.alg, pub: directoryJwk.pub }, 'directory'),
    operationalPublic: publicKeyFromMaterial({ kty: operationalJwk.kty, alg: operationalJwk.alg, pub: operationalJwk.pub }, 'operational'),
  };
}

export class FixtureClock implements ClockGuard {
  value: ClockReading = { bootId: 'fixture-boot', monotonicMs: 1000, wallTimeMs: 1_800_000_000_000, wallTimeTrusted: true };
  read() { return { ...this.value }; }
  assertBusinessTime(_issuer: string, lease: DirectoryLease) {
    return assertBusinessClock(this.read(), lease, { lowerBoundMs: 0, bootId: 'other-boot', monotonicMs: 0 });
  }
  advance(ms: number) { this.value.monotonicMs += ms; this.value.wallTimeMs += ms; }
}

export class MemoryFloors implements TrustFloorStore {
  floor: TrustFloor | null = null;
  generation = '0';
  failWrites = false;
  reads = 0;
  writes = 0;
  async read(_issuer: string) { this.reads++; return { generation: this.generation, floor: this.floor }; }
  async compareAndSwap(_issuer: string, expected: string, next: TrustFloor) {
    this.writes++;
    if (this.failWrites) throw new Error('Synthetic durable write failure');
    if (expected !== this.generation) return false;
    this.floor = structuredClone(next);
    this.generation = String(BigInt(this.generation) + 1n);
    return true;
  }
}

export function snapshot(keys: Awaited<ReturnType<typeof material>>): DirectorySnapshot {
  return { version: 1, issuer: 'https://issuer.example', anchorEpoch: '1', revision: '1',
    keys: [{ publicKey: keys.operationalPublic, state: 'active', purposes: ['key-readiness', 'event-envelope', 'oidc-id-token'] }],
    peers: { account: { policy: 'both' } }, revokedKids: [] };
}

export async function verifiedFixture(keys: Awaited<ReturnType<typeof material>>, value = snapshot(keys), clock = new FixtureClock(), requester = 'account', serving = { build: 'fixture-build', instance: 'fixture-instance' }) {
  const book = new ChallengeBook();
  const pending = book.issue(value.issuer, requester, clock.read());
  const signer = { issuer: value.issuer, anchorEpoch: value.anchorEpoch, publicKey: keys.directoryPublic, key: keys.directory.privateKey, serving };
  const token = await signDirectoryReply(value, pending.request, signer, advancePublisherFloor(null, value), Math.floor(clock.value.wallTimeMs / 1000));
  clock.advance(10);
  const context = { anchor: { issuer: value.issuer, epoch: value.anchorEpoch, publicKey: keys.directoryPublic }, pending, challenges: book, clock };
  const verified = await verifyDirectoryReply(token, context);
  return { verified, token, context, clock, signer, book };
}
