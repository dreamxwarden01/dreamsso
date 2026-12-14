import type { PqPublicJwk } from './publicKey.js';

export type Counter = string;
/** Directory wire profile, independent of the application backchannel version. */
export type DirectoryVersion = 1 | 2;
export type PeerMode = 'legacy' | 'both' | 'pq_only';
export const SIGNATURE_PURPOSES = [
  'key-readiness', 'oidc-id-token', 'oidc-access-token', 'client-assertion',
  'event-envelope', 'event-receipt', 'access-state-query', 'access-state-reply',
  'verdict', 'key-control',
] as const;
export type SignaturePurpose = typeof SIGNATURE_PURPOSES[number];

export interface KeyEntry {
  publicKey: PqPublicJwk;
  state: 'staged' | 'active' | 'retiring';
  purposes: SignaturePurpose[];
}

/** A published policy is directional: this issuer signs for the named verifier. */
export interface PeerPolicy { policy: PeerMode }

/** Stable content authority. Revision covers keys, policies and tombstones. */
export interface DirectorySnapshot {
  version: DirectoryVersion;
  issuer: string;
  anchorEpoch: Counter;
  revision: Counter;
  keys: KeyEntry[];
  peers: Record<string, PeerPolicy>;
  revokedKids: string[];
}

/** Installed independently; a directory cannot authorize its own new anchor. */
export interface DirectoryAnchor {
  issuer: string;
  epoch: Counter;
  publicKey: PqPublicJwk;
}

export interface ClockReading {
  bootId: string;
  monotonicMs: number;
  wallTimeMs: number;
  wallTimeTrusted: boolean;
}

export interface DirectoryLease {
  bootId: string;
  sentAtMonotonicMs: number;
  receivedAtMonotonicMs: number;
  refreshAtMonotonicMs: number;
  expiresAtMonotonicMs: number;
  publisherTimeSeconds: number;
}

export interface ServingInstance { build: string; instance: string }

/** Linux/OS time policy is an injected adapter; peers on one host are not
 * independent clocks. Directory ingestion itself does not need trusted UTC. */
export interface ClockGuard {
  read(): ClockReading;
  assertBusinessTime(issuer: string, lease: DirectoryLease): ClockReading;
}

export interface VerifiedDirectory {
  snapshot: DirectorySnapshot;
  contentDigest: string;
  signingInputDigest: string;
  lease: DirectoryLease;
  /** Authenticated dynamic wrapper metadata, excluded from stable content digest. */
  serving: ServingInstance;
}

/** Persist outside ordinary DB restore. Generation belongs to the storage CAS,
 * not to the signed content revision. Live cache leases are never persisted. */
export interface TrustFloor {
  version: DirectoryVersion;
  issuer: string;
  anchorEpoch: Counter;
  revision: Counter;
  contentDigest: string | null;
  peers: Record<string, PeerPolicy>;
  revokedKids: string[];
}

export interface TimeFloor {
  lowerBoundMs: number;
  bootId: string;
  monotonicMs: number;
}

export interface FloorRead { generation: Counter; floor: TrustFloor | null }
export interface TrustFloorStore {
  /** Success certifies durable state, not merely bytes visible between rename
   * and parent-directory fsync. Missing/corrupt required files must reject. */
  read(issuer: string): Promise<FloorRead>;
  /** true means the complete durable CAS boundary has finished. */
  compareAndSwap(issuer: string, expectedGeneration: Counter, next: TrustFloor): Promise<boolean>;
}

export interface BootstrapChallenge {
  v: DirectoryVersion;
  nonce: string;
  requester: string;
  issuer: string;
}

export interface PendingChallenge {
  request: BootstrapChallenge;
  requestDigest: string;
  bootId: string;
  sentAtMonotonicMs: number;
  deadlineMonotonicMs: number;
}

export interface SignatureContext {
  peer: string;
  purpose: SignaturePurpose;
  operation: 'sign' | 'verify';
  channel: 'oidc' | 'backchannel-v1' | 'backchannel-v2' | 'readiness';
  algorithm: 'EdDSA' | 'ML-DSA-65';
  kid?: string;
}

/** Key-use permission only; never persist artifact provenance from this object
 * without the artifact's actual signature/claims and a current-policy postcheck. */
export interface SignaturePermission {
  algorithm: 'EdDSA' | 'ML-DSA-65';
  mode: PeerMode;
  issuer: string;
  peer: string;
  purpose: SignaturePurpose;
  revision: Counter;
  anchorEpoch: Counter;
  digest: string;
  key?: KeyEntry;
}

/** ACK1 is for staged content; ACK2 names the active revision. No issuance
 * selector may replace the latter with a generic HTTP/JWKS success. */
export interface ReadinessBinding {
  /** Present only on scoped ACKs, preserving v1 persisted records byte-for-byte. */
  profile?: 2;
  issuer: string;
  peer: string;
  kid: string;
  phase: 'staged' | 'active';
  revision: Counter;
  digest: string;
  nonce: string;
  challengeHash: string;
  responderRevision: Counter;
  responderDigest: string;
  build: string;
  instance: string;
}

/** Wiring port only. Adapters own HTTP, persistence and private-key selection. */
export interface TrustManager {
  refreshDirectory(issuer: string): Promise<VerifiedDirectory>;
  acceptVerifiedDirectory(value: VerifiedDirectory): Promise<TrustFloor>;
  requireSignaturePermission(issuer: string, context: SignatureContext): Promise<SignaturePermission>;
  createBootChallenge(issuer: string, requester: string): PendingChallenge;
  verifyBootProof(token: string, pending: PendingChallenge): Promise<VerifiedDirectory>;
}
