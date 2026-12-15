import {signRequest,viewFor} from './scopedChallenge.js';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { decodeJwt, decodeProtectedHeader } from 'jose';
import { canonicalDigest, canonicalJson } from './canonical.js';
import { ChallengeBook, validateChallenge } from './challenge.js';
import { requireFreshDirectory, validateClockReading } from './clock.js';
import { signDirectoryReply, verifyDirectoryReply, assertPublisherFloor } from './directory.js';
import type { DurableRecord, StateBinding } from './durableState.js';
import { PqcValidationError, requirePqc } from './errors.js';
import { advancePublisherFloor, publisherReconciliation, signaturePermission, validateTrustFloor } from './policy.js';
import { publicKeyForRole } from './publicKey.js';
import { clearPrivateStore, decodePrivateStore, encodePrivateStore, importSlotSigner, validatePrivateSlot,
  PRIVATE_STATE_MAX_BYTES, type PrivateBinding, type PrivateSlot, type PrivateStore } from './privateStore.js';
import { MAX_READINESS_TOKEN_BYTES, readinessRequestType, readinessReplyType,
  requireVerifiedReadinessProof, requireFreshVerifiedReadinessProof, type ReadinessProofRecord } from './readiness.js';
import { compareAndSwapStateFile, readStateFile, StateFileError } from './stateFile.js';
import { counter, digest, directoryDigest, kid, members, principal, record, servingInstance,
  scopedDirectorySnapshot, validateAnchor, validateDirectorySnapshot, MAX_COUNTER, MAX_DIRECTORY_KEYS, MAX_REVOKED_KIDS } from './schema.js';
import { SIGNATURE_PURPOSES, type BootstrapChallenge, type ClockGuard, type DirectoryAnchor,
  type DirectorySnapshot, type ServingInstance, type SignatureContext, type SignaturePermission,
  type SignaturePurpose, type TrustFloor, type TrustFloorStore, type VerifiedDirectory } from './types.js';

export const RETIRING_KEY_RETENTION_MS = 24 * 60 * 60 * 1000;
export const ROLLOUT_GRACE_MS = 24 * 60 * 60 * 1000;
const ROLLOUT_RECEIPT_LIMIT = 64;
const rolloutReceipt = (operationId: string): string => canonicalDigest({ domain:'dreamsso/rollout-operation/v1', operationId });
/** The active public key and the per-RP signing decision are separate.
 * A completed rollout still identifies the key a returning peer must prove. */
export interface Rollout {
  operationId: string;
  /** Bounded local history, oldest first. No wire or public status field. */
  recentOperationDigests?: string[];
  kid: string;
  previousKids: string[];
  purposes: SignaturePurpose[];
  startedAtWallMs: number;
  deadlineWallMs: number;
  bootId: string;
  startedAtMonotonicMs: number;
  emergencyKid: string | null;
  complete: boolean;
}
export function rolloutReplayed(rollout: Rollout, id: string): boolean {
  return rollout.recentOperationDigests?.includes(rolloutReceipt(id)) ?? false;
}
export function rolloutExpired(rollout: Rollout, clock: ClockGuard): boolean {
  const now = validateClockReading(clock.read());
  requirePqc(now.wallTimeTrusted && now.wallTimeMs >= rollout.startedAtWallMs, 'time_uncertain');
  const sameBoot = now.bootId === rollout.bootId;
  requirePqc(!sameBoot || now.monotonicMs >= rollout.startedAtMonotonicMs, 'time_uncertain');
  return now.wallTimeMs >= rollout.deadlineWallMs ||
    (sameBoot && now.monotonicMs - rollout.startedAtMonotonicMs >= ROLLOUT_GRACE_MS);
}
export interface RetirementRecord { retiredAtWallMs: number; retainUntilWallMs: number; bootId: string; retiredAtMonotonicMs: number }
export const BUSINESS_PURPOSES = SIGNATURE_PURPOSES.filter(purpose => purpose !== 'key-readiness');
export type IssuancePointer = string | null | { blocked: string };
export type Issuance = Record<string, Partial<Record<SignaturePurpose, IssuancePointer>>>;
export interface RevisionBinding { revision: string; digest: string }
interface Publication extends RevisionBinding {
  /** A scoped proof names a projected digest, never the full publication. */
  scopedDigests?: Record<string, string>;
}
export interface RotationRecord {
  id: string;
  kid: string;
  purposes: SignaturePurpose[];
  peers: string[];
  status: 'staged' | 'active' | 'complete' | 'aborted';
  staged: RevisionBinding;
  active: RevisionBinding | null;
  publications: { staged: Publication[]; active: Publication[] };
  acks: Record<string, { staged: ReadinessProofRecord | null; active: ReadinessProofRecord | null }>;
}
export interface MutationReceipt {
  id: string;
  kind: string;
  requestDigest: string;
  sourceGeneration: string;
  sourceDigest: string;
}
export type PeerChange = 'add' | 'suspend' | 'resume' | 'remove';
export interface PeerMembership { pinsDigest: string; suspended: string[]; removed: string[] }
export function memberState(membership: PeerMembership | undefined, issuer: string) {
  return membership?.removed.includes(issuer) ? 'removed' : membership?.suspended.includes(issuer) ? 'suspended' : 'active';
}
export interface PublisherState extends Record<string, unknown> {
  version: 1;
  snapshot: DirectorySnapshot;
  membership?: PeerMembership;
  issuance: Issuance;
  retirements: Record<string, RetirementRecord>;
  rotation: RotationRecord | null;
  lastRotation: RotationRecord | null;
  rollout?: Rollout;
  lastMutation: MutationReceipt | null;
}
export interface PublisherFloor {
  readonly file: string;
  readonly binding: StateBinding;
  read(): DurableRecord<TrustFloor>;
  compareAndSwap(generation: string, next: TrustFloor): Promise<boolean>;
}
export interface PublisherFileIO {
  read(file: string): { bytes: Buffer; digest: string };
  compareAndSwap(file: string, expected: string | null, bytes: Buffer): Promise<void>;
}
export interface LocalPublisherOptions {
  file: string;
  binding: PrivateBinding;
  anchorPin: { storeId: string; anchor: DirectoryAnchor };
  publisherFloor: PublisherFloor;
  clock: ClockGuard;
  serving: ServingInstance;
  /** Actual configured channel, never inferred from an unverified token. */
  channelForPurpose(purpose: SignaturePurpose): SignatureContext['channel'];
  /** Complete directional inventory from trusted application code, not a request. */
  inUsePurposes(peer: string): readonly SignaturePurpose[];
  /** Trusted IO port for isolated fixtures; production uses the shared durable IO. */
  io?: PublisherFileIO;
}
export interface MutationInput { operationId: string; expectedGeneration: string; expectedDigest: string }
export interface MutationResult {
  outcome: 'committed' | 'confirmed';
  operationId: string;
  generation: string;
  digest: string;
  snapshot: DirectorySnapshot;
}
export type PublisherSelection = {
  kind: 'legacy';
  permission: SignaturePermission;
  assertCurrent(): Promise<void>;
} | {
  kind: 'pq';
  algorithm: 'ML-DSA-65';
  kid: string;
  key: CryptoKey;
  permission: SignaturePermission;
  assertCurrent(): Promise<void>;
};
interface Loaded { store: PrivateStore; state: PublisherState; digest: string }
const hash = (value: string | Buffer) => createHash('sha256').update(value).digest('hex');
const uuid = (value: unknown): value is string => typeof value === 'string'
  && /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(value);
const clone = <T>(value: T): T => JSON.parse(canonicalJson(value, { maxBytes: PRIVATE_STATE_MAX_BYTES }));
const next = (value: string): string => {
  counter(value, true); requirePqc(BigInt(value) < MAX_COUNTER, 'publisher_counter_exhausted');
  return String(BigInt(value) + 1n);
};
function same(left: unknown, right: unknown): boolean {
  return canonicalJson(left, { maxBytes: PRIVATE_STATE_MAX_BYTES }) === canonicalJson(right, { maxBytes: PRIVATE_STATE_MAX_BYTES });
}
function purposes(value: unknown): SignaturePurpose[] {
  requirePqc(Array.isArray(value) && value.length > 0 && value.length <= BUSINESS_PURPOSES.length
    && value.every(item => BUSINESS_PURPOSES.includes(item)) && new Set(value).size === value.length, 'publisher_purposes_invalid');
  return [...value].sort();
}
function revision(value: unknown): RevisionBinding {
  members(value, ['revision', 'digest'], 'publisher_revision_shape');
  return { revision: counter(value.revision), digest: digest(value.digest) };
}
function publication(value: unknown, peers: readonly string[]): Publication {
  if (!record(value) || !Object.hasOwn(value, 'scopedDigests')) return revision(value);
  members(value, ['revision', 'digest', 'scopedDigests'], 'publisher_publication_shape');
  requirePqc(record(value.scopedDigests), 'publisher_publication_shape');
  const scopedDigests: Record<string, string> = Object.create(null);
  for (const [peer, id] of Object.entries(value.scopedDigests)) {
    requirePqc(peers.includes(peer), 'publisher_publication_peer');
    scopedDigests[peer] = digest(id);
  }
  return { revision: counter(value.revision), digest: digest(value.digest), scopedDigests };
}
function sameRevision(a: RevisionBinding, b: RevisionBinding): boolean {
  return a.revision === b.revision && a.digest === b.digest;
}
function publishedAck(publication: Publication, ack: ReadinessProofRecord): boolean {
  if (ack.version === 1) return sameRevision(ack.binding, publication);
  return BigInt(ack.binding.revision) === BigInt(publication.revision) + 1n
    && publication.scopedDigests?.[ack.binding.peer] === ack.binding.digest;
}

/** Only a live, branded proof for this exact publication can extend the
 * history map. Keep the original full digest unchanged for v1 peers. */
function bindScopedAck(snapshot: DirectorySnapshot, rotation: RotationRecord, ack: ReadinessProofRecord): void {
  if (ack.version !== 2) return;
  const { peer, phase } = ack.binding;
  const scoped = scopedDirectorySnapshot(snapshot, peer, next(snapshot.revision));
  const source = rotation.publications[phase].at(-1);
  requirePqc(source && source.revision === snapshot.revision && source.digest === directoryDigest(snapshot)
    && ack.binding.revision === scoped.revision && ack.binding.digest === directoryDigest(scoped), 'publisher_ack_binding');
  const views = source.scopedDigests ??= Object.create(null) as Record<string, string>;
  requirePqc(!Object.hasOwn(views, peer) || views[peer] === ack.binding.digest, 'publisher_ack_binding');
  views[peer] = ack.binding.digest;
}
function decodeHistoricalToken(token: string) {
  try { return { header: decodeProtectedHeader(token), payload: decodeJwt(token) }; }
  catch { throw new PqcValidationError('publisher_proof_token'); }
}
function proof(value: unknown): ReadinessProofRecord {
  // This validates persisted historical evidence only. It does NOT mint a live
  // readiness brand; recordVerifiedAck separately requires the process brand.
  members(value, ['version', 'binding', 'requester', 'responder', 'requestToken', 'responseToken', 'responseHash',
    'responderAnchorEpoch', 'responderKeyId', 'verifiedBootId', 'verifiedMonotonicMs'], 'publisher_proof_shape');
  requirePqc(value.version === 1 || value.version === 2, 'publisher_proof_version');
  members(value.binding, ['issuer', 'peer', 'kid', 'phase', 'revision', 'digest', 'nonce', 'challengeHash',
    'responderRevision', 'responderDigest', 'build', 'instance', ...(value.version === 2 ? ['profile'] : [])], 'publisher_ack_shape');
  requirePqc(value.version === 1 || value.binding.profile === 2, 'publisher_proof_version');
  const binding = value.binding;
  principal(binding.issuer); principal(binding.peer); kid(binding.kid);
  requirePqc(binding.phase === 'staged' || binding.phase === 'active', 'publisher_ack_phase');
  counter(binding.revision); digest(binding.digest); counter(binding.responderRevision); digest(binding.responderDigest);
  validateChallenge({ v: value.version, issuer: binding.issuer, requester: binding.peer, nonce: binding.nonce }, value.version);
  const requester = servingInstance(value.requester), responder = servingInstance(value.responder);
  requirePqc(binding.build === responder.build && binding.instance === responder.instance, 'publisher_ack_instance');
  for (const token of [value.requestToken, value.responseToken]) requirePqc(typeof token === 'string'
    && Buffer.byteLength(token) <= MAX_READINESS_TOKEN_BYTES && /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(token), 'publisher_proof_token');
  requirePqc(hash(value.requestToken as string) === digest(binding.challengeHash)
    && hash(value.responseToken as string) === digest(value.responseHash), 'publisher_proof_digest');
  const requestToken = decodeHistoricalToken(value.requestToken as string), responseToken = decodeHistoricalToken(value.responseToken as string);
  const requestHeader = requestToken.header, responseHeader = responseToken.header;
  requirePqc(requestHeader.alg === 'ML-DSA-65' && requestHeader.typ === readinessRequestType(value.version) && requestHeader.kid === binding.kid
    && responseHeader.alg === 'ML-DSA-65' && responseHeader.typ === readinessReplyType(value.version) && responseHeader.kid === value.responderKeyId, 'publisher_proof_header');
  const request = requestToken.payload, response = responseToken.payload;
  requirePqc(request.v === value.version && request.iss === binding.issuer && request.aud === binding.peer && request.nonce === binding.nonce
    && request.phase === binding.phase && request.key_kid === binding.kid && request.key_thumbprint === binding.kid
    && request.revision === binding.revision && request.digest === binding.digest
    && request.build === requester.build && request.instance === requester.instance, 'publisher_proof_request');
  requirePqc(response.v === value.version && response.iss === binding.peer && response.aud === binding.issuer && response.nonce === binding.nonce
    && response.request_hash === binding.challengeHash && response.key_issuer === binding.issuer && response.key_kid === binding.kid
    && response.key_thumbprint === binding.kid && response.phase === binding.phase && response.issuer_revision === binding.revision
    && response.issuer_digest === binding.digest && response.responder_revision === binding.responderRevision
    && response.responder_digest === binding.responderDigest && response.build === responder.build && response.instance === responder.instance,
  'publisher_proof_response');
  counter(value.responderAnchorEpoch); kid(value.responderKeyId);
  requirePqc(typeof value.verifiedBootId === 'string' && /^[A-Za-z0-9_.:-]{1,128}$/.test(value.verifiedBootId)
    && Number.isSafeInteger(value.verifiedMonotonicMs) && Number(value.verifiedMonotonicMs) >= 0, 'publisher_proof_clock');
  return clone({ ...value, requester, responder }) as unknown as ReadinessProofRecord;
}
function rotation(value: unknown, snapshot: DirectorySnapshot, historical: boolean): RotationRecord {
  members(value, ['id', 'kid', 'purposes', 'peers', 'status', 'staged', 'active', 'publications', 'acks'], 'publisher_rotation_shape');
  requirePqc(uuid(value.id), 'publisher_operation_invalid');
  const selected = kid(value.kid), allowed = purposes(value.purposes);
  requirePqc(Array.isArray(value.peers) && value.peers.length > 0 && value.peers.length <= 8
    && new Set(value.peers).size === value.peers.length, 'publisher_rotation_peers');
  const peers = value.peers.map(principal).sort();
  requirePqc(peers.every(peer => Object.hasOwn(snapshot.peers, peer)), 'publisher_peer_missing');
  const staged = revision(value.staged), active = value.active === null ? null : revision(value.active);
  requirePqc(BigInt(staged.revision) <= BigInt(snapshot.revision)
    && (!active || BigInt(active.revision) > BigInt(staged.revision) && BigInt(active.revision) <= BigInt(snapshot.revision)), 'publisher_rotation_revision');
  requirePqc(historical ? value.status === 'complete' || value.status === 'aborted'
    : value.status === 'staged' || value.status === 'active', 'publisher_rotation_status');
  requirePqc(value.status !== 'staged' || active === null, 'publisher_rotation_status');
  requirePqc(!['active', 'complete'].includes(String(value.status)) || active !== null, 'publisher_rotation_status');
  members(value.publications, ['staged', 'active'], 'publisher_publications_shape');
  requirePqc(Array.isArray(value.publications.staged) && Array.isArray(value.publications.active)
    && value.publications.staged.length + value.publications.active.length <= 32, 'publisher_publication_limit');
  const publications = { staged: value.publications.staged.map(item => publication(item, peers)),
    active: value.publications.active.map(item => publication(item, peers)) };
  requirePqc(publications.staged.length > 0 && sameRevision(publications.staged[0]!, staged)
    && (active ? publications.active.length > 0 && sameRevision(publications.active[0]!, active) : publications.active.length === 0), 'publisher_publication_binding');
  for (const phase of ['staged', 'active'] as const) {
    let previous = 0n;
    for (const published of publications[phase]) {
      requirePqc(BigInt(published.revision) > previous && BigInt(published.revision) <= BigInt(snapshot.revision)
        && (phase !== 'staged' || !active || BigInt(published.revision) < BigInt(active.revision)), 'publisher_publication_order');
      previous = BigInt(published.revision);
    }
  }
  requirePqc(record(value.acks) && same(Object.keys(value.acks).sort(), peers), 'publisher_ack_peers');
  const acks: RotationRecord['acks'] = Object.create(null);
  for (const peer of peers) {
    const row = value.acks[peer]; members(row, ['staged', 'active'], 'publisher_ack_row');
    acks[peer] = { staged: row.staged === null ? null : proof(row.staged), active: row.active === null ? null : proof(row.active) };
    for (const phase of ['staged', 'active'] as const) {
      const entry = acks[peer][phase];
      if (entry) requirePqc(entry.binding.issuer === snapshot.issuer && entry.binding.peer === peer
        && entry.binding.kid === selected && entry.binding.phase === phase
        && publications[phase].some(expected => publishedAck(expected, entry)), 'publisher_ack_binding');
    }
    if (acks[peer].active) requirePqc(acks[peer].staged && acks[peer].staged!.version === acks[peer].active!.version
      && acks[peer].active!.binding.nonce !== acks[peer].staged!.binding.nonce
      && acks[peer].active!.binding.challengeHash !== acks[peer].staged!.binding.challengeHash, 'publisher_ack_reused');
    if (value.status === 'complete') requirePqc(acks[peer].staged && acks[peer].active, 'publisher_ack_missing');
  }
  if (!historical) {
    const entry = snapshot.keys.find(entry => entry.publicKey.kid === selected);
    requirePqc(entry && entry.state === value.status && same(entry.purposes, [...allowed, 'key-readiness'].sort()), 'publisher_rotation_key');
    const published = publications[value.status as 'staged' | 'active'].at(-1)!;
    requirePqc(published.revision === snapshot.revision && published.digest === directoryDigest(snapshot), 'publisher_current_publication_missing');
  }
  return { id: value.id, kid: selected, purposes: allowed, peers, status: value.status as RotationRecord['status'], staged, active, publications, acks };
}
function retirement(value: unknown): RetirementRecord {
  members(value, ['retiredAtWallMs', 'retainUntilWallMs', 'bootId', 'retiredAtMonotonicMs'], 'publisher_retirement_shape');
  requirePqc([value.retiredAtWallMs, value.retainUntilWallMs, value.retiredAtMonotonicMs].every(item => Number.isSafeInteger(item) && Number(item) >= 0)
    && Number.isSafeInteger(Number(value.retiredAtWallMs) + RETIRING_KEY_RETENTION_MS)
    && value.retainUntilWallMs === Number(value.retiredAtWallMs) + RETIRING_KEY_RETENTION_MS
    && typeof value.bootId === 'string' && /^[A-Za-z0-9_.:-]{1,128}$/.test(value.bootId), 'publisher_retirement_time_invalid');
  return { retiredAtWallMs: Number(value.retiredAtWallMs), retainUntilWallMs: Number(value.retainUntilWallMs),
    bootId: value.bootId, retiredAtMonotonicMs: Number(value.retiredAtMonotonicMs) };
}
function validateRollout(value: unknown, snapshot: DirectorySnapshot): Rollout {
  const error = 'publisher_rollout_invalid';
  const history = record(value) && Object.hasOwn(value,'recentOperationDigests');
  members(value, ['operationId', 'kid', 'previousKids', 'purposes', 'startedAtWallMs', 'deadlineWallMs',
    'bootId', 'startedAtMonotonicMs', 'emergencyKid', 'complete', ...(history ? ['recentOperationDigests'] : [])], error);
  const allowed = purposes(value.purposes), selected = kid(value.kid);
  requirePqc(uuid(value.operationId) && typeof value.complete === 'boolean' && Array.isArray(value.previousKids)
    && value.previousKids.length < MAX_DIRECTORY_KEYS && typeof value.bootId === 'string'
    && /^[A-Za-z0-9_.:-]{1,128}$/.test(value.bootId), error);
  const previousKids = value.previousKids.map(kid), emergencyKid = value.emergencyKid === null ? null : kid(value.emergencyKid);
  let recentOperationDigests: string[] | undefined;
  if (history) {
    requirePqc(Array.isArray(value.recentOperationDigests) &&
      value.recentOperationDigests.length <= ROLLOUT_RECEIPT_LIMIT, error);
    recentOperationDigests = value.recentOperationDigests.map(digest);
    requirePqc(new Set(recentOperationDigests).size === recentOperationDigests.length &&
      !recentOperationDigests.includes(rolloutReceipt(value.operationId)), error);
  }
  requirePqc(new Set(previousKids).size === previousKids.length && !previousKids.includes(selected)
    && (!emergencyKid || snapshot.revokedKids.includes(emergencyKid))
    && snapshot.keys.some(k => k.publicKey.kid === selected && k.state === 'active'
      && same(k.purposes, [...allowed, 'key-readiness'].sort()))
    && Object.values(snapshot.peers).every(p => p.policy === 'pq_only')
    // validateDirectorySnapshot canonicalizes key order before this comparison.
    && same(snapshot.keys.filter(k => k.state === 'active' && k.publicKey.kid !== selected).map(k => k.publicKey.kid),
      value.complete ? [] : previousKids), error);
  requirePqc([value.startedAtWallMs, value.startedAtMonotonicMs, value.deadlineWallMs]
    .every(ms => Number.isSafeInteger(ms) && Number(ms) >= 0)
    && value.deadlineWallMs === Number(value.startedAtWallMs) + ROLLOUT_GRACE_MS, error);
  return { operationId: value.operationId, kid: selected, previousKids, purposes: allowed,
    ...(recentOperationDigests ? { recentOperationDigests } : {}),
    startedAtWallMs: Number(value.startedAtWallMs), deadlineWallMs: Number(value.deadlineWallMs),
    bootId: value.bootId, startedAtMonotonicMs: Number(value.startedAtMonotonicMs), emergencyKid, complete: value.complete };
}
function validatePublisherState(value: unknown): PublisherState {
  const optional = ['membership','rollout'].filter(key => record(value) && Object.hasOwn(value,key));
  members(value, ['version', 'snapshot', 'issuance', 'retirements', 'rotation', 'lastRotation', 'lastMutation', ...optional], 'publisher_state_shape');
  requirePqc(value.version === 1, 'publisher_state_version');
  const snapshot = validateDirectorySnapshot(value.snapshot);
  requirePqc(record(value.issuance) && same(Object.keys(value.issuance).sort(), Object.keys(snapshot.peers).sort()), 'publisher_issuance_peers');
  const issuance: Issuance = Object.create(null);
  for (const peer of Object.keys(snapshot.peers)) {
    const row = value.issuance[peer]!; members(row, BUSINESS_PURPOSES, 'publisher_issuance_shape');
    issuance[peer]! = Object.create(null);
    for (const purpose of BUSINESS_PURPOSES) {
      const selected = row[purpose];
      if (record(selected)) {
        members(selected, ['blocked'], 'publisher_issuance_block_shape');
        requirePqc(snapshot.revokedKids.includes(kid(selected.blocked)), 'publisher_issuance_block_missing');
        issuance[peer]![purpose] = { blocked: selected.blocked as string };
      } else {
        if (selected !== null) {
          kid(selected);
          requirePqc(snapshot.keys.some(key => key.publicKey.kid === selected && key.state === 'active'
            && key.purposes.includes(purpose)), 'publisher_issuance_key');
        }
        issuance[peer]![purpose] = selected as string | null;
      }
    }
  }
  requirePqc(record(value.retirements) && same(Object.keys(value.retirements).sort(),
    snapshot.keys.filter(key => key.state === 'retiring').map(key => key.publicKey.kid).sort()), 'publisher_retirement_keys');
  const retirements = Object.fromEntries(Object.entries(value.retirements).map(([id, value]) => [kid(id), retirement(value)]));
  requirePqc(value.rotation === null || value.lastRotation === null, 'publisher_rotation_history_limit');
  const current = value.rotation === null ? null : rotation(value.rotation, snapshot, false);
  const last = value.lastRotation === null ? null : rotation(value.lastRotation, snapshot, true);
  requirePqc(snapshot.keys.filter(key => key.state === 'staged').length === (current?.status === 'staged' ? 1 : 0), 'publisher_untracked_staged_key');
  let lastMutation: MutationReceipt | null = null;
  if (value.lastMutation !== null) {
    members(value.lastMutation, ['id', 'kind', 'requestDigest', 'sourceGeneration', 'sourceDigest'], 'publisher_mutation_shape');
    requirePqc(uuid(value.lastMutation.id) && ['stage', 'ack', 'activate', 'switch', 'retire', 'prune', 'revoke', 'policy', 'membership',
      'rollout', 'accept-rollout', 'finish-rollout', 'clear-issuance'].includes(String(value.lastMutation.kind)), 'publisher_operation_invalid');
    lastMutation = { id: value.lastMutation.id, kind: value.lastMutation.kind as string,
      requestDigest: digest(value.lastMutation.requestDigest), sourceGeneration: counter(value.lastMutation.sourceGeneration, true), sourceDigest: digest(value.lastMutation.sourceDigest) };
  }
  const result: PublisherState = { version: 1, snapshot, issuance, retirements, rotation: current, lastRotation: last, lastMutation };
  if (Object.hasOwn(value, 'rollout')) {
    requirePqc(!current, 'publisher_rotation_busy');
    result.rollout = validateRollout(value.rollout, snapshot);
  }
  if (Object.hasOwn(value, 'membership')) {
    const meta = value.membership;
    members(meta, ['pinsDigest', 'suspended', 'removed'], 'publisher_membership_shape');
    requirePqc(Array.isArray(meta.suspended) && Array.isArray(meta.removed), 'publisher_membership_shape');
    const suspended = meta.suspended.map(principal), removed = meta.removed.map(principal);
    const blocked = [...suspended, ...removed];
    requirePqc(new Set(blocked).size === blocked.length && blocked.every(peer =>
      Object.hasOwn(snapshot.peers, peer) && snapshot.peers[peer]!.policy === 'pq_only'
      && BUSINESS_PURPOSES.every(purpose => issuance[peer]![purpose] === null) && !current?.peers.includes(peer)),
      'publisher_membership_invalid');
    result.membership = { pinsDigest: digest(meta.pinsDigest), suspended, removed };
  }
  canonicalJson(result, { maxBytes: PRIVATE_STATE_MAX_BYTES }); return result;
}
/** Pure operator input builder. It neither generates keys nor writes a file. */
export function initialPublisherState(snapshotInput: DirectorySnapshot): PublisherState {
  const snapshot = validateDirectorySnapshot(snapshotInput), issuance: Issuance = Object.create(null);
  requirePqc(snapshot.revision === '1' && snapshot.keys.length === 0 && snapshot.revokedKids.length === 0, 'publisher_initial_state');
  for (const peer of Object.keys(snapshot.peers)) issuance[peer]! = Object.fromEntries(BUSINESS_PURPOSES.map(purpose => [purpose, null]));
  return { version: 1, snapshot, issuance, retirements: {}, rotation: null, lastRotation: null, lastMutation: null };
}

export class LocalPublisher {
  readonly #io: PublisherFileIO;
  readonly #anchor: DirectoryAnchor;
  readonly #serving: ServingInstance;
  #cached: VerifiedDirectory | undefined;
  readonly #options: LocalPublisherOptions;
  constructor(options: LocalPublisherOptions) {
    this.#options = options;
    this.#anchor = validateAnchor(options.anchorPin.anchor); this.#serving = servingInstance(options.serving);
    requirePqc(typeof options.file === 'string' && path.isAbsolute(options.file) && path.normalize(options.file) === options.file
      && options.file !== options.publisherFloor.file && options.anchorPin.storeId === options.binding.storeId
      && this.#anchor.issuer === options.binding.issuer && options.publisherFloor.binding.issuer === options.binding.issuer
      && options.publisherFloor.binding.storeId === options.binding.storeId && options.publisherFloor.binding.kind === 'publisher-floor'
      && typeof options.channelForPurpose === 'function' && typeof options.inUsePurposes === 'function', 'publisher_binding_invalid');
    this.#io = options.io ?? { read: readStateFile, compareAndSwap: compareAndSwapStateFile };
  }
  #validate(store: PrivateStore): PublisherState {
    const state = validatePublisherState(store.state), root = store.slots.find(slot => slot.role === 'directory');
    requirePqc(state.snapshot.issuer === this.#anchor.issuer && state.snapshot.anchorEpoch === this.#anchor.epoch
      && root && same(publicKeyForRole(root.publicJwk, 'directory'), this.#anchor.publicKey), 'publisher_anchor_mismatch');
    for (const entry of state.snapshot.keys) {
      const slot = store.slots.find(slot => slot.role === 'operational' && slot.publicJwk.kid === entry.publicKey.kid);
      requirePqc(entry.state === 'retiring' ? !slot : slot && same(slot.publicJwk, entry.publicKey), 'publisher_slot_mismatch');
    }
    requirePqc(store.slots.filter(slot => slot.role === 'operational').every(slot => state.snapshot.keys.some(entry =>
      entry.state !== 'retiring' && entry.publicKey.kid === slot.publicJwk.kid)), 'publisher_extra_slot');
    requirePqc(state.lastMutation === null ? store.generation === '0' : next(state.lastMutation.sourceGeneration) === store.generation, 'publisher_generation_receipt');
    return state;
  }
  async #load(): Promise<Loaded> {
    const record = this.#io.read(this.#options.file); let store: PrivateStore | undefined;
    try { store = await decodePrivateStore(record.bytes, this.#options.binding); return { store, state: this.#validate(store), digest: record.digest }; }
    catch (error) { if (store) clearPrivateStore(store); throw error; }
    finally { record.bytes.fill(0); }
  }
  #floor(): DurableRecord<TrustFloor> {
    const value = this.#options.publisherFloor.read(); counter(value.generation, true);
    return { ...value, value: validateTrustFloor(value.value) };
  }
  async #reconcile(loaded: Loaded): Promise<TrustFloor> {
    const races = new Set(['publisher_floor_busy', 'publisher_floor_mismatch', 'publisher_changed',
      'directory_revision_rollback', 'directory_revision_conflict', 'publisher_policy_rollback', 'publisher_revocation_rollback']);
    for (let attempt = 0; attempt < 2; attempt++) {
      try {
        const old = this.#floor(), snapshot = loaded.state.snapshot;
        if (publisherReconciliation(snapshot, old.value) === 'advance_floor') {
          const saved = await this.#options.publisherFloor.compareAndSwap(old.generation, advancePublisherFloor(old.value, snapshot));
          requirePqc(saved, 'publisher_floor_busy');
        }
        const floor = this.#floor().value; assertPublisherFloor(snapshot, floor);
        this.#unchanged(loaded); return floor;
      } catch (error) {
        if (!(error instanceof PqcValidationError) || !races.has(error.code)) throw error;
        if (attempt === 0) {
          // A losing floor CAS or old in-flight snapshot is not an operator
          // rollback. Reload once; stable old/forked bytes still reject below.
          const fresh = await this.#load(); clearPrivateStore(loaded.store);
          loaded.store = fresh.store; loaded.state = fresh.state; loaded.digest = fresh.digest;
          continue;
        }
        const current = this.#io.read(this.#options.file);
        try { requirePqc(current.digest === loaded.digest, 'publisher_changed'); }
        finally { current.bytes.fill(0); }
        throw error;
      }
    }
    throw new PqcValidationError('publisher_floor_busy');
  }
  #unchanged(loaded: Loaded): void {
    const current = this.#io.read(this.#options.file);
    try { requirePqc(current.digest === loaded.digest, 'publisher_changed'); }
    finally { current.bytes.fill(0); }
    assertPublisherFloor(loaded.state.snapshot, this.#floor().value);
  }
  #floorAdapter(): TrustFloorStore {
    return { read: async issuer => { requirePqc(issuer === this.#anchor.issuer, 'publisher_floor_issuer'); const value = this.#floor(); return { generation: value.generation, floor: value.value }; },
      compareAndSwap: async () => { throw new PqcValidationError('publisher_floor_read_only_adapter'); } };
  }
  async #directory(loaded: Loaded, challenge: BootstrapChallenge, floor: TrustFloor): Promise<string> {
    const root = loaded.store.slots.find(slot => slot.role === 'directory')!;
    const token = await signDirectoryReply(loaded.state.snapshot, challenge, { issuer: this.#anchor.issuer,
      anchorEpoch: this.#anchor.epoch, publicKey: this.#anchor.publicKey, key: await importSlotSigner(root), serving: this.#serving },
    floor, Math.floor(this.#options.clock.read().wallTimeMs / 1000));
    this.#unchanged(loaded); return token;
  }
  async #verified(loaded: Loaded, floor: TrustFloor): Promise<VerifiedDirectory> {
    const reading = this.#options.clock.read(), cached = this.#cached;
    if (cached && cached.contentDigest === directoryDigest(loaded.state.snapshot) && cached.lease.bootId === reading.bootId
      && reading.monotonicMs < cached.lease.refreshAtMonotonicMs) { requireFreshDirectory(cached.lease, reading); return cached; }
    // This proves local process provenance only, never peer readiness. Each
    // content refresh owns a new nonce book; no remote rechallenge rate bypass.
    const challenges = new ChallengeBook(), pending = challenges.issue(this.#anchor.issuer, this.#anchor.issuer, reading);
    const token = await this.#directory(loaded, pending.request, floor);
    const verified = await verifyDirectoryReply(token, { anchor: this.#anchor, pending, challenges, clock: this.#options.clock });
    this.#unchanged(loaded); this.#cached = verified; return verified;
  }
  async readPublic(): Promise<DirectorySnapshot> {
    const loaded = await this.#load(); try { await this.#reconcile(loaded); return clone(loaded.state.snapshot); } finally { clearPrivateStore(loaded.store); }
  }
  /** Startup admission only: no CAS/provision, clock confirmation or peer work.
   * Durable reads may fsync existing bytes, but never advance a content floor. */
  inspectLocal() { return this.#localView(false); }
  /** Reconcile the floor and obtain a fresh issuance view in a single load. */
  readForSigning() { return this.#localView(true); }
  async #localView(reconcile: boolean): Promise<{ membership?: PeerMembership; rollout?: Rollout; issuance: Issuance; generation: string; digest: string; snapshot: DirectorySnapshot; reconciliation: 'serve' | 'advance_floor' }> {
    const loaded = await this.#load();
    try {
      if (reconcile) await this.#reconcile(loaded);
      return { ...(loaded.state.membership ? {membership:clone(loaded.state.membership)} : {}),
        ...(loaded.state.rollout ? { rollout:clone(loaded.state.rollout) } : {}),
        issuance: clone(loaded.state.issuance), generation: loaded.store.generation, digest: loaded.digest, snapshot: clone(loaded.state.snapshot),
        reconciliation: reconcile ? 'serve' : publisherReconciliation(loaded.state.snapshot, this.#floor().value) };
    }
    finally { clearPrivateStore(loaded.store); }
  }
  /** Process cache only. It never resets a persisted floor or trusts UTC. */
  invalidateDirectoryCache(): void { this.#cached = undefined; }
  /** A typed proof of who is requesting the pinned issuer's view. This is
   * never a general-purpose signing capability. */
  async signRequest(request: BootstrapChallenge):Promise<string>{
    const loaded=await this.#load();
    try{
      await this.#reconcile(loaded);
      const root=loaded.store.slots.find(slot=>slot.role==='directory')!;
      const token=await signRequest(request,this.#anchor,await importSlotSigner(root),this.#options.clock.read());
      this.#unchanged(loaded);return token;
    }finally{clearPrivateStore(loaded.store);}
  }

  async answerScoped(request: BootstrapChallenge):Promise<string>{
    const input=validateChallenge(request,2), loaded=await this.#load();
    try {
      await this.#reconcile(loaded);
      const view=viewFor(loaded.state.snapshot,input.requester);
      const root=loaded.store.slots.find(slot=>slot.role==='directory')!;
      const token=await signDirectoryReply(view,input,{issuer:this.#anchor.issuer,anchorEpoch:this.#anchor.epoch,
        publicKey:this.#anchor.publicKey,key:await importSlotSigner(root),serving:this.#serving},
        advancePublisherFloor(null,view),Math.floor(this.#options.clock.read().wallTimeMs/1000));
      this.#unchanged(loaded);return token;
    }finally{clearPrivateStore(loaded.store);}
  }
  async scopedView(peer:string):Promise<VerifiedDirectory>{
    const challenges=new ChallengeBook(),pending=challenges.issue(this.#anchor.issuer,peer,this.#options.clock.read(),2);
    const token=await this.answerScoped(pending.request);
    return verifyDirectoryReply(token,{anchor:this.#anchor,pending,challenges,clock:this.#options.clock});
  }
  /** Dynamic peers have their own durable issuance pointers. The shared ring
   * still controls the lifecycle and revocations of every private slot. */
  async scopedSigner(peer:string,purpose:SignaturePurpose,resolve:()=>string|null):Promise<PublisherSelection>{
    const loaded=await this.#load();
    try{
      await this.#reconcile(loaded);
      const keyId=(state:PublisherState)=>{
        const selected=resolve();
        if (purpose==='key-readiness') return this.#readinessKid(state);
        return this.#eligible(state, selected);
      };
      const kid=keyId(loaded.state);
      requirePqc(kid,'publisher_issuance_blocked');
      const value=await this.scopedView(peer);
      const permission=await signaturePermission(value,{read:async()=>({generation:loaded.store.generation,
        floor:advancePublisherFloor(null,viewFor(loaded.state.snapshot,peer))}),compareAndSwap:async()=>false},
        {peer,purpose,operation:'sign',algorithm:'ML-DSA-65',kid,channel:this.#options.channelForPurpose(purpose)},this.#options.clock);
      const slot=loaded.store.slots.find(s=>s.role==='operational'&&s.publicJwk.kid===kid);
      requirePqc(slot,'publisher_private_slot_missing');
      const key=await importSlotSigner(slot);
      const assertCurrent=async()=>{
        const fresh=await this.#load();
        try{
          await this.#reconcile(fresh);
          requirePqc(keyId(fresh.state)===kid && directoryDigest(viewFor(fresh.state.snapshot,peer))===permission.digest,
            'publisher_signer_obsolete');
          requireFreshDirectory(value.lease,this.#options.clock.read());
          if(purpose!=='key-readiness')this.#options.clock.assertBusinessTime(this.#anchor.issuer,value.lease);
          this.#unchanged(fresh);
        }finally{clearPrivateStore(fresh.store);}
      };
      await assertCurrent();return {kind:'pq',algorithm:'ML-DSA-65',kid,key,permission,assertCurrent};
    }finally{clearPrivateStore(loaded.store);}
  }
  async answerChallenge(challenge: BootstrapChallenge): Promise<string> {
    const input = validateChallenge(challenge), loaded = await this.#load();
    try { return await this.#directory(loaded, input, await this.#reconcile(loaded)); } finally { clearPrivateStore(loaded.store); }
  }
  #readinessKid(state: PublisherState): string | null {
    return state.rotation?.kid ?? state.rollout?.kid ??
      state.snapshot.keys.find(entry => entry.state === 'active' && entry.purposes.includes('key-readiness'))?.publicKey.kid ?? null;
  }
  #eligible(state: PublisherState, selected: string | null): string | null {
    // The scheduler can be offline. Enforce the cutoff during key selection
    // and again immediately before accepting any outstanding selection.
    if (selected && state.rollout && selected !== state.rollout.kid) {
      requirePqc(state.rollout.previousKids.includes(selected) && !state.rollout.complete &&
        !rolloutExpired(state.rollout, this.#options.clock), 'publisher_issuance_blocked');
    }
    return selected;
  }
  #selected(state: PublisherState, peer: string, purpose: SignaturePurpose): string | null {
    requirePqc(Object.hasOwn(state.snapshot.peers, principal(peer)) && SIGNATURE_PURPOSES.includes(purpose), 'publisher_signature_context');
    requirePqc(memberState(state.membership, peer) === 'active', 'publisher_peer_inactive');
    if (purpose !== 'key-readiness') {
      const selected = state.issuance[peer]![purpose]!;
      requirePqc(!record(selected), 'publisher_issuance_blocked');
      return this.#eligible(state, selected as string | null);
    }
    return this.#readinessKid(state);
  }
  async #permission(loaded: Loaded, floor: TrustFloor, peer: string, purpose: SignaturePurpose, selected: string | null) {
    const channel = this.#options.channelForPurpose(purpose);
    return signaturePermission(await this.#verified(loaded, floor), this.#floorAdapter(), { peer, purpose, channel,
      operation: 'sign', algorithm: selected === null ? 'EdDSA' : 'ML-DSA-65', ...(selected === null ? {} : { kid: selected }) }, this.#options.clock);
  }
  async signer(peer: string, purpose: SignaturePurpose): Promise<PublisherSelection> {
    const loaded = await this.#load();
    try {
      const floor = await this.#reconcile(loaded), selected = this.#selected(loaded.state, peer, purpose);
      const permission = await this.#permission(loaded, floor, peer, purpose, selected);
      const assertCurrent = async () => {
        const fresh = await this.#load();
        try {
          const currentFloor = await this.#reconcile(fresh);
          requirePqc(this.#selected(fresh.state, peer, purpose) === selected && directoryDigest(fresh.state.snapshot) === permission.digest, 'publisher_signer_obsolete');
          await this.#permission(fresh, currentFloor, peer, purpose, selected); this.#unchanged(fresh);
        } finally { clearPrivateStore(fresh.store); }
      };
      if (selected === null) { await assertCurrent(); return { kind: 'legacy', permission, assertCurrent }; }
      const slot = loaded.store.slots.find(slot => slot.role === 'operational' && slot.publicJwk.kid === selected);
      requirePqc(slot, 'publisher_private_slot_missing');
      const key = await importSlotSigner(slot); await assertCurrent();
      return { kind: 'pq', algorithm: 'ML-DSA-65', kid: selected, key, permission, assertCurrent };
    } finally { clearPrivateStore(loaded.store); }
  }

  /** Operator metadata only. Raw readiness tokens and private slots never leave. */
  async inspect(): Promise<{ generation: string; digest: string; snapshot: DirectorySnapshot; rollout?: Rollout;
    issuance: Issuance; retirements: Record<string, RetirementRecord>; rotation: { id: string; kid: string; status: string; peers: string[];
      staged: RevisionBinding; active: RevisionBinding | null; acknowledgements: Record<string, { staged: boolean; active: boolean }> } | null;
    lastMutation: MutationReceipt | null }> {
    const loaded = await this.#load();
    try {
      await this.#reconcile(loaded);
      const current = loaded.state.rotation ?? loaded.state.lastRotation;
      return { generation: loaded.store.generation, digest: loaded.digest, snapshot: clone(loaded.state.snapshot),
        ...(loaded.state.rollout ? { rollout:clone(loaded.state.rollout) } : {}),
        issuance: clone(loaded.state.issuance), retirements: clone(loaded.state.retirements), lastMutation: clone(loaded.state.lastMutation),
        rotation: current ? { id: current.id, kid: current.kid, status: current.status, peers: [...current.peers],
          staged: { ...current.staged }, active: current.active ? { ...current.active } : null,
          acknowledgements: Object.fromEntries(current.peers.map(peer => [peer, { staged: current.acks[peer]!.staged !== null, active: current.acks[peer]!.active !== null }])) } : null };
    } finally { clearPrivateStore(loaded.store); }
  }
  /** Ordinary status is a manual public projection, not a spread of the store.
   * inspect()/inspectLocal() are internal CAS/startup ports, not HTTP DTOs. */
  async status(): Promise<{ issuer: string; anchorEpoch: string; revision: string;
    keys: { kid: string; phase: string; purposes: SignaturePurpose[] }[];
    rotation: { operationId: string; kid: string; phase: string; stagedRevision: string; activeRevision: string | null } | null }> {
    const value = await this.inspect();
    return { issuer: value.snapshot.issuer, anchorEpoch: value.snapshot.anchorEpoch, revision: value.snapshot.revision,
      keys: value.snapshot.keys.map(key => ({ kid: key.publicKey.kid, phase: key.state, purposes: [...key.purposes] })),
      rotation: value.rotation ? { operationId: value.rotation.id, kid: value.rotation.kid, phase: value.rotation.status,
        stagedRevision: value.rotation.staged.revision, activeRevision: value.rotation.active?.revision ?? null } : null };
  }
  async #mutate(kind: MutationReceipt['kind'], input: MutationInput, args: unknown,
    apply: (loaded: Loaded) => void | (() => void) | Promise<void | (() => void)>): Promise<MutationResult> {
    requirePqc(uuid(input.operationId), 'publisher_operation_invalid');
    counter(input.expectedGeneration, true); digest(input.expectedDigest);
    const requestDigest = canonicalDigest({ kind, operationId: input.operationId, generation: input.expectedGeneration,
      digest: input.expectedDigest, args }, { maxBytes: PRIVATE_STATE_MAX_BYTES });
    const loaded = await this.#load();
    try {
      await this.#reconcile(loaded);
      const previous = loaded.state.lastMutation;
      if (previous?.id === input.operationId) {
        requirePqc(previous.kind === kind && previous.requestDigest === requestDigest
          && previous.sourceGeneration === input.expectedGeneration && previous.sourceDigest === input.expectedDigest, 'publisher_operation_conflict');
        // Shared durable reads sync the observed bytes/name before success.
        return { outcome: 'confirmed', operationId: input.operationId, generation: loaded.store.generation,
          digest: loaded.digest, snapshot: clone(loaded.state.snapshot) };
      }
      if (loaded.store.generation !== input.expectedGeneration || loaded.digest !== input.expectedDigest)
        throw new StateFileError('state_conflict');
      const previousSnapshot = directoryDigest(loaded.state.snapshot);
      const beforeCommit = await apply(loaded);
      loaded.state.lastMutation = { id: input.operationId, kind, requestDigest,
        sourceGeneration: input.expectedGeneration, sourceDigest: input.expectedDigest };
      loaded.store.generation = next(loaded.store.generation);
      loaded.store.state = validatePublisherState(loaded.state);
      loaded.state = this.#validate(loaded.store);
      // Check monotonic policy/tombstones before persisting, but do not publish a
      // floor for bytes that have not won their single private-file CAS yet.
      try { advancePublisherFloor(this.#floor().value, loaded.state.snapshot); }
      catch (error) {
        const current = this.#io.read(this.#options.file);
        try { if (current.digest !== input.expectedDigest) throw new StateFileError('state_conflict'); }
        finally { current.bytes.fill(0); }
        throw error;
      }
      const bytes = await encodePrivateStore(loaded.store, this.#options.binding);
      try {
        // A mutable/cleared caller KEK must never publish unreadable bytes.
        // Reopen the exact ciphertext using the current explicit binding before
        // the one CAS, then discard the extra private buffers immediately.
        const decoded = await decodePrivateStore(bytes, this.#options.binding);
        try { requirePqc(decoded.generation === loaded.store.generation && same(this.#validate(decoded), loaded.state), 'publisher_encoding_mismatch'); }
        finally { clearPrivateStore(decoded); }
        if (beforeCommit) beforeCommit();
        await this.#io.compareAndSwap(this.#options.file, input.expectedDigest, bytes);
        loaded.digest = hash(bytes);
        const result: MutationResult = { outcome: 'committed', operationId: input.operationId, generation: loaded.store.generation,
          digest: loaded.digest, snapshot: clone(loaded.state.snapshot) };
        if (directoryDigest(loaded.state.snapshot) !== previousSnapshot) {
          // Security changes are not left to a later reader. Failure here is an
          // unknown overall result; an exact operation retry completes the floor
          // barrier before it can return the saved mutation receipt.
          this.#cached = undefined; await this.#reconcile(loaded);
        }
        return result;
      } finally { bytes.fill(0); }
    } finally { clearPrivateStore(loaded.store); }
  }
  #publish(state: PublisherState, securityRevoke = false): void {
    state.snapshot = validateDirectorySnapshot({ ...state.snapshot, revision: next(state.snapshot.revision) });
    if (state.rotation) {
      const entry = state.snapshot.keys.find(key => key.publicKey.kid === state.rotation!.kid);
      if (entry?.state === 'staged' || entry?.state === 'active') {
        const records = state.rotation.publications;
        if (records.staged.length + records.active.length >= 32 && securityRevoke) {
          // Revocation must not be blocked by optional audit descriptors. Phase
          // bases and every persisted ACK binding are protected. At most18 can
          // be protected (two bases plus two ACKs for each of eight peers).
          const identity = (value: RevisionBinding) => value.revision + ':' + value.digest;
          const protectedIds = new Set([identity(state.rotation.staged),
            ...(state.rotation.active ? [identity(state.rotation.active)] : [])]);
          for (const row of Object.values(state.rotation.acks)) {
            for (const ack of [row.staged, row.active]) {
              if (!ack) continue;
              const source = records[ack.binding.phase].find(item => publishedAck(item, ack));
              requirePqc(source, 'publisher_ack_binding');
              protectedIds.add(identity(source));
            }
          }
          let removed = false;
          for (const phase of ['staged', 'active'] as const) {
            const index = records[phase].findIndex(value => !protectedIds.has(identity(value)));
            if (index >= 0) { records[phase].splice(index, 1); removed = true; break; }
          }
          requirePqc(removed, 'publisher_publication_limit');
        }
        requirePqc(records.staged.length + records.active.length < 32, 'publisher_publication_limit');
        records[entry.state].push({ revision: state.snapshot.revision, digest: directoryDigest(state.snapshot) });
      }
    }
  }
  /** Operator-only, under maintenance admission. All changes preserve the directory root,
   * historical peer floors and revocations. No peer inherits another peer's issuance. */
  async changePeer(input: MutationInput & { peer: string; change: PeerChange; previousPinsDigest: string;
    pinsDigest: string; prepare: () => Promise<void>; guard: () => void }): Promise<MutationResult> {
    const { change, prepare, guard } = input, peer = principal(input.peer);
    const previousPinsDigest = digest(input.previousPinsDigest), pinsDigest = digest(input.pinsDigest);
    requirePqc(['add','suspend','resume','remove'].includes(change) && (change === 'add') === (previousPinsDigest !== pinsDigest),
      'publisher_membership_invalid');
    const check = () => {
      guard();
      requirePqc(validateClockReading(this.#options.clock.read()).wallTimeTrusted, 'time_uncertain');
    };
    check();
    return this.#mutate('membership', input, { peer, change, previousPinsDigest, pinsDigest }, async loaded => {
      const state = loaded.state;
      requirePqc(!state.rotation && (!state.rollout || state.rollout.complete) &&
        peer !== state.snapshot.issuer, 'publisher_rotation_busy');
      const metadata = state.membership ?? {pinsDigest:previousPinsDigest, suspended:[], removed:[]};
      requirePqc(metadata.pinsDigest === previousPinsDigest, 'publisher_membership_conflict');
      const prior = memberState(metadata, peer);
      const known = Object.hasOwn(state.snapshot.peers, peer);
      if (change === 'add') {
        requirePqc(!known && !Object.hasOwn(Object.prototype,peer), 'publisher_peer_exists');
        state.snapshot.peers[peer] = {policy:'pq_only'};
      } else {
        requirePqc(known && state.snapshot.peers[peer]!.policy === 'pq_only' &&
          prior === (change === 'suspend' ? 'active' : 'suspended'), 'publisher_peer_transition');
        if (change === 'suspend') metadata.suspended.push(peer);
        else metadata.suspended = metadata.suspended.filter(item => item !== peer);
        if (change === 'remove') metadata.removed.push(peer);
      }
      state.membership = {...metadata, pinsDigest};
      state.issuance[peer] = Object.fromEntries(BUSINESS_PURPOSES.map(purpose => [purpose, null]));
      this.#publish(state);
      check();
      await prepare();
      return check;
    });
  }
  async stage(input: MutationInput & { slot: PrivateSlot; purposes: SignaturePurpose[]; peers: string[] }): Promise<MutationResult> {
    input = { ...input };
    const slot = await validatePrivateSlot(input.slot);
    try {
      requirePqc(slot.role === 'operational', 'publisher_operational_slot_required');
      requirePqc(Array.isArray(input.peers), 'publisher_rotation_peers');
      const allowed = purposes(input.purposes), peers = input.peers.map(principal).sort();
      requirePqc(peers.length > 0 && peers.length <= 8 && new Set(peers).size === peers.length, 'publisher_rotation_peers');
      return await this.#mutate('stage', input, { key: slot.publicJwk, purposes: allowed, peers }, loaded => {
        const state = loaded.state;
        requirePqc(state.rotation === null && !state.rollout && state.snapshot.keys.length < MAX_DIRECTORY_KEYS, 'publisher_rotation_busy');
        requirePqc(!state.snapshot.keys.some(key => key.publicKey.kid === slot.publicJwk.kid)
          && !state.snapshot.revokedKids.includes(slot.publicJwk.kid), 'publisher_key_reused');
        requirePqc(peers.every(peer => Object.hasOwn(state.snapshot.peers, peer) && memberState(state.membership, peer) === 'active'), 'publisher_peer_missing');
        state.snapshot.keys.push({ publicKey: slot.publicJwk, state: 'staged', purposes: [...allowed, 'key-readiness'].sort() as SignaturePurpose[] });
        loaded.store.slots.push({ ...slot, privateDer: Buffer.from(slot.privateDer) });
        this.#publish(state);
        state.rotation = { id: input.operationId, kid: slot.publicJwk.kid, purposes: allowed, peers, status: 'staged',
          staged: { revision: state.snapshot.revision, digest: directoryDigest(state.snapshot) }, active: null,
          publications: { staged: [{ revision: state.snapshot.revision, digest: directoryDigest(state.snapshot) }], active: [] },
          acks: Object.fromEntries(peers.map(peer => [peer, { staged: null, active: null }])) };
        // Keep one full historical rotation only. Starting an explicitly new
        // rotation replaces the prior completed audit, never a live permission.
        state.lastRotation = null;
      });
    } finally { slot.privateDer.fill(0); }
  }
  async recordVerifiedAck(input: MutationInput & { proof: ReadinessProofRecord }): Promise<MutationResult> {
    input = { ...input };
    requireVerifiedReadinessProof(input.proof);
    const history = proof(input.proof), binding = history.binding;
    requirePqc(same(history.requester, this.#serving), 'publisher_ack_requester');
    const reading = this.#options.clock.read();
    requirePqc(history.verifiedBootId === reading.bootId && history.verifiedMonotonicMs <= reading.monotonicMs, 'publisher_ack_boot');
    return this.#mutate('ack', input, history, loaded => {
      const current = loaded.state.rotation;
      requirePqc(current && current.peers.includes(binding.peer) && binding.issuer === this.#anchor.issuer
        && binding.kid === current.kid, 'publisher_ack_binding');
      bindScopedAck(loaded.state.snapshot, current, history);
      requirePqc(current.publications[binding.phase].some(expected => publishedAck(expected, history)), 'publisher_ack_binding');
      requirePqc(binding.phase === 'staged' ? current.status === 'staged' : current.status === 'active', 'publisher_ack_phase');
      const previous = current.acks[binding.peer]![binding.phase];
      requirePqc(!previous || previous.version === history.version, 'publisher_ack_profile');
      if (previous && !same(previous, history)) requirePqc(BigInt(binding.revision) > BigInt(previous.binding.revision)
        || binding.revision === previous.binding.revision && (history.verifiedBootId !== previous.verifiedBootId
          || history.verifiedMonotonicMs > previous.verifiedMonotonicMs), 'publisher_ack_stale');
      if (binding.phase === 'active') {
        const first = current.acks[binding.peer]!.staged;
        requirePqc(first?.version === history.version, 'publisher_ack_profile');
        requirePqc(first && first.binding.nonce !== binding.nonce && first.binding.challengeHash !== binding.challengeHash, 'publisher_ack_reused');
      }
      current.acks[binding.peer]![binding.phase] = history;
    });
  }
  async activate(input: MutationInput & { rotationId: string }): Promise<MutationResult> {
    input = { ...input };
    return this.#mutate('activate', input, { rotationId: input.rotationId }, loaded => {
      const state = loaded.state, current = state.rotation;
      requirePqc(current && current.id === input.rotationId && current.status === 'staged'
        && current.peers.every(peer => current.acks[peer]!.staged), 'publisher_ack1_required');
      const entry = state.snapshot.keys.find(key => key.publicKey.kid === current.kid)!;
      requirePqc(entry.state === 'staged', 'publisher_rotation_key'); entry.state = 'active';
      for (const peer of current.peers) if (state.snapshot.peers[peer]!.policy === 'legacy') state.snapshot.peers[peer]!.policy = 'both';
      // Existing issuance keys stay active until all their pointers move.
      this.#publish(state); current.status = 'active';
      current.active = { revision: state.snapshot.revision, digest: directoryDigest(state.snapshot) };
    });
  }
  #freshSwitchProof(history: ReadinessProofRecord): void {
    const reading = validateClockReading(this.#options.clock.read());
    requirePqc(same(history.requester, this.#serving) && history.binding.issuer === this.#anchor.issuer
      && history.binding.phase === 'active', 'publisher_switch_proof_binding');
    const age = reading.monotonicMs - history.verifiedMonotonicMs;
    requirePqc(history.verifiedBootId === reading.bootId && age >= 0 && age <= 30_000, 'publisher_switch_proof_stale');
  }
  async switchIssuance(input: MutationInput & { rotationId: string; peer: string; activeProof: ReadinessProofRecord }): Promise<MutationResult> {
    input = { ...input };
    const peer = principal(input.peer);
    // This stronger process brand also proves the responder's root-authenticated
    // directory was refreshed for this live ACK. JSON history cannot mint it.
    requireFreshVerifiedReadinessProof(input.activeProof);
    const history = proof(input.activeProof); this.#freshSwitchProof(history);
    return this.#mutate('switch', input, { rotationId: input.rotationId, peer, activeProof: history }, loaded => {
      const state = loaded.state, current = state.rotation;
      requirePqc(current && current.id === input.rotationId && current.status === 'active' && current.peers.includes(peer), 'publisher_rotation_binding');
      const first = current.acks[peer]!.staged;
      requirePqc(first, 'publisher_ack1_required');
      requirePqc(first.version === history.version, 'publisher_ack_profile');
      bindScopedAck(state.snapshot, current, history);
      const publication = current.publications.active.at(-1);
      requirePqc(history.binding.peer === peer && history.binding.kid === current.kid && publication
        && publication.revision === state.snapshot.revision && publication.digest === directoryDigest(state.snapshot)
        && publishedAck(publication, history), 'publisher_switch_proof_binding');
      requirePqc(history.binding.nonce !== first.binding.nonce && history.binding.challengeHash !== first.binding.challengeHash, 'publisher_ack_reused');
      requirePqc(state.snapshot.keys.some(key => key.publicKey.kid === current.kid && key.state === 'active'), 'publisher_rotation_key');
      this.#freshSwitchProof(history);
      // The new ACK2 and all selected pointers share one private CAS. Persisted
      // prior ACKs remain audit history, never standalone switch permission.
      current.acks[peer]!.active = history;
      for (const purpose of current.purposes) state.issuance[peer]![purpose] = current.kid;
      if (current.peers.every(target => current.purposes.every(purpose => state.issuance[target]![purpose] === current.kid))) {
        current.status = 'complete'; state.lastRotation = current; state.rotation = null;
      }
      return () => this.#freshSwitchProof(history);
    });
  }
  #retireSlot(loaded: Loaded, selected: string, time: ReturnType<ClockGuard['read']>) {
    const { state } = loaded;
    const entry = state.snapshot.keys.find(k => k.publicKey.kid === selected);
    requirePqc(entry?.state === 'active', 'publisher_retirement_invalid');
    state.retirements[selected] = retirement({ retiredAtWallMs: time.wallTimeMs,
      retainUntilWallMs: time.wallTimeMs + RETIRING_KEY_RETENTION_MS, bootId: time.bootId,
      retiredAtMonotonicMs: time.monotonicMs });
    entry.state = 'retiring';
    this.#dropSlot(loaded.store, selected);
  }
  async retire(input: MutationInput & { kid: string }): Promise<MutationResult> {
    input = { ...input };
    const selected = kid(input.kid);
    return this.#mutate('retire', input, { kid: selected }, loaded => {
      const state = loaded.state, entry = state.snapshot.keys.find(key => key.publicKey.kid === selected);
      // Only finishRollout can check the independent managed issuance pointers.
      requirePqc(!state.rollout, 'publisher_rollout_required');
      requirePqc(entry && entry.state === 'active' && state.rotation?.kid !== selected, 'publisher_retirement_invalid');
      requirePqc(!Object.values(state.issuance).some(row => Object.values(row).includes(selected)), 'publisher_key_still_issuing');
      const time = this.#retirementClock();
      this.#retireSlot(loaded, selected, time);
      const history = state.retirements[selected]!;
      this.#publish(state);
      return () => {
        const latest = this.#retirementClock();
        requirePqc(latest.bootId === history.bootId && latest.monotonicMs >= history.retiredAtMonotonicMs
          && latest.wallTimeMs >= history.retiredAtWallMs, 'publisher_retirement_clock_changed');
      };
    });
  }
  #retirementClock() {
    const value = validateClockReading(this.#options.clock.read());
    requirePqc(value.wallTimeTrusted && value.wallTimeMs >= 0, 'time_uncertain');
    return value;
  }
  #elapsed(history: RetirementRecord, time: ReturnType<ClockGuard['read']>) {
    return time.wallTimeMs >= history.retainUntilWallMs
      && (time.bootId !== history.bootId || time.monotonicMs - history.retiredAtMonotonicMs >= RETIRING_KEY_RETENTION_MS);
  }
  #retentionElapsed(history: RetirementRecord): void {
    requirePqc(this.#elapsed(history, this.#retirementClock()), 'publisher_retention_pending');
  }
  /** Routine retention expiry is not revocation: it removes only an old public
   * verification key, never creates a compromise tombstone or edits a deadline. */
  async pruneRetired(input: MutationInput & { kid: string }): Promise<MutationResult> {
    input = { ...input }; const selected = kid(input.kid);
    return this.#mutate('prune', input, { kid: selected }, loaded => {
      const state = loaded.state, entry = state.snapshot.keys.find(key => key.publicKey.kid === selected);
      const history = state.retirements[selected];
      requirePqc(entry && entry.state === 'retiring' && history && state.rotation?.kid !== selected
        && !Object.values(state.issuance).some(row => Object.values(row).includes(selected)), 'publisher_retirement_invalid');
      this.#retentionElapsed(history);
      state.snapshot.keys = state.snapshot.keys.filter(key => key.publicKey.kid !== selected);
      delete state.retirements[selected]; this.#publish(state);
      return () => this.#retentionElapsed(history);
    });
  }
  #revokeSlot(loaded: Loaded, selected: string) {
    const { state } = loaded;
    requirePqc(state.snapshot.revokedKids.length < MAX_REVOKED_KIDS, 'publisher_revocation_capacity');
    state.snapshot.keys = state.snapshot.keys.filter(key => key.publicKey.kid !== selected);
    state.snapshot.revokedKids.push(selected);
    delete state.retirements[selected];
    for (const row of Object.values(state.issuance)) {
      for (const purpose of BUSINESS_PURPOSES) if (row[purpose] === selected) row[purpose] = { blocked: selected };
    }
    if (state.rotation?.kid === selected) {
      state.rotation.status = 'aborted'; state.lastRotation = state.rotation; state.rotation = null;
    }
    this.#dropSlot(loaded.store, selected);
  }
  async revoke(input: MutationInput & { kid: string }): Promise<MutationResult> {
    input = { ...input };
    const selected = kid(input.kid);
    requirePqc(selected !== this.#anchor.publicKey.kid, 'publisher_directory_key_revocation_denied');
    return this.#mutate('revoke', input, { kid: selected }, loaded => {
      const state = loaded.state;
      if (state.snapshot.revokedKids.includes(selected)) return;
      // Existing rollout keys must be withdrawn through beginRollout, which
      // publishes a usable replacement and updates the same durable record.
      requirePqc(!state.rollout || !state.snapshot.keys.some(k => k.publicKey.kid === selected), 'publisher_rollout_required');
      // A pruned key can still have live sessions. Its canonical public kid is
      // sufficient for an explicit operator tombstone; no private key is needed.
      this.#revokeSlot(loaded, selected);
      this.#publish(state, true);
    });
  }
  async raisePolicy(input: MutationInput & { peer: string; policy: 'pq_only'; inUsePurposes: readonly SignaturePurpose[] }): Promise<MutationResult> {
    input = { ...input };
    const peer = principal(input.peer);
    requirePqc(input.policy === 'pq_only', 'publisher_policy_downgrade');
    const inUsePurposes = purposes(input.inUsePurposes);
    return this.#mutate('policy', input, { peer, policy: input.policy, inUsePurposes }, loaded => {
      const state = loaded.state;
      requirePqc(Object.hasOwn(state.snapshot.peers, peer), 'publisher_peer_missing');
      const checkInventory = () => requirePqc(same(inUsePurposes, purposes(this.#options.inUsePurposes(peer))), 'publisher_purpose_policy_mismatch');
      checkInventory();
      // Both the request and the independent server-owned directional purpose
      // inventory must agree; a staged-key subset cannot weaken this gate.
      requirePqc(inUsePurposes.every(purpose => {
        const selected = state.issuance[peer]![purpose];
        return typeof selected === 'string' && state.snapshot.keys.some(key => key.publicKey.kid === selected
          && key.state === 'active' && key.purposes.includes(purpose));
      }), 'publisher_ack2_required');
      if (state.snapshot.peers[peer]!.policy !== 'pq_only') { state.snapshot.peers[peer]!.policy = 'pq_only'; this.#publish(state); }
      return checkInventory;
    });
  }
  #dropSlot(store: PrivateStore, selected: string): void {
    store.slots = store.slots.filter(slot => {
      if (slot.role !== 'operational' || slot.publicJwk.kid !== selected) return true;
      slot.privateDer.fill(0); return false;
    });
  }

  /** Strict deployments publish a new verification key in one local commit.
   * The old signing pointers remain unchanged until each peer proves readiness.
   * No remote operation occurs while the private store is being replaced. */
  async beginRollout(input: MutationInput & { slot: PrivateSlot; purposes: readonly SignaturePurpose[];
    emergencyKid?: string | null; guard?: () => void }): Promise<MutationResult> {
    input = { ...input };
    const allowed = purposes(input.purposes);
    const emergencyKid = input.emergencyKid == null ? null : kid(input.emergencyKid);
    const slot = await validatePrivateSlot(input.slot);
    try {
      requirePqc(slot.role === 'operational', 'publisher_operational_slot_required');
      return await this.#mutate('rollout', input, { key: slot.publicJwk, purposes: allowed, emergencyKid }, loaded => {
        const { state, store } = loaded, { snapshot, rollout } = state;
        const prior = rollout && !rollout.complete ? rollout : null;
        const clock = this.#retirementClock();
        input.guard?.();
        requirePqc(!state.rotation && (!prior || emergencyKid !== null), 'publisher_rotation_busy');
        requirePqc(rollout?.operationId !== input.operationId && state.lastRotation?.id !== input.operationId,
          'publisher_operation_conflict');
        requirePqc(!rollout || !rolloutReplayed(rollout, input.operationId), 'rotation_operation_completed');
        const recent = [...rollout?.recentOperationDigests ?? []];
        const superseded = rollout?.operationId ?? state.lastRotation?.id;
        if (superseded) recent.push(rolloutReceipt(superseded));
        requirePqc(Object.entries(snapshot.peers).every(([peer, entry]) =>
          entry.policy === 'pq_only' && same(allowed, purposes(this.#options.inUsePurposes(peer)))) &&
          snapshot.keys.some(entry => entry.state === 'active'), 'publisher_rollout_requires_strict_policy');
        requirePqc(!snapshot.keys.some(entry => entry.publicKey.kid === slot.publicJwk.kid)
          && !snapshot.revokedKids.includes(slot.publicJwk.kid), 'publisher_key_reused');
        let selected = slot.publicJwk.kid;
        if (emergencyKid !== null) {
          // Free the compromised slot before testing capacity. A healthy
          // in-flight destination remains usable without starting a second key.
          const affected = snapshot.keys.find(entry => entry.publicKey.kid === emergencyKid);
          requirePqc(affected, 'publisher_rollout_key_unknown');
          if (prior && prior.kid !== emergencyKid) selected = prior.kid;
          else if (affected.state === 'retiring') {
            const active = snapshot.keys.filter(entry => entry.state === 'active');
            requirePqc(active.length === 1, 'publisher_rollout_key_ambiguous');
            selected = active[0]!.publicKey.kid;
          }
          this.#revokeSlot(loaded, emergencyKid);
        }
        let pruned: RetirementRecord | undefined;
        if (selected === slot.publicJwk.kid) {
          if (snapshot.keys.length >= MAX_DIRECTORY_KEYS) {
            const expired = Object.entries(state.retirements)
              .filter(([,r]) => this.#elapsed(r, clock))
              .sort(([,a],[,b]) => a.retainUntilWallMs - b.retainUntilWallMs)[0];
            requirePqc(expired, 'publisher_rollout_capacity_wait');
            const [oldKid, record] = expired;
            pruned = record;
            snapshot.keys = snapshot.keys.filter(k => k.publicKey.kid !== oldKid);
            delete state.retirements[oldKid];
          }
          snapshot.keys.push({ publicKey: slot.publicJwk, state: 'active',
            purposes: [...allowed, 'key-readiness'].sort() as SignaturePurpose[] });
          store.slots.push({ ...slot, privateDer: Buffer.from(slot.privateDer) });
        }
        // An emergency during an ongoing rollout must never renew an older
        // key's lifetime, even across a reboot or several replacements.
        const startedAtWallMs = prior?.startedAtWallMs ?? clock.wallTimeMs;
        state.rollout = {
          operationId: input.operationId, kid: selected, purposes: allowed, emergencyKid,
          recentOperationDigests: recent.slice(-ROLLOUT_RECEIPT_LIMIT),
          startedAtWallMs, deadlineWallMs: startedAtWallMs + ROLLOUT_GRACE_MS,
          startedAtMonotonicMs: prior?.startedAtMonotonicMs ?? clock.monotonicMs,
          bootId: prior?.bootId ?? clock.bootId, complete: false,
          previousKids: snapshot.keys.filter(k => k.state === 'active' && k.publicKey.kid !== selected)
            .map(k => k.publicKey.kid).sort(),
        };
        state.lastRotation = null;
        this.#publish(state);
        return () => {
          const now = this.#retirementClock();
          requirePqc(now.bootId === clock.bootId && now.monotonicMs >= clock.monotonicMs &&
            now.wallTimeMs >= clock.wallTimeMs, 'publisher_rollout_clock_changed');
          if (pruned) this.#retentionElapsed(pruned);
          input.guard?.();
        };
      });
    } finally { slot.privateDer.fill(0); }
  }

  /** A known static peer, including one that missed the entire overlap,
   * may move to the current key only with a new proof for this publication. */
  async acceptRollout(input: MutationInput & { peer: string; proof: ReadinessProofRecord; guard?: () => void }): Promise<MutationResult> {
    input = { ...input };
    const peer = principal(input.peer);
    requireFreshVerifiedReadinessProof(input.proof);
    const history = proof(input.proof);
    const check = () => { this.#freshSwitchProof(history); input.guard?.(); };
    check();
    return this.#mutate('accept-rollout', input, { peer, proof: history }, ({ state }) => {
      const { snapshot, rollout } = state;
      requirePqc(!state.rotation && snapshot.peers[peer]?.policy === 'pq_only'
        && memberState(state.membership, peer) === 'active', 'publisher_peer_inactive');
      const current = snapshot.keys.filter(entry => entry.state === 'active');
      const selected = rollout?.kid ?? (current.length === 1 ? current[0]!.publicKey.kid : null);
      const allowed = purposes(this.#options.inUsePurposes(peer));
      const view = history.version === 2 ? viewFor(snapshot, peer) : snapshot;
      const b = history.binding;
      requirePqc(selected && b.peer === peer && b.kid === selected && b.revision === view.revision
        && b.digest === directoryDigest(view) && current.some(entry => entry.publicKey.kid === selected &&
          allowed.every(purpose => entry.purposes.includes(purpose))), 'publisher_switch_proof_binding');
      for (const purpose of allowed) state.issuance[peer]![purpose] = selected;
      return check;
    });
  }

  /** A disabled or rebound peer keeps its identity, never a stale permission.
   * A fresh publication also invalidates pre-suspension readiness proofs. */
  async clearIssuance(input: MutationInput & { peer: string; guard?: () => void }): Promise<MutationResult> {
    input = { ...input };
    const peer = principal(input.peer);
    return this.#mutate('clear-issuance', input, { peer }, ({ state }) => {
      requirePqc(!state.rotation && state.snapshot.peers[peer]?.policy === 'pq_only', 'publisher_peer_inactive');
      state.issuance[peer] = Object.fromEntries(BUSINESS_PURPOSES.map(p => [p, null]));
      this.#publish(state);
      return input.guard;
    });
  }

  async finishRollout(input: MutationInput & { rolloutId: string; managedSettled: boolean; guard?: () => void }): Promise<MutationResult> {
    input = { ...input };
    const { rolloutId, managedSettled } = input;
    requirePqc(uuid(rolloutId) && typeof managedSettled === 'boolean', 'publisher_rollout_invalid');
    return this.#mutate('finish-rollout', input, { rolloutId, managedSettled }, loaded => {
      const { state } = loaded, r = state.rollout;
      requirePqc(r && r.operationId === rolloutId && !r.complete, 'publisher_rotation_binding');
      const expired = rolloutExpired(r, this.#options.clock), now = this.#retirementClock();
      requirePqc(expired || managedSettled, 'publisher_key_still_issuing');
      for (const row of Object.values(state.issuance)) {
        for (const purpose of BUSINESS_PURPOSES) {
          const pointer = row[purpose];
          if (typeof pointer !== 'string' || pointer === r.kid) continue;
          requirePqc(expired && r.previousKids.includes(pointer), 'publisher_key_still_issuing');
          row[purpose] = null;
        }
      }
      for (const oldKid of r.previousKids) this.#retireSlot(loaded, oldKid, now);
      r.complete = true;
      if (r.previousKids.length) this.#publish(state);
      return () => {
        const t = this.#retirementClock();
        requirePqc(t.bootId === now.bootId && t.monotonicMs >= now.monotonicMs && t.wallTimeMs >= now.wallTimeMs,
          'publisher_retirement_clock_changed');
        input.guard?.();
      };
    });
  }

  /** Explicit operator publication only; the caller durably retains these exact
   * prepared bytes. The publisher floor must already have been provisioned. */
  static async provision(options: LocalPublisherOptions, prepared: Buffer): Promise<void> {
    const publisher = new LocalPublisher(options), store = await decodePrivateStore(prepared, options.binding);
    try {
      const state = publisher.#validate(store);
      requirePqc(store.generation === '0' && same(state, initialPublisherState(state.snapshot))
        && store.slots.length === 1 && store.slots[0]!.role === 'directory', 'publisher_initial_state');
      publisherReconciliation(state.snapshot, publisher.#floor().value);
      await publisher.#io.compareAndSwap(options.file, null, prepared);
    } finally { clearPrivateStore(store); }
  }
}
