import {stateIoFaulted,isStateIoFault,StateFileError} from './stateFile.js';
import { createHash } from 'node:crypto';
import { canonicalJson } from './canonical.js';
import { requirePqc } from './errors.js';
import type { LocalPublisher, MutationInput, MutationResult } from './localPublisher.js';
import { generatePrivateSlot, validatePrivateSlot, type PrivateSlot } from './privateStore.js';
import { clearPrepared, operationId, validatePreparedMetadata, type PreparedRotationMetadata, type PreparedRotationPort,
  type PreparedRotationRecord, type RotationIntent, type RotationStep, type RotationSummary } from './preparedRotation.js';
import type { ReadinessProofRecord } from './readiness.js';
import type { SignaturePurpose } from './types.js';

type PublisherView = Awaited<ReturnType<LocalPublisher['inspect']>> & {
  retirements?: Record<string, { retainUntilWallMs: number }>;
};
export interface RotationPublisher extends Pick<LocalPublisher, 'stage' | 'recordVerifiedAck' | 'activate' | 'switchIssuance' | 'retire'> {
  inspect(): Promise<PublisherView>;
  pruneRetired(input: MutationInput & { kid: string }): Promise<MutationResult>;
}
export interface RotationDriverOptions {
  managedBarrier?:(kid:string,phase:'staged'|'active'|'retire')=>Promise<void>;
  publisher: RotationPublisher;
  prepared: PreparedRotationPort;
  performReadiness(peer: string, phase: 'staged' | 'active', options?: { freshDirectory?: boolean }): Promise<ReadinessProofRecord>;
  /** Fresh authenticated directory/OS-clock confirmation; no key generation or
   * policy reset. LP still performs its own authoritative retirement checks. */
  confirmBusinessTime?: () => Promise<void>;
  /** Test injection only. Production never generates a directory identity here. */
  generate?: () => Promise<PrivateSlot>;
}
export interface RotationStart {
  operationId: string;
  peers: string[];
  purposes: SignaturePurpose[];
}
export interface RotationStatus {
  operationId: string;
  kid: string | null;
  phase: 'prepared' | 'staged' | 'active' | 'complete' | 'stalled';
  pendingStep: RotationStep | null;
  peers: { issuer: string; staged: boolean; active: boolean; switched: boolean }[];
  retryable: boolean;
  reason: 'pending' | 'reserved_without_key' | 'publisher_changed' | 'rotation_aborted' | 'capacity_wait' | 'retryable' | null;
  previous: RotationSummary | null;
}
function equal(left: unknown, right: unknown): boolean { return canonicalJson(left) === canonicalJson(right); }
function attemptId(operation: string, count: string, kind: RotationStep, peer: string | null, kid: string | null): string {
  const bytes = createHash('sha256').update(canonicalJson({ operation, count, kind, peer, kid })).digest().subarray(0, 16);
  bytes[6] = (bytes[6]! & 15) | 64; bytes[8] = (bytes[8]! & 63) | 128;
  const hex = bytes.toString('hex');
  return [hex.slice(0, 8), hex.slice(8, 12), hex.slice(12, 16), hex.slice(16, 20), hex.slice(20)].join('-');
}
function mutation(intent: RotationIntent): MutationInput {
  return { operationId: intent.id, expectedGeneration: intent.expectedGeneration, expectedDigest: intent.expectedDigest };
}
function samePlan(record: PreparedRotationMetadata, input: RotationStart): boolean {
  return record.operationId === input.operationId && equal(record.peers, [...input.peers].sort())
    && equal(record.purposes, [...input.purposes].sort());
}
function switched(metadata: PreparedRotationMetadata, view: PublisherView, peer: string): boolean {
  return metadata.publicKey !== null && metadata.purposes.every(purpose => view.issuance[peer]?.[purpose] === metadata.publicKey!.kid);
}
function owned(metadata: PreparedRotationMetadata, view: PublisherView): boolean {
  return !!view.rotation && view.rotation.id === metadata.operationId && view.rotation.kid === metadata.publicKey?.kid
    && equal([...view.rotation.peers].sort(), metadata.peers);
}
function status(metadata: PreparedRotationMetadata, view: PublisherView, reason: RotationStatus['reason'] = null): RotationStatus {
  const ours = owned(metadata, view), aborted = ours && view.rotation!.status === 'aborted';
  const changed = metadata.phase === 'running' && !ours || metadata.phase === 'prepared' && !ours
    && !!view.rotation && ['staged', 'active'].includes(view.rotation.status);
  const phase: RotationStatus['phase'] = metadata.phase === 'complete' ? 'complete'
    : metadata.phase === 'reserved' ? 'stalled' : aborted || changed || reason === 'publisher_changed' ? 'stalled'
      : ours && ['staged', 'active', 'complete'].includes(view.rotation!.status)
        ? view.rotation!.status === 'staged' ? 'staged' : 'active' : 'prepared';
  const issue = metadata.phase === 'reserved' ? 'reserved_without_key' : aborted ? 'rotation_aborted' : changed ? 'publisher_changed' : reason;
  return { operationId: metadata.operationId, kid: metadata.publicKey?.kid ?? null, phase, pendingStep: metadata.pending?.kind ?? null,
    peers: metadata.peers.map(issuer => ({ issuer, staged: ours && !!view.rotation!.acknowledgements[issuer]?.staged,
      active: ours && !!view.rotation!.acknowledgements[issuer]?.active, switched: switched(metadata, view, issuer) })),
    retryable: phase !== 'complete' && phase !== 'stalled', reason: issue ?? (phase === 'complete' ? null : 'pending'),
    previous: metadata.previous ? { ...metadata.previous } : null };
}

/** Explicit admin/operator work queue. No constructor generation or background
 * loop; advance performs at most one publisher mutation. HTTP status reads never
 * call advance. Protected publisher inspection may reconcile a security floor. */
export class RotationDriver {
  readonly #options: RotationDriverOptions;
  #starting: { plan: string; promise: Promise<RotationStatus> } | undefined;
  #advancing: Promise<RotationStatus | null> | undefined;
  #closed = false;
  #ioFault = false;
  constructor(options: RotationDriverOptions) { this.#options = options; }
  operatorRequired(): boolean { return this.#ioFault || stateIoFaulted(); }
  #fault(error: unknown): void { if (isStateIoFault(error) || stateIoFaulted()) { this.#ioFault = true; throw new StateFileError('state_io_fault'); } }
  #open(): void { if (this.operatorRequired()) throw new StateFileError('state_io_fault'); requirePqc(!this.#closed, 'rotation_driver_closed'); }

  async status(requestedOperation?: string): Promise<RotationStatus | null> {
    if (requestedOperation !== undefined) operationId(requestedOperation);
    this.#open(); const record = await this.#options.prepared.read();
    if (!record) return null;
    try {
      if (requestedOperation && requestedOperation !== record.metadata.operationId) {
        const previous = record.metadata.previous;
        return previous?.operationId === requestedOperation ? { operationId: previous.operationId, kid: previous.kid,
          phase: 'complete', pendingStep: null, peers: [], retryable: false, reason: null, previous: null } : null;
      }
      return status(record.metadata, await this.#options.publisher.inspect());
    }
    finally { clearPrepared(record); }
  }

  async start(input: RotationStart): Promise<RotationStatus> {
    this.#open(); operationId(input.operationId);
    const stable = validatePreparedMetadata({ version: 1, ...input, previousKids: [], phase: 'reserved', publicKey: null,
      attempt: '0', pending: null, previous: null });
    input = { operationId: stable.operationId, peers: stable.peers, purposes: stable.purposes };
    const plan = canonicalJson(input);
    if (this.#starting) {
      requirePqc(this.#starting.plan === plan, 'rotation_operation_conflict');
      return this.#starting.promise;
    }
    requirePqc(!this.#advancing, 'rotation_busy');
    const work = this.#start(input); this.#starting = { plan, promise: work };
    try { return await work; } catch (error) { this.#fault(error); throw error; } finally { if (this.#starting?.promise === work) this.#starting = undefined; }
  }
  async #start(input: RotationStart): Promise<RotationStatus> {
    const previous = await this.#options.prepared.read();
    let reserved: PreparedRotationRecord | null = null, generated: PrivateSlot | null = null;
    try {
      if (previous && previous.metadata.operationId === input.operationId) {
        requirePqc(samePlan(previous.metadata, input), 'rotation_operation_conflict');
        return status(previous.metadata, await this.#options.publisher.inspect());
      }
      requirePqc(previous?.metadata.previous?.operationId !== input.operationId, 'rotation_operation_completed');
      requirePqc(!previous || previous.metadata.phase === 'complete', 'rotation_busy');
      const view = await this.#options.publisher.inspect();
      requirePqc(view.rotation?.id !== input.operationId, 'rotation_operation_completed');
      requirePqc(!view.rotation || ['complete', 'aborted'].includes(view.rotation.status), 'rotation_busy');
      requirePqc(view.snapshot.keys.length < 4 || view.snapshot.keys.some(key => key.state === 'retiring'), 'rotation_capacity_wait');
      const publicMetadata = validatePreparedMetadata({ version: 1, operationId: input.operationId, peers: input.peers,
        purposes: input.purposes, previousKids: [], phase: 'reserved', publicKey: null, attempt: '0', pending: null,
        previous: previous ? { operationId: previous.metadata.operationId, kid: previous.metadata.publicKey!.kid, phase: 'complete' } : null });
      requirePqc(publicMetadata.peers.every(peer => Object.hasOwn(view.snapshot.peers, peer)), 'rotation_peer_unknown');
      publicMetadata.previousKids = [...new Set(publicMetadata.peers.flatMap(peer => publicMetadata.purposes
        .map(purpose => view.issuance[peer]?.[purpose]).filter((key): key is string => typeof key === 'string')))].sort();
      // Only a positively acknowledged reservation winner can generate. A lost
      // reservation reply or a crashed reserved record never generates on retry.
      await this.#options.prepared.replace(previous, publicMetadata, null);
      reserved = await this.#options.prepared.read();
      requirePqc(reserved && equal(reserved.metadata, publicMetadata) && reserved.slot === null, 'rotation_reservation_changed');
      this.#open();
      generated = await (this.#options.generate ?? (() => generatePrivateSlot('operational')))();
      const checked = await validatePrivateSlot(generated);
      try { requirePqc(checked.role === 'operational', 'rotation_operational_only'); }
      finally { checked.privateDer.fill(0); }
      this.#open();
      const prepared: PreparedRotationMetadata = { ...publicMetadata, phase: 'prepared', publicKey: generated.publicJwk };
      try { await this.#options.prepared.replace(reserved, prepared, generated); }
      catch (error) {
        this.#fault(error);
        const observed = await this.#options.prepared.read();
        try {
          requirePqc(observed && equal(observed.metadata, prepared) && observed.slot !== null, 'rotation_preparation_uncertain');
        } finally { clearPrepared(observed); }
      }
      return status(prepared, await this.#options.publisher.inspect());
    } finally { clearPrepared(previous); clearPrepared(reserved); generated?.privateDer.fill(0); }
  }

  async advance(expectedOperationId?: string): Promise<RotationStatus | null> {
    this.#open();
    if (expectedOperationId !== undefined) operationId(expectedOperationId);
    if (this.#advancing) { const result=await this.#advancing; requirePqc(expectedOperationId===undefined||result?.operationId===expectedOperationId,'rotation_operation_mismatch'); return result; }
    requirePqc(!this.#starting, 'rotation_busy');
    const work = this.#advance(expectedOperationId); this.#advancing = work;
    try { return await work; } catch (error) { this.#fault(error); throw error; } finally { if (this.#advancing === work) this.#advancing = undefined; }
  }

  #observed(metadata: PreparedRotationMetadata, intent: RotationIntent, view: PublisherView): boolean {
    if (intent.kind === 'prune') return view.lastMutation?.id === intent.id && view.lastMutation.kind === 'prune'
      && !view.snapshot.keys.some(key => key.publicKey.kid === intent.kid) && !view.snapshot.revokedKids.includes(intent.kid!);
    if (intent.kind === 'retire') return owned(metadata, view)
      && view.snapshot.keys.some(key => key.publicKey.kid === intent.kid && key.state === 'retiring');
    if (!owned(metadata, view) || view.rotation!.status === 'aborted') return false;
    if (intent.kind === 'stage') return view.snapshot.keys.some(key => key.publicKey.kid === metadata.publicKey!.kid);
    if (intent.kind === 'activate') return ['active', 'complete'].includes(view.rotation!.status);
    if (intent.kind === 'switch') return switched(metadata, view, intent.peer!);
    return !!view.rotation!.acknowledgements[intent.peer!]?.[intent.kind === 'ack-staged' ? 'staged' : 'active'];
  }

  #choose(metadata: PreparedRotationMetadata, view: PublisherView): { kind: RotationStep; peer: string | null; kid: string | null } | 'complete' | 'capacity' | 'changed' {
    const step = (kind: RotationStep, peer: string | null = null, kid: string | null = null) => ({ kind, peer, kid });
    if (metadata.phase === 'prepared' && !owned(metadata, view)) {
      if (view.rotation && !['complete', 'aborted'].includes(view.rotation.status)) return 'changed';
      if (view.snapshot.keys.length >= 4) {
        const retired = view.snapshot.keys.filter(key => key.state === 'retiring').sort((a, b) =>
          (view.retirements?.[a.publicKey.kid]?.retainUntilWallMs ?? Infinity) - (view.retirements?.[b.publicKey.kid]?.retainUntilWallMs ?? Infinity));
        return retired[0] ? step('prune', null, retired[0].publicKey.kid) : 'capacity';
      }
      return step('stage');
    }
    if (!owned(metadata, view) || view.rotation!.status === 'aborted') return 'changed';
    if (view.rotation!.status === 'staged') {
      const peer = metadata.peers.find(value => !view.rotation!.acknowledgements[value]?.staged);
      return peer ? step('ack-staged', peer) : step('activate');
    }
    if (view.rotation!.status === 'active') {
      const missing = metadata.peers.find(value => !view.rotation!.acknowledgements[value]?.active);
      if (missing) return step('ack-active', missing);
      const target = metadata.peers.find(value => !switched(metadata, view, value));
      return target ? step('switch', target) : 'changed';
    }
    if (view.rotation!.status !== 'complete' || metadata.peers.some(peer => !switched(metadata, view, peer))) return 'changed';
    const unused = metadata.previousKids.find(id => view.snapshot.keys.some(key => key.publicKey.kid === id && key.state === 'active')
      && !Object.values(view.issuance).some(row => Object.values(row).includes(id)));
    return unused ? step('retire', null, unused) : 'complete';
  }

  async #execute(record: PreparedRotationRecord, intent: RotationIntent): Promise<void> {
    this.#open(); const publisher = this.#options.publisher, input = mutation(intent), metadata = record.metadata;
    if (intent.kind === 'stage') {
      requirePqc(record.slot && record.slot.publicJwk.kid === metadata.publicKey!.kid, 'rotation_prepared_key_missing');
      await publisher.stage({ ...input, slot: record.slot, purposes: metadata.purposes, peers: metadata.peers });
    } else if (intent.kind === 'ack-staged' || intent.kind === 'ack-active') {
      const proof = await this.#options.performReadiness(intent.peer!, intent.kind === 'ack-staged' ? 'staged' : 'active');
      this.#open();
      await publisher.recordVerifiedAck({ ...input, proof });
    } else if (intent.kind === 'activate') {
      await this.#options.managedBarrier?.(metadata.publicKey!.kid,'staged');
      this.#open();await publisher.activate({ ...input, rotationId: metadata.operationId });
    }
    else if (intent.kind === 'switch') {
      await this.#options.managedBarrier?.(metadata.publicKey!.kid,'active');
      this.#open();
      // A previously recorded ACK2 can outlive a peer restart. Obtain a new
      // signed proof immediately before the one atomic proof+pointer CAS.
      const activeProof = await this.#options.performReadiness(intent.peer!, 'active', { freshDirectory: true });
      this.#open();
      const freshInput = { ...input, rotationId: metadata.operationId, peer: intent.peer!, activeProof };
      await publisher.switchIssuance(freshInput);
    }
    else {
      await this.#options.confirmBusinessTime?.(); this.#open();
      if (intent.kind === 'retire') {
        await this.#options.managedBarrier?.(intent.kid!,'retire');
        this.#open();await publisher.retire({ ...input, kid: intent.kid! });
      }
      else await publisher.pruneRetired({ ...input, kid: intent.kid! });
    }
  }

  async #settle(record: PreparedRotationRecord, intent: RotationIntent, failed = false): Promise<RotationStatus> {
    const view = await this.#options.publisher.inspect();
    if (this.#observed(record.metadata, intent, view)) {
      const metadata = { ...record.metadata, pending: null,
        phase: intent.kind === 'stage' ? 'running' as const : record.metadata.phase };
      await this.#options.prepared.replace(record, metadata, intent.kind === 'stage' ? null : record.slot);
      return status(metadata, view);
    }
    if (view.generation !== intent.expectedGeneration || view.digest !== intent.expectedDigest) return status(record.metadata, view, 'publisher_changed');
    if (intent.kind === 'ack-staged' || intent.kind === 'ack-active' || intent.kind === 'switch') {
      // A persisted JSON token can never regain the live proof brand. The
      // unchanged publisher proves no ACK was recorded; next advance obtains
      // a new challenge and uses a new durably assigned attempt ID.
      const metadata = { ...record.metadata, pending: null };
      await this.#options.prepared.replace(record, metadata, record.slot);
      return status(metadata, view, 'retryable');
    }
    return status(record.metadata, view, intent.kind === 'prune' ? 'capacity_wait' : failed ? 'retryable' : 'pending');
  }

  async #advance(expectedOperationId?: string): Promise<RotationStatus | null> {
    let record = await this.#options.prepared.read();
    if (!record) { requirePqc(expectedOperationId===undefined,'rotation_operation_missing'); return null; }
    try {
      requirePqc(expectedOperationId===undefined||record.metadata.operationId===expectedOperationId,'rotation_operation_mismatch');
      const view = await this.#options.publisher.inspect();
      if (record.metadata.phase === 'reserved' || record.metadata.phase === 'complete') return status(record.metadata, view);
      if (record.metadata.pending) {
        const intent = record.metadata.pending;
        if (this.#observed(record.metadata, intent, view)) return this.#settle(record, intent);
        if (view.generation !== intent.expectedGeneration || view.digest !== intent.expectedDigest) return status(record.metadata, view, 'publisher_changed');
        if (intent.kind.startsWith('ack-') || intent.kind === 'switch') return this.#settle(record, intent);
      } else {
        const chosen = this.#choose(record.metadata, view);
        if (chosen === 'capacity' || chosen === 'changed') return status(record.metadata, view, chosen === 'capacity' ? 'capacity_wait' : 'publisher_changed');
        if (chosen === 'complete') {
          const metadata = { ...record.metadata, phase: 'complete' as const, pending: null };
          await this.#options.prepared.replace(record, metadata, null); return status(metadata, view);
        }
        const attempt = String(BigInt(record.metadata.attempt) + 1n);
        const intent: RotationIntent = { ...chosen,
          id: chosen.kind === 'stage' ? record.metadata.operationId : attemptId(record.metadata.operationId, attempt, chosen.kind, chosen.peer, chosen.kid),
          expectedGeneration: view.generation, expectedDigest: view.digest };
        const metadata = { ...record.metadata, attempt, pending: intent };
        await this.#options.prepared.replace(record, metadata, record.slot);
        clearPrepared(record); record = await this.#options.prepared.read();
        requirePqc(record && equal(record.metadata, metadata), 'rotation_intent_changed');
      }
      const intent = record.metadata.pending!;
      try { await this.#execute(record, intent); }
      catch (error) { this.#fault(error); return await this.#settle(record, intent, true); }
      return await this.#settle(record, intent);
    } finally { clearPrepared(record); }
  }

  /** Stop scheduling first. Closing does not delete durable intent or prepared
   * input. An in-flight publisher outcome is still observed and recorded. */
  async close(): Promise<void> {
    this.#closed = true;
    await Promise.allSettled([this.#starting?.promise, this.#advancing].filter((value): value is Promise<RotationStatus> => !!value));
  }
}
