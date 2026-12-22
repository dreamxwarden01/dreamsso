import fs from 'node:fs';
import path from 'node:path';
import { createHash, createHmac, timingSafeEqual } from 'node:crypto';
import { bootstrapFingerprint } from '../pqc/bootstrap.js';
import { counter, digest, members } from '../pqc/schema.js';
import { canonicalDigest, canonicalJson } from '../pqc/canonical.js';
import { DurableState } from '../pqc/durableState.js';
import { validateClockFloor } from '../pqc/linuxClock.js';
import { LocalPublisher, type PublisherState } from '../pqc/localPublisher.js';
import { ManagedPeers } from '../pqc/managedPeers.js';
import { validateTrustFloor } from '../pqc/policy.js';
import { clearPrepared, operationId, PreparedRotationStore } from '../pqc/preparedRotation.js';
import { clearPrivateStore, decodePrivateStore, type PrivateBinding } from '../pqc/privateStore.js';
import { InitialProvisioner, type InitialProvisioningRequest } from '../pqc/provisioning.js';
import { runtimeStatePaths } from '../pqc/runtime.js';
import { loadRuntimeTrustConfig, type RuntimeTrustConfig } from '../pqc/runtimeConfig.js';
import { readStateFile, stateDirectory, STATE_FILE_MAX_BYTES } from '../pqc/stateFile.js';

type Paths = { file: string; stateDirectory: string };
type Inventory = { counts: Record<string, number>; blockers: string[] };
const hash = (name: string) => createHash('sha256').update(name).digest('hex');
const deny = (): never => { throw Error('inventory_read_only'); };
function check(value: unknown): asserts value { if (!value) deny(); }

// Match the actual storage contract, including empty lock files. Compare
// identities again after asynchronous decoding to reject a changing view.
export function kekFileWitnesses(directory: string) {
  check(stateDirectory(path.join(directory, 'purpose.bin')) === directory);
  const files = new Map<string, string>();
  for (const name of fs.readdirSync(directory).sort()) {
    const file = path.join(directory, name);
    stateDirectory(file);
    const st = fs.lstatSync(file, { bigint: true });
    check(st.isFile() && st.nlink === 1n && Number(st.uid) === process.getuid?.()
      && (st.mode & 0o777n) === 0o600n);
    check(name.endsWith('.lock') ? st.size === 0n : st.size > 0n && st.size <= STATE_FILE_MAX_BYTES);
    files.set(name, [st.dev, st.ino, st.size, st.mtimeNs, st.ctimeNs].join('/'));
  }
  return files;
}

function json(file: string) {
  const { bytes } = readStateFile(file);
  try {
    const raw = new TextDecoder('utf8', { fatal: true }).decode(bytes);
    const value = JSON.parse(raw);
    check(canonicalJson(value) === raw);
    return value;
  } finally { bytes.fill(0); }
}

export type ArchiveEpoch = Readonly<{ operation: string; epoch: string }>;
export const archiveName = 'provision-archive.json';

export function archiveEpoch(value: ArchiveEpoch): ArchiveEpoch {
  members(value, ['operation', 'epoch']);
  return { operation: operationId(value.operation), epoch: counter(value.epoch) };
}

// Reconstruct the immutable evidence from the retained installation records.
// Only the original preparation and its matching receipt leave the active set.
// Their digests must refer to the original generation-zero publication forever.
export function provisionEvidence(directory: string, pins: RuntimeTrustConfig) {
  const at = (name: string) => path.join(directory, name);
  const intent = json(at('provision-intent.json'));
  const complete = json(at('provision-complete.json'));
  const operator = at('operator-initial-request.json');
  const prepared = digest(complete.artifacts['purpose.bin']);
  const receipt = canonicalDigest({ version: 1, operationId: complete.operationId,
    requestDigest: complete.requestDigest, purposeHash: prepared, anchorFingerprint: bootstrapFingerprint(pins.ownAnchor) });
  return { domain: 'dreamsso/provision-archive/v1', issuer: pins.issuer, storeId: pins.storeId,
    anchor: bootstrapFingerprint(pins.ownAnchor), intent: canonicalDigest(intent), completion: canonicalDigest(complete),
    operator: fs.lstatSync(operator, { throwIfNoEntry: false }) ? canonicalDigest(json(operator)) : null, prepared, receipt };
}

// The directory inventory never reads the cold archive or loads the old KEK.
// An independently supplied epoch additionally excludes a correctly tagged
// record from an earlier use of the same key.
export function readKekArchive(directory: string, pins: RuntimeTrustConfig, key: Buffer) {
  const doc = json(path.join(directory, archiveName));
  members(doc, ['archivedBy', 'current', 'evidence', 'tag']);
  const archivedBy = archiveEpoch(doc.archivedBy as ArchiveEpoch);
  const current = archiveEpoch(doc.current as ArchiveEpoch);
  check(BigInt(archivedBy.epoch) <= BigInt(current.epoch)
    && (archivedBy.epoch === current.epoch) === (archivedBy.operation === current.operation));
  const evidence = provisionEvidence(directory, pins);
  check(canonicalJson(evidence) === canonicalJson(doc.evidence));
  const tag = createHmac('sha256', key).update(canonicalJson({ archivedBy, current, evidence })).digest();
  check(timingSafeEqual(tag, Buffer.from(digest(doc.tag), 'hex')));
  return { archivedBy, current, evidence };
}

// Runtime admission is deliberately independent of ordinary signing rollouts.
export function verifyKekArchive(stateDirectory: string, key: Buffer, trustFile: string,
  operation: string, epoch: string): void {
  try {
    const pins = loadRuntimeTrustConfig(trustFile);
    check(pins.privateSealing === 'aes-256-gcm' && key.length === 32 && key.some(v => v !== 0));
    const at = (name: string) => path.join(stateDirectory, name);
    const { current } = readKekArchive(stateDirectory, pins, key);
    check(canonicalJson(current) === canonicalJson(archiveEpoch({ operation, epoch })));
    const lock = fs.lstatSync(at(archiveName + '.lock'));
    check(lock.isFile() && !lock.size && lock.nlink === 1 && lock.uid === process.getuid?.()
      && (lock.mode & 0o777) === 0o600);
    for (const name of ['provision-prepared.bin', 'provision-prepared.json']) {
      check(!fs.lstatSync(at(name), { throwIfNoEntry: false })
        && !fs.lstatSync(at(name + '.lock'), { throwIfNoEntry: false }));
    }
  } catch { throw Error('kek_archive_invalid'); }
}

// The completion receipt covers the original publication. A live publisher
// legitimately changes its ciphertext and floors. Rebuild only the deterministic
// generation-zero frames in memory and let the original inspector verify the
// sealed root, original request, receipt and every initial artifact digest.
async function checkProvision(directory: string, pins: RuntimeTrustConfig, key: Buffer,
  files: Map<string, string>, hasMembership: boolean, expected?: ArchiveEpoch | null) {
  const at = (name: string) => path.join(directory, name);
  const request: InitialProvisioningRequest = json(at('provision-intent.json')).request;
  check(request.issuer === pins.issuer && request.storeId === pins.storeId);
  const initial = pins.peers.filter(pin => request.peers.some(p => p.issuer === pin.issuer && p.origin === pin.origin));
  check(initial.length === request.peers.length && (hasMembership || initial.length === pins.peers.length));
  const completion = json(at('provision-complete.json'));
  check(completion.pinConfigDigest === canonicalDigest({ ...pins, peers: initial }));
  if (files.has('operator-initial-request.json')) {
    const { issuer, storeId, origin, peers, pqOnly } = request;
    const planDigest = canonicalDigest({ issuer, storeId, origin, peers, ...(pqOnly ? { pqOnly } : {}) });
    check(canonicalJson(json(at('operator-initial-request.json'))) === canonicalJson({
      version: 1, service: 'sso', operationId: request.operationId, planDigest, request,
    }));
  }
  if (files.has(archiveName)) {
    check(expected !== null && !files.has('provision-prepared.bin') && !files.has('provision-prepared.json'));
    const marker = readKekArchive(directory, pins, key);
    if (expected !== undefined) check(canonicalJson(marker.current) === canonicalJson(archiveEpoch(expected)));
    return;
  }
  check(expected == null);
  const paths = runtimeStatePaths(directory, pins.issuer);
  const frames = new Map<string, object>();
  const frame = (file: string, kind: string, issuer: string, value: object) =>
    frames.set(file, { version: 1, kind, issuer, storeId: pins.storeId, generation: '0', value });
  const { bootId, monotonicMs, wallTimeMs } = request.clockBaseline;
  frame(paths.clock, 'clock-floor', pins.issuer, { version: 1, bootId, monotonicMs, wallTimeMs, lowerBoundMs: wallTimeMs });
  for (const { issuer, epoch } of [pins.ownAnchor, ...initial.map(p => p.anchor)]) {
    const own = issuer === pins.issuer;
    frame(own ? paths.publisher : paths.receiver(issuer), own ? 'publisher-floor' : 'receiver-floor', issuer, {
      version: 1, issuer, anchorEpoch: epoch, revision: '0', contentDigest: null, revokedKids: [],
      peers: !own && request.pqOnly ? { [pins.issuer]: { policy: 'pq_only' } } : {},
    });
  }
  const tool = new InitialProvisioner({ directory, sealing: { mode: 'aes-256-gcm', key }, io: {
    read(file) {
      if (frames.has(file)) return Buffer.from(canonicalJson(frames.get(file)));
      return readStateFile(file === paths.purpose ? at('provision-prepared.bin') : file).bytes;
    },
    compareAndSwap: deny,
  } });
  try {
    const original = await tool.inspectInitial(request);
    check(original.phase === 'published' && canonicalJson(original.anchor) === canonicalJson(pins.ownAnchor));
  } finally { tool.close(); }
}

async function checkPublisher(directory: string, pins: RuntimeTrustConfig, binding: PrivateBinding, report: Inventory) {
  const { issuer, storeId } = pins;
  const paths = runtimeStatePaths(directory, issuer);
  const floor = new DurableState(paths.publisher, { issuer, storeId, kind: 'publisher-floor' }, validateTrustFloor);
  // inspectLocal validates key pairs, the pinned root, membership and the
  // publisher floor. Never call inspect(), which could reconcile that floor.
  const publisher = new LocalPublisher({
    file: paths.purpose, binding, anchorPin: { storeId, anchor: pins.ownAnchor },
    publisherFloor: { file: floor.file, binding: floor.binding, read: () => floor.read(), compareAndSwap: deny },
    io: { read: readStateFile, compareAndSwap: deny }, clock: { read: deny, assertBusinessTime: deny },
    serving: { build: 'inventory', instance: 'offline' }, inUsePurposes: deny, channelForPurpose: deny,
  });
  const view = await publisher.inspectLocal();
  const { counts, blockers } = report;
  check(!view.membership || view.membership.pinsDigest === canonicalDigest(pins));
  check(Object.keys(view.snapshot.peers).length === pins.peers.length
    && pins.peers.every(p => Object.hasOwn(view.snapshot.peers, p.issuer)));
  if (view.reconciliation !== 'serve') blockers.push('pq_publisher_floor_pending');
  counts.pqActiveKeys = view.snapshot.keys.filter(k => k.state === 'active').length;
  counts.pqStagedKeys = view.snapshot.keys.filter(k => k.state === 'staged').length;
  counts.pqRetiringKeys = view.snapshot.keys.filter(k => k.state === 'retiring').length;
  if (!counts.pqActiveKeys) blockers.push('pq_no_active_key');
  if (view.rollout && !view.rollout.complete) blockers.push('pq_rollout_pending');
  // The publisher's public inspection omits the coordinated rotation record.
  const record = readStateFile(paths.purpose);
  try {
    check(record.digest === view.digest);
    const store = await decodePrivateStore(record.bytes, binding);
    try {
      counts.pqOperationalKeys = store.slots.filter(s => s.role === 'operational').length;
      counts.pqDirectoryKeys = store.slots.filter(s => s.role === 'directory').length;
      // The same digest was authenticated and validated by inspectLocal above.
      const state = store.state as PublisherState;
      if (state.rotation || counts.pqStagedKeys) blockers.push('pq_rotation_pending');
      const published = new Set(view.snapshot.keys.filter(k => k.state !== 'staged').map(k => k.publicKey.kid));
      return { membership: view.membership, lastRotation: state.lastRotation, published };
    } finally { clearPrivateStore(store); }
  } finally { record.bytes.fill(0); }
}

function checkFloors(directory: string, pins: RuntimeTrustConfig, files: Map<string, string>, known: Set<string>,
  counts: Record<string, number>) {
  const paths = runtimeStatePaths(directory, pins.issuer);
  const { storeId } = pins;
  new DurableState(paths.clock, { issuer: pins.issuer, storeId, kind: 'clock-floor' }, validateClockFloor).read();
  for (const { issuer, anchor } of pins.peers) {
    const file = paths.receiver(issuer), name = path.basename(file);
    known.add(name);
    const binding = { issuer, storeId, kind: 'receiver-floor' as const };
    const current = new DurableState(file, binding, validateTrustFloor).read();
    check(current.value.issuer === issuer && current.value.anchorEpoch === anchor.epoch);
    if (current.value.version === 2) check(current.value.peers[pins.issuer]?.policy === 'pq_only');
    counts.pqReceiverFloors++;
    let checkpoint = false;
    for (const entry of files.keys()) {
      if (!entry.startsWith(name + '.v1-') || entry.endsWith('.lock')) continue;
      const old = new DurableState(path.join(directory, entry), binding, validateTrustFloor).read();
      check(entry === name + '.v1-' + old.digest && old.value.version === 1 && old.value.issuer === issuer
        && old.value.anchorEpoch === anchor.epoch && current.value.version === 2
        && BigInt(old.generation) < BigInt(current.generation) && BigInt(old.value.revision) < BigInt(current.value.revision));
      check(old.value.revokedKids.every(kid => current.value.revokedKids.includes(kid)));
      known.add(entry);
      checkpoint = true;
      counts.pqArchivedFloors++;
    }
    // The static initializer starts at v1. The sole upgrade path preserves
    // its prior frame before committing a scoped v2 receiver floor.
    check(current.value.version === 1 || checkpoint);
  }
}

async function checkManaged(directory: string, pins: RuntimeTrustConfig, key: Buffer,
  known: Set<string>, published: Set<string>, report: Inventory) {
  const { counts, blockers } = report;
  const registry = new ManagedPeers(directory, pins, key);
  try {
    for (const id of registry.ids()) {
      const { value } = registry.read(id);
      counts.pqManagedPeers++;
      if (value.staticPin) counts.pqStaticOverrides++;
      if (value.retiredBy) counts.pqRetiredPeers++;
      else if (value.suspendedBy) counts.pqSuspendedPeers++;
      else if (!value.signingKid) counts.pqPendingActivation++;
      else {
        counts.pqActivatedPeers++;
        if (!published.has(value.signingKid)) blockers.push('pq_managed_signer_unavailable');
      }
      if (value.staged) blockers.push('pq_managed_rotation_pending');
      const suffix = hash(id) + '.json';
      known.add('scoped-peer-' + suffix);
      const name = 'scoped-root-' + suffix, witness = path.join(directory, name);
      // ManagedPeers accepts a suspended transition while the witness is
      // pending. Inventory must flag that state, never complete it.
      if (fs.lstatSync(witness, { throwIfNoEntry: false })) {
        known.add(name);
        counts.pqRootWitnesses++;
        const root = json(witness);
        if (root.generation !== (value.trustGeneration ?? '1') || root.root !== value.pin.anchor.publicKey.kid)
          blockers.push('pq_witness_pending');
      } else if (value.previousRoots || value.staticPin) blockers.push('pq_witness_pending');
    }
  } finally { await registry.close(); }
}

/** Offline aggregate only. No service initialization, clocks, network requests,
 * file repairs or publication. The shared durable reader may fsync existing
 * bytes. File identity checks detect drift but do not replace a writer hold. */
export async function inspectKekFiles(paths: Paths, issuer: string, key: Buffer,
  expected?: ArchiveEpoch | null): Promise<Inventory> {
  const counts = {
    pqStateFiles: 0, pqLockFiles: 0, pqUnknownFiles: 0, pqStaticPeers: 0, pqOperationalKeys: 0,
    pqDirectoryKeys: 0, pqActiveKeys: 0, pqStagedKeys: 0, pqRetiringKeys: 0, pqRotationFiles: 0,
    pqProvisionedRoots: 0, pqArchivedRoots: 0, pqReceiverFloors: 0, pqArchivedFloors: 0, pqManagedPeers: 0,
    pqRootWitnesses: 0, pqStaticOverrides: 0, pqPendingActivation: 0, pqActivatedPeers: 0, pqSuspendedPeers: 0, pqRetiredPeers: 0,
  };
  const report = { counts, blockers: [] as string[] };
  let stage = 'pq_trust_invalid';
  try {
    const { file, stateDirectory: directory } = paths;
    const pins = loadRuntimeTrustConfig(file);
    check(pins.issuer === issuer && pins.privateSealing === 'aes-256-gcm' && key.length === 32 && key.some(v => v !== 0));
    counts.pqStaticPeers = pins.peers.length;
    stage = 'pq_files_invalid';
    const before = kekFileWitnesses(directory);
    const known = new Set([archiveName, 'purpose.bin', 'publisher-floor.json', 'clock-floor.json', 'provision-intent.json',
      'provision-prepared.json', 'provision-prepared.bin', 'provision-complete.json', 'operator-initial-request.json']);
    counts.pqLockFiles = [...before.keys()].filter(name => name.endsWith('.lock')).length;
    counts.pqStateFiles = before.size - counts.pqLockFiles;
    stage = 'pq_publisher_invalid';
    const binding: PrivateBinding = { issuer, storeId: pins.storeId, sealing: { mode: 'aes-256-gcm', key } };
    const view = await checkPublisher(directory, pins, binding, report);
    stage = 'pq_rotation_invalid';
    const rotation = await new PreparedRotationStore(path.join(directory, 'rotation.bin'), binding).read();
    if (!rotation && view.lastRotation?.status === 'complete') report.blockers.push('pq_rotation_missing');
    if (rotation) {
      try {
        known.add('rotation.bin');
        counts.pqRotationFiles++;
        if (rotation.metadata.phase !== 'complete') report.blockers.push('pq_rotation_pending');
        else if (view.lastRotation?.status === 'complete')
          check(rotation.metadata.operationId === view.lastRotation.id && rotation.metadata.publicKey?.kid === view.lastRotation.kid);
      } finally { clearPrepared(rotation); }
    }
    stage = 'pq_provision_invalid';
    await checkProvision(directory, pins, key, before, !!view.membership, expected);
    if (before.has(archiveName)) counts.pqArchivedRoots++;
    else counts.pqProvisionedRoots++;
    stage = 'pq_floor_invalid';
    checkFloors(directory, pins, before, known, counts);
    stage = 'pq_managed_invalid';
    await checkManaged(directory, pins, key, known, view.published, report);
    for (const name of before.keys()) {
      if (known.has(name) || (name.endsWith('.lock') && known.has(name.slice(0, -5)) && before.has(name.slice(0, -5)))) continue;
      counts.pqUnknownFiles++;
    }
    if (counts.pqUnknownFiles) report.blockers.push('pq_unknown_files');
    // A writer creates a persistent lock before publishing a file. Never
    // silently repair a partial backup by taking a lock during inspection.
    for (const name of known) {
      if (before.has(name) && !before.has(name + '.lock')) report.blockers.push('pq_lock_missing');
    }
    stage = 'pq_files_changed';
    const after = kekFileWitnesses(directory);
    check(before.size === after.size && [...before].every(([name, value]) => after.get(name) === value)
      && canonicalDigest(loadRuntimeTrustConfig(file)) === canonicalDigest(pins));
  } catch { report.blockers.push(stage); }
  report.blockers = [...new Set(report.blockers)];
  return report;
}
