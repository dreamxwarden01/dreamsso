// Offline staging only. The caller holds the maintenance lock, has a verified
// checkpoint of the entire source, and owns all commit / recovery decisions.
import { createHmac, timingSafeEqual } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { isDeepStrictEqual } from 'node:util';
import { canonicalJson } from '../pqc/canonical.js';
import { clearPrepared, decodePreparedRotation, encodePreparedRotation } from '../pqc/preparedRotation.js';
import { clearPrivateStore, decodePrivateStore, encodePrivateStore, type PrivateBinding } from '../pqc/privateStore.js';
import { loadRuntimeTrustConfig, type RuntimeTrustConfig } from '../pqc/runtimeConfig.js';
import { digest } from '../pqc/schema.js';
import { readStateFile, stateDirectory } from '../pqc/stateFile.js';
import {
  archiveEpoch, archiveName, inspectKekFiles, kekFileWitnesses, provisionEvidence,
  readKekArchive, verifyKekArchive, type ArchiveEpoch,
} from './kekFiles.js';

function requireState(value: unknown): asserts value {
  if (!value) throw Error('kek_stage_invalid');
}

function archive(source: string, pins: RuntimeTrustConfig, from: Buffer, to: Buffer, current: ArchiveEpoch,
  first: boolean): Buffer {
  const evidence = provisionEvidence(source, pins);
  let archivedBy = current;
  if (first) {
    // Bind the original ciphertext and receipt themselves, not today's purpose.bin.
    for (const [file, expected] of [['provision-prepared.bin', evidence.prepared],
      ['provision-prepared.json', evidence.receipt]] as const) {
      const record = readStateFile(path.join(source, file));
      try { requireState(record.digest === expected); } finally { record.bytes.fill(0); }
    }
  } else {
    const previous = readKekArchive(source, pins, from);
    requireState(BigInt(current.epoch) > BigInt(previous.current.epoch)
      && current.operation !== previous.current.operation && current.operation !== previous.archivedBy.operation);
    archivedBy = previous.archivedBy;
  }
  const record = { archivedBy, current, evidence };
  const tag = createHmac('sha256', to).update(canonicalJson(record)).digest('hex');
  return Buffer.from(canonicalJson({ ...record, tag }));
}

async function changeEnvelope(bytes: Buffer, purpose: boolean, oldBinding: PrivateBinding, newBinding: PrivateBinding) {
  if (purpose) {
    const before = await decodePrivateStore(bytes, oldBinding);
    try {
      const output = await encodePrivateStore(before, newBinding);
      const after = await decodePrivateStore(output, newBinding);
      try { requireState(isDeepStrictEqual(before, after)); }
      finally { clearPrivateStore(after); }
      return output;
    } finally { clearPrivateStore(before); }
  }
  const before = await decodePreparedRotation(bytes, oldBinding);
  try {
    requireState(before.metadata.phase === 'complete' && !before.slot && !before.metadata.pending);
    const output = await encodePreparedRotation(before.metadata, null, before.generation, newBinding);
    const after = await decodePreparedRotation(output, newBinding);
    try { requireState(isDeepStrictEqual(before, after)); }
    finally { clearPrepared(after); }
    return output;
  } finally { clearPrepared(before); }
}

// Retag the original canonical records, never call ManagedPeers mutation APIs.
// The witness MAC includes the issuer and origin from its matching peer.
function retag(source: string, name: string, bytes: Buffer, oldMac: Buffer, newMac: Buffer) {
  const { tag, ...data } = JSON.parse(bytes.toString('utf8'));
  requireState(bytes.equals(Buffer.from(canonicalJson({ ...data, tag }))));
  let text = canonicalJson(data);
  if (name.startsWith('scoped-root-')) {
    const peer = readStateFile(path.join(source, name.replace('scoped-root-', 'scoped-peer-')));
    try {
      const { issuer, origin } = JSON.parse(peer.bytes.toString('utf8')).value.pin;
      text = canonicalJson({ domain: 'scoped-root/v1', issuer, origin, generation: data.generation, root: data.root });
    } finally { peer.bytes.fill(0); }
  }
  requireState(timingSafeEqual(Buffer.from(digest(tag), 'hex'), createHmac('sha256', oldMac).update(text).digest()));
  return Buffer.from(canonicalJson({ ...data, tag: createHmac('sha256', newMac).update(text).digest('hex') }));
}

// A staging directory is private and unpublished. Exclusive creation retains
// existing files on any error, including a prior interrupted stage.
function stage(directory: string, name: string, bytes: Buffer) {
  const file = path.join(directory, name);
  stateDirectory(file);
  const fd = fs.openSync(file, 'wx', 0o600);
  try {
    fs.writeFileSync(fd, bytes);
    fs.fsyncSync(fd);
  } finally { fs.closeSync(fd); }
  const saved = readStateFile(file);
  try { requireState(saved.bytes.equals(bytes)); } finally { saved.bytes.fill(0); }
  const lock = fs.openSync(file + '.lock', 'wx', 0o600);
  try { fs.fsyncSync(lock); } finally { fs.closeSync(lock); }
}

/** Rewrap an already quiesced PQ state tree to an empty sibling-owned tree.
 * The same operation handles a later move to a trusted former key at a NEW
 * epoch. The original bootstrap ciphertext and receipt stay in the protected
 * source archive. No file in this output requires the previous KEK.
 */
export async function rewrapFiles(source: string, target: string, issuer: string, from: Buffer, to: Buffer,
  operation: string, epoch: string, trustFile: string): Promise<void> {
  try {
    const current = archiveEpoch({ operation, epoch });
    requireState([from, to].every(key => Buffer.isBuffer(key) && key.length === 32 && key.some(v => v !== 0))
      && !timingSafeEqual(from, to));
    const before = kekFileWitnesses(source);
    requireState(!kekFileWitnesses(target).size);
    const pins = loadRuntimeTrustConfig(trustFile);
    const inspect = (stateDirectory: string, key: Buffer, expected?: ArchiveEpoch) =>
      inspectKekFiles({ file: trustFile, stateDirectory }, issuer, key, expected);
    const inventory = await inspect(source, from);
    requireState(!inventory.blockers.length && isDeepStrictEqual(before, kekFileWitnesses(source)));
    const marker = archive(source, pins, from, to, current, !before.has(archiveName));
    const binding = (key: Buffer): PrivateBinding =>
      ({ issuer, storeId: pins.storeId, sealing: { mode: 'aes-256-gcm', key } });
    const context = canonicalJson({ domain: 'scoped-peer/v2', store: pins.storeId, anchor: pins.ownAnchor });
    const oldMac = createHmac('sha256', from).update(context).digest();
    const newMac = createHmac('sha256', to).update(context).digest();
    try {
      for (const name of before.keys()) {
        if (name.endsWith('.lock') || name === archiveName ||
            name === 'provision-prepared.bin' || name === 'provision-prepared.json') continue;
        const { bytes } = readStateFile(path.join(source, name));
        let output = bytes;
        try {
          if (name === 'purpose.bin' || name === 'rotation.bin') {
            output = await changeEnvelope(bytes, name === 'purpose.bin', binding(from), binding(to));
          } else if (name.startsWith('scoped-peer-') || name.startsWith('scoped-root-')) {
            output = retag(source, name, bytes, oldMac, newMac);
          }
          stage(target, name, output);
        } finally { bytes.fill(0); output.fill(0); }
      }
    } finally { oldMac.fill(0); newMac.fill(0); }
    stage(target, archiveName, marker);
    verifyKekArchive(target, to, trustFile, operation, epoch);
    const final = await inspect(target, to, current);
    requireState(!final.blockers.length && isDeepStrictEqual(before, kekFileWitnesses(source))
      && isDeepStrictEqual(pins, loadRuntimeTrustConfig(trustFile)));
  } catch { throw Error('kek_file_rewrap_failed'); }
}
