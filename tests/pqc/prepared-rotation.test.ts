import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createHash, randomUUID } from 'node:crypto';
import { generatePrivateSlot, type PrivateBinding } from '../../src/pqc/privateStore.js';
import { encodePreparedRotation, decodePreparedRotation, PreparedRotationStore, clearPrepared, type PreparedRotationMetadata } from '../../src/pqc/preparedRotation.js';
import { RotationFiles } from './rotation-fixtures.js';

function binding(mode: 'aes-256-gcm' | 'os-protected'): PrivateBinding {
  return { issuer: 'a', storeId: '11111111-1111-4111-8111-111111111111',
    sealing: mode === 'aes-256-gcm' ? { mode, key: new Uint8Array(32).fill(3) } : { mode } };
}
function metadata(): PreparedRotationMetadata {
  return { version: 1, operationId: randomUUID(), peers: ['b'], purposes: ['event-envelope'], previousKids: [],
    phase: 'reserved', publicKey: null, attempt: '0', pending: null, previous: null };
}

test('prepared envelope contains only one valid ML65 binary slot and is opaque to old JSON readers', async () => {
  const slot = await generatePrivateSlot('operational');
  try {
    for (const mode of ['aes-256-gcm', 'os-protected'] as const) {
      const expected = binding(mode), meta = { ...metadata(), phase: 'prepared' as const, publicKey: slot.publicJwk };
      const bytes = await encodePreparedRotation(meta, slot, '1', expected);
      try {
        assert.throws(() => JSON.parse(bytes.toString()));
        assert.equal(bytes.subarray(0, 18).toString().startsWith('DREAM-PQ-ROTATION'), true);
        const result = await decodePreparedRotation(bytes, expected);
        try {
          assert.equal(result.slot?.role, 'operational'); assert.equal(result.slot?.privateDer.length, 54);
          assert.equal(result.slot?.privateDer.equals(slot.privateDer), true); assert.equal(result.generation, '1');
          assert.equal(JSON.stringify(result.metadata).includes(slot.privateDer.toString('base64')), false);
          if (mode === 'aes-256-gcm') assert.equal(bytes.includes(slot.privateDer), false);
        } finally { clearPrepared(result); }
      } finally { bytes.fill(0); }
    }
  } finally { slot.privateDer.fill(0); }
});

test('AES envelope binds mode, issuer, store, operation and generation; no plaintext fallback', async () => {
  const slot = await generatePrivateSlot('operational'), expected = binding('aes-256-gcm');
  const meta = { ...metadata(), phase: 'prepared' as const, publicKey: slot.publicJwk };
  const bytes = await encodePreparedRotation(meta, slot, '1', expected);
  try {
    for (const changed of [{ ...expected, issuer: 'b' }, { ...expected, storeId: randomUUID() }, binding('os-protected'),
      { ...expected, sealing: { mode: 'aes-256-gcm' as const, key: new Uint8Array(32).fill(4) } }]) {
      await assert.rejects(decodePreparedRotation(bytes, changed));
    }
    for (const text of [meta.operationId, '"generation":"1"', 'dream-pq-prepared-rotation-v1']) {
      const changed = Buffer.from(bytes); const at = changed.indexOf(text); assert.ok(at > 0);
      changed[at + text.length - 1] = changed[at + text.length - 1]! ^ 1;
      createHash('sha256').update(changed.subarray(0, -32)).digest().copy(changed, changed.length - 32);
      try { await assert.rejects(decodePreparedRotation(changed, expected)); } finally { changed.fill(0); }
    }
    await assert.rejects(decodePreparedRotation(bytes.subarray(0, -1), expected));
  } finally { slot.privateDer.fill(0); bytes.fill(0); }
});

test('prepared schema rejects root slots, mismatched pairs, private JSON fields and inconsistent lifecycle', async () => {
  const slot = await generatePrivateSlot('operational'), other = await generatePrivateSlot('operational'), root = await generatePrivateSlot('directory');
  try {
    const meta = { ...metadata(), phase: 'prepared' as const, publicKey: slot.publicJwk }, expected = binding('os-protected');
    await assert.rejects(encodePreparedRotation(meta, root, '1', expected));
    await assert.rejects(encodePreparedRotation(meta, other, '1', expected));
    await assert.rejects(encodePreparedRotation(meta, null, '1', expected));
    await assert.rejects(encodePreparedRotation({ ...meta, priv: 'PRIVATE_JSON_FORBIDDEN' } as any, slot, '1', expected));
    await assert.rejects(encodePreparedRotation({ ...meta, phase: 'complete' }, slot, '1', expected));
    await assert.rejects(encodePreparedRotation({ ...meta, publicKey: { ...slot.publicJwk, priv: 'PRIVATE_JSON_FORBIDDEN' } } as any, slot, '1', expected));
  } finally { slot.privateDer.fill(0); other.privateDer.fill(0); root.privateDer.fill(0); }
});

test('prepared CAS has one winner and an ambiguous write is read back without regenerating bytes', async () => {
  const files = new RotationFiles(), store = new PreparedRotationStore('/synthetic/rotation.bin', binding('os-protected'), files);
  const meta = metadata(); files.failAfter = true;
  await assert.rejects(store.replace(null, meta, null));
  const first = await store.read(); assert.equal(first?.metadata.operationId, meta.operationId); assert.equal(first?.generation, '0');
  await assert.rejects(store.replace(null, { ...meta, operationId: randomUUID() }, null));
  assert.equal(files.writes, 1);
  assert.deepEqual(Object.keys(store), []); assert.equal(JSON.stringify(store), '{}');
  clearPrepared(first); files.bytes?.fill(0);
});

test('real prepared-file reader refuses permissions and symlinks; durable writer stays Linux-only', async () => {
  const directory = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), 'pqc-prepared-'));
  fs.chmodSync(directory, 0o700);
  const file = path.join(directory, 'rotation.bin'), store = new PreparedRotationStore(file, binding('os-protected'));
  try {
    assert.equal(await store.read(), null);
    if (process.platform === 'linux') await store.replace(null, metadata(), null);
    else {
      await assert.rejects(store.replace(null, metadata(), null));
      const bytes = await encodePreparedRotation(metadata(), null, '0', binding('os-protected'));
      try { fs.writeFileSync(file, bytes, { mode: 0o600, flag: 'wx' }); } finally { bytes.fill(0); }
    }
    assert.equal(fs.statSync(file).mode & 0o777, 0o600);
    const row = await store.read(); assert.equal(row?.metadata.phase, 'reserved'); clearPrepared(row);
    fs.chmodSync(file, 0o644); await assert.rejects(store.read()); fs.chmodSync(file, 0o600);
    const link = path.join(directory, 'link.bin'); fs.symlinkSync(file, link);
    await assert.rejects(new PreparedRotationStore(link, binding('os-protected')).read());
  } finally { fs.rmSync(directory, { recursive: true, force: true }); }
});

test('sealing snapshots the nonzero key before awaits and refuses changed-key publication', async () => {
  const slot = await generatePrivateSlot('operational'), expected = binding('aes-256-gcm');
  const original = binding('aes-256-gcm'), meta = { ...metadata(), phase: 'prepared' as const, publicKey: slot.publicJwk };
  try {
    const work = encodePreparedRotation(meta, slot, '1', expected);
    if (expected.sealing.mode === 'aes-256-gcm') expected.sealing.key.fill(0);
    const bytes = await work;
    try {
      const read = await decodePreparedRotation(bytes, original); clearPrepared(read);
      await assert.rejects(decodePreparedRotation(bytes, expected));
    } finally { bytes.fill(0); }
    await assert.rejects(encodePreparedRotation(meta, slot, '1', expected));
    const files = new RotationFiles(), mutable = binding('aes-256-gcm');
    const store = new PreparedRotationStore('/synthetic/rotation.bin', mutable, files);
    const writing = store.replace(null, metadata(), null);
    if (mutable.sealing.mode === 'aes-256-gcm') mutable.sealing.key.fill(0);
    await assert.rejects(writing); assert.equal(files.writes, 0);
  } finally { slot.privateDer.fill(0); }
});
