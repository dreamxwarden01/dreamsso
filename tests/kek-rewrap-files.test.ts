import assert from 'node:assert/strict';
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test, { type TestContext } from 'node:test';
import { canonicalJson } from '../src/pqc/canonical.js';
import { loadRuntimeTrustConfig } from '../src/pqc/runtimeConfig.js';
import { clearPrivateStore, decodePrivateStore, type PrivateBinding } from '../src/pqc/privateStore.js';
import { decodePreparedRotation } from '../src/pqc/preparedRotation.js';
import { archiveName, type ArchiveEpoch, inspectKekFiles, verifyKekArchive } from '../src/ops/kekFiles.js';
import { rewrapFiles } from '../src/ops/kekRewrapFiles.js';
import { createKekFixture } from './fixtures/kek-rehearsal.js';

function snapshot(dir: string) {
  return Object.fromEntries(fs.readdirSync(dir).map(name => {
    const file = path.join(dir, name);
    const st = fs.lstatSync(file, { bigint: true });
    return [name, [st.ino, st.mode, st.ctimeNs, hash(file)]];
  }));
}
const hash = (file: string) => createHash('sha256').update(fs.readFileSync(file)).digest('hex');
const json = (dir: string, file: string) => JSON.parse(fs.readFileSync(path.join(dir, file), 'utf8'));
const at = (epoch: string) => ({ operation: randomUUID(), epoch });
const failed = { message: 'kek_file_rewrap_failed' };

async function fixture(t: TestContext) {
  const root = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()),'pq-offline-'));
  const a = randomBytes(32), b = randomBytes(32);
  t.after(() => { a.fill(0); b.fill(0); fs.rmSync(root, { recursive: true, force: true }); });
  const { issuer, stateDirectory: A, file } = await createKekFixture(root, a);
  if (process.getuid?.() !== 0) {
    // Same two-inode trust fixture as the inventory tests.
    const trust = [file, path.dirname(file)].map(value => fs.lstatSync(value));
    for (const method of ['lstatSync', 'fstatSync'] as const) {
      const original = fs[method];
      t.mock.method(fs, method, (...args: unknown[]) => {
        const stat = Reflect.apply(original, fs, args);
        if (stat && trust.some(s => s.dev === stat.dev && s.ino === stat.ino)) stat.uid = 0;
        return stat;
      });
    }
  }
  const empty = () => fs.mkdtempSync(path.join(root, 'stage-'));
  const rewrap = (source: string, dest: string, old: Buffer, next: Buffer, op: ArchiveEpoch) =>
    rewrapFiles(source, dest, issuer, old, next, op.operation, op.epoch, file);
  const inspect = (stateDirectory: string, key: Buffer, op?: ArchiveEpoch | null) =>
    inspectKekFiles({ stateDirectory, file }, issuer, key, op);
  const assertArchive = (dir: string, key: Buffer, op: ArchiveEpoch) =>
    verifyKekArchive(dir, key, file, op.operation, op.epoch);
  const pins = loadRuntimeTrustConfig(file);
  const binding = (key: Buffer): PrivateBinding =>
    ({ issuer, storeId: pins.storeId, sealing: { mode: 'aes-256-gcm', key } });
  return { a, b, A, empty, inspect, rewrap, assertArchive, binding };
}

test('rewrap and reverse at a later epoch preserve identities, receipts, policy and observed state', async t => {
  const { a, b, A, empty, rewrap, inspect, assertArchive, binding } = await fixture(t);
  const B = empty(), C = empty(), first = at('2'), next = at('3');
  const original = snapshot(A);
  await rewrap(A, B, a, b, first);
  assert.deepEqual(snapshot(A), original);
  const active = snapshot(B);
  await rewrap(B, C, b, a, next);
  assert.deepEqual(snapshot(B), active);
  assert.deepEqual((await inspect(A, a, null)).blockers, []);
  assert.deepEqual((await inspect(B, b, null)).blockers, ['pq_provision_invalid']);
  assert.deepEqual((await inspect(A, a, first)).blockers, ['pq_provision_invalid']);
  const source = await decodePrivateStore(fs.readFileSync(path.join(A,'purpose.bin')),binding(a));
  const rotation = await decodePreparedRotation(fs.readFileSync(path.join(A,'rotation.bin')),binding(a));
  try {
    for (const [dir, key, previous, id] of [[B, b, a, first], [C, a, b, next]] as const) {
      assertArchive(dir, key, id);
      const report = await inspect(dir, key, id);
      assert.deepEqual(report.blockers, []);
      assert.equal(report.counts.pqArchivedRoots, 1);
      assert.equal(report.counts.pqProvisionedRoots, 0);
      const proof = json(dir, archiveName);
      assert.deepEqual(proof.archivedBy, first);
      assert.deepEqual(proof.current, id);
      assert.equal(proof.evidence.prepared, hash(path.join(A, 'provision-prepared.bin')));
      assert.equal(proof.evidence.receipt, hash(path.join(A, 'provision-prepared.json')));
      const store = fs.readFileSync(path.join(dir, 'purpose.bin'));
      await assert.rejects(decodePrivateStore(store, binding(previous)));
      const target = await decodePrivateStore(store,binding(key));
      try {
        // Keep private material out of any assertion failures.
        assert.deepEqual(target.state, source.state);
        assert.equal(target.generation, source.generation);
        assert.equal(target.slots.length, source.slots.length);
        for (const [i, slot] of source.slots.entries()) {
          assert.ok(target.slots[i]?.privateDer.equals(slot.privateDer));
          assert.deepEqual(target.slots[i]?.publicJwk, slot.publicJwk);
        }
      } finally { clearPrivateStore(target); }
      const prepared = fs.readFileSync(path.join(dir, 'rotation.bin'));
      await assert.rejects(decodePreparedRotation(prepared,binding(previous)));
      assert.deepEqual(await decodePreparedRotation(prepared,binding(key)), rotation);
      for (const name of Object.keys(original)) {
        const out = path.join(dir, name);
        if (name.startsWith('provision-prepared.')) assert.equal(fs.existsSync(out), false);
        else if (name.startsWith('scoped-') && name.endsWith('.json')) {
          const { tag, ...data } = json(dir, name);
          const { tag: old, ...initial } = json(A, name);
          assert.deepEqual(data, initial);
          assert.equal(tag === old, dir === C);
        } else if (name === 'purpose.bin' || name === 'rotation.bin') {
          assert.ok(hash(out) !== hash(path.join(A,name)));
        } else assert.equal(hash(out),hash(path.join(A,name)));
      }
    }
  } finally { clearPrivateStore(source); }
});

test('no archive replacement, historical receipt edits or operation replay across KEK epochs', async t => {
  const { A, a, b, empty, rewrap, inspect, assertArchive } = await fixture(t);
  const op = at('2'), B = empty();
  await rewrap(A, B, a, b, op);
  for (const invalid of [at('2'), { ...op, epoch: '3' }, at('1')]) {
    assert.throws(() => assertArchive(B, b, invalid), /kek_archive_invalid/);
    assert.ok((await inspect(B, b, invalid)).blockers.length);
    await assert.rejects(rewrap(B, empty(), b, a, invalid), failed);
  }
  for (const name of [archiveName, 'provision-intent.json', 'provision-complete.json', 'operator-initial-request.json']) {
    const file = path.join(B, name);
    const original = fs.readFileSync(file);
    const doc = json(B, name);
    if (name === archiveName) doc.current = at('4');
    else doc.unexpected = 'modified';
    fs.writeFileSync(file, canonicalJson(doc));
    assert.throws(() => assertArchive(B, b, op), /kek_archive_invalid/);
    assert.ok((await inspect(B, b)).blockers.length);
    await assert.rejects(rewrap(B, empty(), b, a, at('5')), failed);
    fs.writeFileSync(file, original);
  }
  fs.copyFileSync(path.join(A,'provision-prepared.bin'), path.join(B,'provision-prepared.bin'));
  assert.throws(() => assertArchive(B, b, op), /kek_archive_invalid/);
  assert.ok((await inspect(B, b)).blockers.length);
});

test('an invalid source or interrupted target cannot be used or overwritten', async t => {
  const { A, a, b, empty, rewrap } = await fixture(t);
  const B = empty(), op = at('2');
  for (const [from, to] of [[a,a],[a,Buffer.alloc(32)],[randomBytes(32),b]] as const) {
    await assert.rejects(rewrap(A,B,from,to,op), failed);
    assert.deepEqual(fs.readdirSync(B),[]);
  }
  const partial = path.join(B,'purpose.bin');
  fs.writeFileSync(partial,'interrupted',{ mode: 0o600 });
  await assert.rejects(rewrap(A,B,a,b,op), failed);
  assert.equal(fs.readFileSync(partial,'utf8'),'interrupted');
  const name = fs.readdirSync(A).find(n => /^scoped-peer-.*[.]json$/.test(n))!;
  const peer = json(A,name);
  peer.value.actor = 'stale-tag';
  fs.writeFileSync(path.join(A, name),canonicalJson(peer));
  const C = empty();
  await assert.rejects(rewrap(A,C,a,b,op),failed);
  assert.deepEqual(fs.readdirSync(C),[]);
});

test('post-release reverse migration retains newer receiver revocations and generation', async t => {
  const { A, a, b, empty, inspect, rewrap } = await fixture(t);
  const B = empty(), C = empty(), next = at('3');
  await rewrap(A,B,a,b,at('2'));
  const file = fs.readdirSync(B).find(n => /^receiver-.*[.]json$/.test(n))!;
  const current = json(B,file);
  current.generation = String(BigInt(current.generation) + 1n);
  current.value.revision = String(BigInt(current.value.revision) + 1n);
  current.value.revokedKids.push(randomBytes(32).toString('base64url'));
  current.value.revokedKids.sort();
  current.value.contentDigest = randomBytes(32).toString('hex');
  fs.writeFileSync(path.join(B,file), canonicalJson(current));
  await rewrap(B,C,b,a,next);
  assert.deepEqual((await inspect(C,a,next)).blockers, []);
  assert.notEqual(hash(path.join(A,file)),hash(path.join(C,file)));
  assert.deepEqual(json(C,file),current);
});
