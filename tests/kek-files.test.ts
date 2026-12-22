import test, { type TestContext } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createHash, randomBytes } from 'node:crypto';
import { inspectKekFiles } from '../src/ops/kekFiles.js';
import { createKekFixture } from './fixtures/kek-rehearsal.js';
import { canonicalJson } from '../src/pqc/canonical.js';
import { clearPrepared, decodePreparedRotation, encodePreparedRotation } from '../src/pqc/preparedRotation.js';

async function fixture(t: TestContext) {
  const root = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), 'pq-inventory-test-'));
  const key = randomBytes(32);
  t.after(() => {
    key.fill(0);
    fs.rmSync(root, { recursive: true, force: true });
  });
  const paths = await createKekFixture(root, key);
  const { file, stateDirectory, issuer } = paths;
  // Unprivileged unit tests cannot chown the synthetic trust mount. Change
  // only what stat reports for the two fixture inodes, never the real loader.
  if (process.getuid?.() !== 0) {
    const trust = [file, path.dirname(file)].map(name => fs.lstatSync(name));
    for (const method of ['lstatSync', 'fstatSync'] as const) {
      const original = fs[method];
      t.mock.method(fs, method, (...args: unknown[]) => {
        const stat = Reflect.apply(original, fs, args);
        if (stat && trust.some(s => s.dev === stat.dev && s.ino === stat.ino)) stat.uid = 0;
        return stat;
      });
    }
  }
  const at = (name: string) => path.join(stateDirectory, name);
  const files = () => fs.readdirSync(stateDirectory).sort();
  const snapshot = () => files().map(name => {
    const s = fs.lstatSync(at(name), { bigint: true });
    return [name, s.mode, s.ino, s.ctimeNs, createHash('sha256').update(fs.readFileSync(at(name))).digest('hex')];
  });
  const inspect = (k = key) => inspectKekFiles(paths, issuer, k);
  return { at, files, snapshot, inspect, file, key };
}

test('inventory authenticates both generations, all peer records and completed rotation without writing', async t => {
  const f = await fixture(t);
  const before = f.snapshot();
  const result = await f.inspect();
  assert.deepEqual(result.blockers, []);
  assert.equal(result.counts.pqDirectoryKeys, 1);
  assert.equal(result.counts.pqOperationalKeys, 1);
  assert.equal(result.counts.pqRotationFiles, 1);
  assert.equal(result.counts.pqProvisionedRoots, 1);
  assert.equal(result.counts.pqReceiverFloors, 1);
  assert.equal(result.counts.pqArchivedFloors, 1);
  assert.equal(result.counts.pqUnknownFiles, 0);
  assert.equal(result.counts.pqLockFiles, result.counts.pqStateFiles);
  assert.equal(result.counts.pqPendingActivation, 1);
  assert.equal(result.counts.pqSuspendedPeers, 1);
  assert.equal(result.counts.pqManagedPeers, 4);
  assert.equal(result.counts.pqActivatedPeers, 1);
  assert.equal(result.counts.pqRetiredPeers, 1);
  assert.equal(result.counts.pqRootWitnesses, 1);
  assert.ok(Object.values(result.counts).every(Number.isSafeInteger));
  assert.doesNotMatch(JSON.stringify(result), /synthetic|suspended|\.json|[a-f0-9]{32}/);
  assert.deepEqual((await f.inspect(randomBytes(32))).blockers, ['pq_publisher_invalid']);
  assert.deepEqual(await f.inspect(), result);
  assert.deepEqual(f.snapshot(), before);
});

test('inventory fails closed on untrusted mounts and unknown or unsafe state files', async t => {
  const f = await fixture(t);
  fs.chmodSync(f.file, 0o600);
  assert.deepEqual((await f.inspect()).blockers, ['pq_trust_invalid']);
  fs.chmodSync(f.file, 0o400);
  const unknown = f.at('synthetic-private-marker');
  fs.writeFileSync(unknown, 'secret', { mode: 0o600 });
  const result = await f.inspect();
  assert.deepEqual(result.blockers, ['pq_unknown_files']);
  assert.doesNotMatch(JSON.stringify(result), /synthetic|secret/);
  fs.symlinkSync(unknown, f.at('symbolic'));
  assert.deepEqual((await f.inspect()).blockers, ['pq_files_invalid']);
});

test('a missing lock makes the inspection incomplete and is never recreated', async t => {
  const f = await fixture(t);
  fs.unlinkSync(f.at('purpose.bin.lock'));
  const before = f.snapshot();
  assert.deepEqual((await f.inspect()).blockers, ['pq_lock_missing']);
  assert.deepEqual(f.snapshot(), before);
});

test('a missing witness on a suspended root is pending, never repaired by inventory', async t => {
  const f = await fixture(t);
  const name = f.files().find(n => /^scoped-root-.*\.json$/.test(n))!;
  fs.unlinkSync(f.at(name));
  const before = f.snapshot();
  assert.ok((await f.inspect()).blockers.includes('pq_witness_pending'));
  assert.deepEqual(f.snapshot(), before);
});

test('authenticated state and original receipts are validated independently', async t => {
  const f = await fixture(t);
  const peer = f.files().find(n => /^scoped-peer-.*\.json$/.test(n))!;
  const witness = f.files().find(n => /^scoped-root-.*\.json$/.test(n))!;
  const receiver = f.files().find(n => /^receiver-.*\.json$/.test(n))!;
  const archived = f.files().find(n => /^receiver-.*[.]json[.]v1-[a-f0-9]{64}$/.test(n))!;
  for (const [name, blocker] of [
    ['purpose.bin', 'pq_publisher_invalid'], ['rotation.bin', 'pq_rotation_invalid'],
    ['provision-prepared.bin', 'pq_provision_invalid'], ['provision-prepared.json', 'pq_provision_invalid'],
    [peer, 'pq_managed_invalid'], [witness, 'pq_managed_invalid'], [receiver, 'pq_floor_invalid'],
    ['clock-floor.json', 'pq_floor_invalid'], [archived, 'pq_floor_invalid'],
    ['operator-initial-request.json', 'pq_provision_invalid'],
  ]) {
    const original = fs.readFileSync(f.at(name));
    const copy = Buffer.from(original);
    if (name === peer || name === witness) {
      const data = JSON.parse(copy.toString());
      data.tag = (data.tag[0] === '0' ? '1' : '0') + data.tag.slice(1);
      copy.write(canonicalJson(data));
    } else copy[0] ^= 1;
    fs.writeFileSync(f.at(name), copy);
    assert.deepEqual((await f.inspect()).blockers, [blocker]);
    fs.writeFileSync(f.at(name), original);
  }
  const done = f.at('provision-complete.json');
  const receipt = JSON.parse(fs.readFileSync(done, 'utf8'));
  receipt.artifacts['purpose.bin'] = createHash('sha256').update(fs.readFileSync(f.at('purpose.bin'))).digest('hex');
  fs.writeFileSync(done, canonicalJson(receipt));
  assert.deepEqual((await f.inspect()).blockers, ['pq_provision_invalid']);
});

test('an unfinished rotation is reported without resuming, replacing or deleting it', async t => {
  const f = await fixture(t);
  const { issuer, storeId } = JSON.parse(fs.readFileSync(f.file, 'utf8'));
  const binding = { issuer, storeId, sealing: { mode: 'aes-256-gcm' as const, key: f.key } };
  const file = f.at('rotation.bin');
  const previous = await decodePreparedRotation(fs.readFileSync(file), binding);
  try {
    const running = await encodePreparedRotation({ ...previous.metadata, phase: 'running' }, null,
      previous.generation, binding);
    fs.writeFileSync(file, running);
    const before = f.snapshot();
    assert.deepEqual((await f.inspect()).blockers, ['pq_rotation_pending']);
    assert.deepEqual(f.snapshot(), before);
    fs.unlinkSync(file);
    fs.unlinkSync(file + '.lock');
    assert.deepEqual((await f.inspect()).blockers, ['pq_rotation_missing']);
  } finally { clearPrepared(previous); }
});

test('the static floor must retain every revocation already present before the upgrade', async t => {
  const f = await fixture(t);
  const current = f.at(f.files().find(name => /^receiver-.*[.]json$/.test(name))!);
  const frame = JSON.parse(fs.readFileSync(current, 'utf8'));
  assert.equal(frame.value.revokedKids.length, 1);
  frame.value.revokedKids = [];
  fs.writeFileSync(current, canonicalJson(frame));
  assert.deepEqual((await f.inspect()).blockers, ['pq_floor_invalid']);
});

test('a scoped static floor requires its archived pre-upgrade checkpoint', async t => {
  const f = await fixture(t);
  const name = f.files().find(n => /^receiver-.*[.]json[.]v1-[a-f0-9]{64}$/.test(n))!;
  fs.unlinkSync(f.at(name));
  fs.unlinkSync(f.at(name + '.lock'));
  assert.deepEqual((await f.inspect()).blockers, ['pq_floor_invalid']);
});
