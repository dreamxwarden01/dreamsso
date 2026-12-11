import {StateFileError} from '../../src/pqc/stateFile.js';
import test from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { RotationDriver } from '../../src/pqc/rotationDriver.js';
import { clearPrepared } from '../../src/pqc/preparedRotation.js';
import { decodePrivateStore, clearPrivateStore, generatePrivateSlot } from '../../src/pqc/privateStore.js';
import { rotationFixture } from './rotation-fixtures.js';

const plan = () => ({ operationId: randomUUID(), peers: ['b', 'c'], purposes: ['event-envelope' as const] });
async function finish(driver: RotationDriver) {
  for (let index = 0; index < 40; index++) {
    const value = await driver.advance();
    assert.notEqual(value?.phase, 'stalled');
    if (value?.phase === 'complete') return value;
  }
  throw new Error('Fixture exceeded finite rotation steps');
}

test('driver explicitly prepares, stages, obtains real two-peer ACKs, switches and retires without raising pq_only', async t => {
  const f = await rotationFixture(); t.after(f.close);
  const first = plan(), writes = f.a.files.writes;
  assert.equal((await f.driver.start(first)).phase, 'prepared');
  assert.equal(f.generated, 1); assert.equal(f.a.files.writes, writes, 'preparation does not publish');
  assert.deepEqual(Object.keys(f.driver), []); assert.equal(JSON.stringify(f.driver), '{}');
  const complete = await finish(f.driver); assert.equal(complete.phase, 'complete'); assert.equal(f.ackCalls, 6);
  assert.equal(complete.peers.every(peer => peer.staged && peer.active && peer.switched), true);
  const second = plan(); await f.driver.start(second); const next = await finish(f.driver);
  assert.equal(f.generated, 2); assert.notEqual(next.kid, complete.kid);
  const view = await f.a.pub.inspect();
  assert.equal(view.snapshot.keys.find(key => key.publicKey.kid === complete.kid)?.state, 'retiring');
  assert.equal(Object.values(view.snapshot.peers).every(peer => peer.policy === 'both'), true);
  const privateState = await decodePrivateStore(f.a.files.bytes!, f.a.binding);
  try { assert.equal(privateState.slots.some(slot => slot.publicJwk.kid === complete.kid), false); }
  finally { clearPrivateStore(privateState); }
  const prepared = await f.prepared.read();
  try { assert.equal(prepared?.slot, null); assert.deepEqual(prepared?.metadata.previous, { operationId: first.operationId, kid: complete.kid, phase: 'complete' }); }
  finally { clearPrepared(prepared); }
  const publicStatus = JSON.stringify(next);
  for (const field of ['privateDer', 'requestToken', 'responseToken', 'expectedDigest', 'sealing']) assert.equal(publicStatus.includes(field), false);
  assert.equal((await f.driver.status(first.operationId))?.phase, 'complete');
  assert.equal(await f.driver.status(randomUUID()), null);
  await assert.rejects(f.driver.start(first)); assert.equal(f.generated, 2);
});

test('duplicate/concurrent initiation generates exactly once; changed args and competing operations fail', async t => {
  const f = await rotationFixture(); t.after(f.close); const input = plan();
  const values = await Promise.all([f.driver.start(input), f.driver.start(input)]);
  assert.equal(f.generated, 1); assert.equal(values[0]!.kid, values[1]!.kid);
  await assert.rejects(f.driver.start({ ...input, peers: ['b'] }));
  await assert.rejects(f.driver.start(plan()));
  const resumed = new RotationDriver(f.options); t.after(() => resumed.close());
  assert.equal((await resumed.start(input)).kid, values[0]!.kid); assert.equal(f.generated, 1);
  const other = await rotationFixture(); t.after(other.close);
  const competing = new RotationDriver(other.options); t.after(() => competing.close());
  const results = await Promise.allSettled([other.driver.start(plan()), competing.start(plan())]);
  assert.equal(results.filter(result => result.status === 'fulfilled').length, 1); assert.equal(other.generated, 1);
});

test('unknown reservation result and crashed reserved state never implicitly regenerate', async t => {
  const f = await rotationFixture(); t.after(f.close); const input = plan(); f.files.failAfter = true;
  await assert.rejects(f.driver.start(input)); assert.equal(f.generated, 0);
  const restarted = new RotationDriver(f.options); t.after(() => restarted.close());
  assert.equal((await restarted.start(input)).reason, 'reserved_without_key');
  assert.equal((await restarted.advance())?.phase, 'stalled'); assert.equal(f.generated, 0);
  await assert.rejects(restarted.start(plan()));
});

test('unknown preparation write confirms the same durable key and never generates another', async t => {
  const f = await rotationFixture(); t.after(f.close);
  const original = f.options.generate;
  f.options.generate = async () => { const slot = await original(); f.files.failAfter = true; return slot; };
  const input = plan(), prepared = await f.driver.start(input);
  assert.equal(prepared.phase, 'prepared'); assert.equal(f.generated, 1);
  assert.equal((await f.driver.start(input)).kid, prepared.kid); assert.equal(f.generated, 1);
  await finish(f.driver);
});

test('stage failures before and after commit reconcile original input/key and do not replay creation', async t => {
  for (const after of [false, true]) {
    const f = await rotationFixture(); t.after(f.close); const input = plan(), ready = await f.driver.start(input);
    if (after) f.a.files.failAfter = true; else f.a.files.failBefore = true;
    const first = await f.driver.advance(); assert.equal(first?.kid, ready.kid);
    const restarted = new RotationDriver(f.options); t.after(() => restarted.close());
    await finish(restarted); assert.equal(f.generated, 1);
    assert.equal((await f.a.pub.inspect()).rotation?.id, input.operationId);
    assert.equal((await f.a.pub.inspect()).snapshot.keys.filter(key => key.publicKey.kid === ready.kid).length, 1);
  }
});

test('lost ACK commit reply is observed; failed/forged ACK obtains a fresh proof instead of JSON rebranding', async t => {
  const f = await rotationFixture(); t.after(f.close); await f.driver.start(plan()); await f.driver.advance();
  f.a.files.failAfter = true; await f.driver.advance();
  assert.equal((await f.a.pub.inspect()).rotation?.acknowledgements.b?.staged, true);
  assert.equal(f.ackCalls, 1);
  const original = f.options.performReadiness; let forge = true;
  f.options.performReadiness = async (peer, phase) => { const proof = await original(peer, phase); return forge ? structuredClone(proof) : proof; };
  assert.equal((await f.driver.advance())?.reason, 'retryable');
  assert.equal((await f.a.pub.inspect()).rotation?.acknowledgements.c?.staged, false);
  forge = false; await finish(f.driver);
  assert.equal(f.ackCalls, 7, 'one failed proof, four phase/peer checks and two fresh pointer-switch proofs');
});

test('unrelated publisher mutation after an uncertain intent stalls instead of rebasing/replaying it', async t => {
  const f = await rotationFixture(); t.after(f.close); await f.driver.start(plan());
  f.a.files.failBefore = true; await f.driver.advance();
  await f.a.stage();
  const writes = f.a.files.writes, value = await f.driver.advance();
  assert.equal(value?.reason, 'publisher_changed'); assert.equal(value?.phase, 'stalled');
  assert.equal(f.a.files.writes, writes); assert.equal(f.generated, 1);
  assert.equal((await f.driver.status())?.phase, 'stalled');
});

test('capacity waits for24h retention and uses explicit non-revoking prune before the next stage', async t => {
  const f = await rotationFixture(); t.after(f.close);
  for (let index = 0; index < 4; index++) { await f.driver.start(plan()); await finish(f.driver); }
  assert.equal((await f.a.pub.inspect()).snapshot.keys.length, 4);
  await f.driver.start(plan()); const waiting = await f.driver.advance();
  assert.equal(waiting?.reason, 'capacity_wait'); assert.equal(waiting?.pendingStep, 'prune');
  const pending = await f.prepared.read(), pruning = pending!.metadata.pending!.kid; clearPrepared(pending);
  const before = f.a.files.writes; assert.equal((await f.driver.advance())?.reason, 'capacity_wait'); assert.equal(f.a.files.writes, before);
  f.a.clock.advance(24 * 60 * 60 * 1000);
  f.a.files.failAfter = true;
  await finish(f.driver);
  const current = await f.a.pub.inspect();
  assert.equal(current.snapshot.keys.length, 4); assert.equal(current.snapshot.keys.some(key => key.publicKey.kid === pruning), false);
  assert.equal(current.snapshot.revokedKids.includes(pruning!), false); assert.equal(f.generated, 5);
});

test('activate, switch and retire failures preserve exact intents and recover from actual publisher state', async t => {
  for (const kind of ['activate', 'switch', 'retire'] as const) for (const after of [false, true]) {
    const f = await rotationFixture(); t.after(f.close);
    if (kind === 'retire') { await f.driver.start(plan()); await finish(f.driver); }
    await f.driver.start(plan());
    let found = false;
    for (let index = 0; index < 20; index++) {
      const view = await f.a.pub.inspect(), state = await f.prepared.read();
      try {
        const allStaged = !!view.rotation && Object.values(view.rotation.acknowledgements).every(ack => ack.staged);
        const allActive = !!view.rotation && Object.values(view.rotation.acknowledgements).every(ack => ack.active);
        found = kind === 'activate' ? view.rotation?.status === 'staged' && allStaged
          : kind === 'switch' ? view.rotation?.status === 'active' && allActive
            : view.rotation?.status === 'complete' && state?.metadata.phase === 'running';
      } finally { clearPrepared(state); }
      if (found) break;
      await f.driver.advance();
    }
    assert.equal(found, true);
    if (after) f.a.files.failAfter = true; else f.a.files.failBefore = true;
    await f.driver.advance();
    const resumed = new RotationDriver(f.options); t.after(() => resumed.close());
    const result = await finish(resumed); assert.equal(result.phase, 'complete');
    assert.equal(f.generated, kind === 'retire' ? 2 : 1);
  }
});

test('unknown journal acknowledgement after publication never restages or generates another key', async t => {
  for (const after of [false, true]) {
    const f = await rotationFixture(); t.after(f.close);
    const initial = await f.driver.start(plan()), original = f.files.compareAndSwap.bind(f.files);
    let writes = 0;
    f.files.compareAndSwap = async (file, expected, bytes) => {
      writes++;
      if (writes === 2) { if (after) f.files.failAfter = true; else f.files.failBefore = true; }
      return original(file, expected, bytes);
    };
    await assert.rejects(f.driver.advance());
    const publisherWrites = f.a.files.writes;
    const resumed = new RotationDriver(f.options); t.after(() => resumed.close());
    if (!after) { await resumed.advance(); assert.equal(f.a.files.writes, publisherWrites); }
    const result = await finish(resumed);
    assert.equal(result.kid, initial.kid); assert.equal(f.generated, 1);
    assert.equal((await f.a.pub.inspect()).snapshot.keys.length, 1);
  }
});

test('a missing preparation journal cannot reuse the last completed publisher operation ID', async t => {
  const f = await rotationFixture(); t.after(f.close); const input = plan();
  await f.driver.start(input); await finish(f.driver);
  f.files.bytes?.fill(0); f.files.bytes = undefined;
  await assert.rejects(f.driver.start(input)); assert.equal(f.generated, 1);
});

test('close during generation leaves a recoverable reserved record without publishing or regenerating', async t => {
  const f = await rotationFixture(); t.after(f.close); let release!: () => void, entered!: () => void;
  const gate = new Promise<void>(resolve => { release = resolve; }), started = new Promise<void>(resolve => { entered = resolve; });
  const original = f.options.generate;
  f.options.generate = async () => { const slot = await original(); entered(); await gate; return slot; };
  const input = plan(), start = f.driver.start(input), rejected = assert.rejects(start);
  await started; const closing = f.driver.close(); release(); await closing; await rejected;
  const restarted = new RotationDriver(f.options); t.after(() => restarted.close());
  assert.equal((await restarted.start(input)).reason, 'reserved_without_key'); assert.equal(f.generated, 1);
  assert.equal((await f.a.pub.inspect()).snapshot.keys.length, 0);
});


test('driver does not reconcile/retry after a reported storage fault and retains an operator-required latch',async t=>{
 const f=await rotationFixture();t.after(f.close);await f.driver.start(plan());
 const original=f.a.pub.stage.bind(f.a.pub);let calls=0;
 f.a.pub.stage=async()=>{calls++;throw new StateFileError('state_io_fault');};
 await assert.rejects(f.driver.advance(),error=>(error as StateFileError).code==='state_io_fault');
 assert.equal(f.driver.operatorRequired(),true);f.a.pub.stage=original;
 await assert.rejects(f.driver.advance(),error=>(error as StateFileError).code==='state_io_fault');
 await assert.rejects(f.driver.start(plan()),error=>(error as StateFileError).code==='state_io_fault');
 assert.equal(calls,1);assert.equal(f.generated,1);
});
