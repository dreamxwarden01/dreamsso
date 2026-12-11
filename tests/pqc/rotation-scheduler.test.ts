import {StateFileError} from '../../src/pqc/stateFile.js';
import test from 'node:test';
import assert from 'node:assert/strict';
import { createRotationScheduler } from '../../src/pqc/rotationScheduler.js';

test('scheduler starts explicitly after listen, never overlaps, and quiesces before awaiting current work', async t => {
  t.mock.timers.enable({ apis: ['setTimeout'] });
  let calls = 0, release!: () => void;
  const gate = new Promise<void>(resolve => { release = resolve; });
  const scheduler = createRotationScheduler({ advanceRotation: async () => { calls++; await gate; return null; } });
  assert.equal(calls, 0); scheduler.start(); assert.throws(() => scheduler.start());
  t.mock.timers.tick(4_999); assert.equal(calls, 0);
  t.mock.timers.tick(1); assert.equal(calls, 1);
  t.mock.timers.tick(60_000); assert.equal(calls, 1);
  scheduler.quiesce(); const settling = scheduler.settle(); release(); await settling;
  t.mock.timers.tick(60_000); assert.equal(calls, 1);
  assert.throws(() => scheduler.start());
});

test('scheduler rejects sub5s cadence and retries only after bounded completion without raw diagnostics', async t => {
  t.mock.timers.enable({ apis: ['setTimeout'] }); let calls = 0;
  assert.throws(() => createRotationScheduler({ advanceRotation: async () => null }, 4_999));
  const scheduler = createRotationScheduler({ advanceRotation: async () => { calls++; throw Error('PRIVATE_FIXTURE'); } });
  scheduler.start(); t.mock.timers.tick(5_000);
  await Promise.resolve(); await Promise.resolve();
  t.mock.timers.tick(4_999); assert.equal(calls, 1);
  t.mock.timers.tick(1); assert.equal(calls, 2);
  scheduler.quiesce(); await scheduler.settle();
});


test('reported storage fault stops automatic retries and exposes only a fixed operator-required state',async t=>{
 t.mock.timers.enable({apis:['setTimeout']});let calls=0;
 const scheduler=createRotationScheduler({advanceRotation:async()=>{calls++;throw new StateFileError('state_io_fault');}});
 scheduler.start();t.mock.timers.tick(5000);await Promise.resolve();await Promise.resolve();
 assert.deepEqual(scheduler.status(),{operatorRequired:true,error:'state_io_fault'});
 t.mock.timers.tick(60000);assert.equal(calls,1);await scheduler.settle();assert.throws(()=>scheduler.start());
});
