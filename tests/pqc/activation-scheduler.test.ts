import test, { type TestContext } from 'node:test';
import assert from 'node:assert/strict';
import { createActivationScheduler } from '../../src/pqc/activationScheduler.js';
import { PqcValidationError } from '../../src/pqc/errors.js';

function fixture(t:TestContext, ids:string[], probe:(id:string)=>Promise<void>) {
  t.mock.timers.enable({apis:['setTimeout']});
  let clock=1, wakes=0, fault=false;
  const pending=new Set(ids);
  const calls:string[]=[];
  const scheduler=createActivationScheduler({
    peerIds:()=>[...ids,'already-ready'],
    operatorRequired:()=>fault,
    awaitingActivation:id=>pending.has(id),
    async activatePending(id){calls.push(id);await probe(id);},
  },()=>{wakes++;},()=>clock);
  async function advance(ms:number){
    clock+=ms;
    t.mock.timers.tick(ms);
    await new Promise<void>(resolve=>setImmediate(resolve));
  }
  t.after(()=>scheduler.quiesce());
  return {scheduler,advance,pending,calls,wakes:()=>wakes,fault:()=>{fault=true;}};
}

test('activation retries are per peer, capped and independent of foreground completion',async t=>{
  const f=fixture(t,['offline','online'],async id=>{
    if(id==='offline')throw Error('remote failure');
    f.pending.delete(id);
    f.scheduler.activated(id);
  });
  await f.advance(100);
  assert.deepEqual(f.calls,[]);
  f.scheduler.start();
  assert.deepEqual(f.scheduler.excluded(),['offline','online']);
  await f.advance(1);
  assert.deepEqual(f.calls,['offline','online']);
  assert.deepEqual(f.scheduler.excluded(),['offline']);
  assert.equal(f.wakes(),1);
  for(const delay of [5000,10000,20000,40000,60000,60000]){
    const count=f.calls.length;
    f.scheduler.request('offline');
    await f.advance(delay-1);
    assert.equal(f.calls.length,count);
    await f.advance(1);
    assert.equal(f.calls.length,count+1);
  }
  f.pending.delete('offline');
  f.scheduler.activated('offline');
  assert.equal(f.wakes(),2);
  assert.deepEqual(f.scheduler.excluded(),[]);
  await f.advance(120000);
  assert.equal(f.calls.length,8);
});

test('four contacts at most, vacancies are filled without waiting for slow peers',async t=>{
  const release=new Map<string,()=>void>();
  const f=fixture(t,['a','b','c','d','e'],id=>new Promise<void>(resolve=>release.set(id,resolve)));
  f.scheduler.start();
  await f.advance(1);
  assert.deepEqual(f.calls,['a','b','c','d']);
  f.scheduler.request('b');
  await f.advance(90000);
  assert.equal(f.calls.length,4);
  f.pending.delete('b');release.get('b')!();
  await f.advance(1);await f.advance(1);
  assert.deepEqual(f.calls,['a','b','c','d','e']);
  f.scheduler.quiesce();
  let settled=false;
  const end=f.scheduler.settle().then(()=>{settled=true;});
  await f.advance(1);
  assert.equal(settled,false);
  for(const done of release.values())done();
  await end;
  await f.advance(90000);
  assert.equal(f.calls.length,5);
});

test('a pending claim schedules contact, a late failure cannot resurrect an activated destination',async t=>{
  let reject!:()=>void;
  const f=fixture(t,[],()=>new Promise<void>((_,fail)=>{reject=()=>fail(Error('obsolete'));}));
  f.scheduler.start();
  assert.equal(f.scheduler.awaitingActivation('legacy'),false);
  f.pending.add('new');
  assert.equal(f.scheduler.awaitingActivation('new'),true);
  assert.equal(f.scheduler.deferPendingActivation('new',new Error('managed_activation_pending')),false);
  assert.equal(f.scheduler.deferPendingActivation('new',new PqcValidationError('managed_not_ready')),false);
  assert.equal(f.scheduler.deferPendingActivation('new',new PqcValidationError('managed_activation_pending')),true);
  await f.advance(1);
  f.pending.delete('new');f.scheduler.activated('new');reject();
  await f.advance(1);await f.advance(90000);
  assert.deepEqual(f.calls,['new']);
  assert.equal(f.wakes(),1);
  assert.deepEqual(f.scheduler.excluded(),[]);
});

test('operator-required state stops contact even with a timer already scheduled',async t=>{
  const f=fixture(t,['a'],async()=>{});
  f.scheduler.start();f.fault();
  await f.advance(60001);
  assert.deepEqual(f.calls,[]);
});

test('early timer delivery re-arms a retry even without other work or requests',async t=>{
  const f=fixture(t,['retry'],async()=>{throw Error('offline');});
  f.scheduler.start();await f.advance(1);
  assert.deepEqual(f.calls,['retry']);
  t.mock.timers.tick(5000); // timer fired before the monotonic clock caught up
  assert.deepEqual(f.calls,['retry']);
  await f.advance(5000);
  assert.deepEqual(f.calls,['retry','retry']);
});

test('a re-enable supersedes both a running contact and its previous retry delay',async t=>{
  let done!:()=>void, n=0;
  const f=fixture(t,['again'],async()=>{
    if(++n===1)await new Promise<void>(resolve=>{done=resolve;});
    throw Error('stale');
  });
  f.scheduler.start();await f.advance(1);
  f.scheduler.request('again',true);
  await f.advance(1);assert.equal(n,1);
  done();await f.advance(1);await f.advance(1);
  assert.equal(n,2);
  f.scheduler.request('again',true);
  await f.advance(1);assert.equal(n,3);
});

test('a claim racing first contact adds the destination to exclusions without another sweep', async t=>{
  const f=fixture(t,[],async()=>{throw Error('offline');});
  f.scheduler.start();
  assert.equal(f.scheduler.awaitingActivation('race'),false);
  f.pending.add('race');
  assert.ok(f.scheduler.deferPendingActivation('race',new PqcValidationError('managed_activation_pending')));
  assert.deepEqual(f.scheduler.excluded(),['race']);
  await f.advance(1);
  assert.deepEqual(f.calls,['race']);
});
