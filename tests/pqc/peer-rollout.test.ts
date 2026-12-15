import test from 'node:test';
import assert from 'node:assert/strict';
import {randomUUID} from 'node:crypto';
import {PeerRollout} from '../../src/pqc/peerRollout.js';
import {ROLLOUT_GRACE_MS} from '../../src/pqc/localPublisher.js';
import {FixtureClock} from './fixtures.js';

function fixture(onContact?:()=>Promise<void>){
 const clock=new FixtureClock(),now=clock.read(),first='old',next='current';
 const view={
   snapshot:{peers:{alpha:{policy:'pq_only'},beta:{policy:'pq_only'}}},
   generation:'1',digest:'fixture',
   issuance:{alpha:{'event-envelope':first as string|null},beta:{'event-envelope':next as string|null}},
   rollout:{operationId:randomUUID(),startedAtWallMs:now.wallTimeMs,deadlineWallMs:now.wallTimeMs+ROLLOUT_GRACE_MS,
    bootId:now.bootId,startedAtMonotonicMs:now.monotonicMs,previousKids:[first],kid:next,complete:false,emergencyKid:null as string|null}
 };
 const managed=new Map<string,any>();
 const attempts:string[]=[];
 const cleared:string[]=[];
 const success=new Set<string>();
 const make=()=>new PeerRollout({
   open(){},clock,check(){},purposes:['event-envelope'],
   publisher:{
    inspectLocal:async()=>structuredClone(view),
    async finishRollout(){
     if(view.issuance.alpha['event-envelope']===first)view.issuance.alpha['event-envelope']=null;
     view.rollout.complete=true;
    },
    async clearIssuance({peer}:{peer:string}){cleared.push(peer);view.issuance.alpha['event-envelope']=null;}
   },
   managed:{scan(){},ids:()=>[...managed.keys()],has:(n:string)=>managed.has(n),read:(n:string)=>({value:managed.get(n)}),
    async expire(n:string,kid:string){const r=managed.get(n);assert.equal(r.signingKid,kid);r.signingKid=null;return true;}},
   async forget(){},
   async prove(id:string){
    attempts.push(id);
    await onContact?.();
    if(!success.has(id))throw Error('offline');
    if(managed.has(id))managed.get(id).signingKid=next;
    else view.issuance.alpha['event-envelope']=next;
   },
 } as unknown as ConstructorParameters<typeof PeerRollout>[0]);
 return {make,view,clock,managed,attempts,cleared,success,first,next};
}

test('cold start retains the original deadline, retires on expiry and retries paused peers',async()=>{
 const {make,view,clock,managed,attempts,success,first}=fixture();
 managed.set('unseen',{signingKid:null,acceptance:null});
 managed.set('disabled',{signingKid:null,acceptance:'previous',suspendedBy:'owner'});
 managed.set('board',{signingKid:first,acceptance:'accepted'});
 const initial=make();
 await Promise.all([initial.advance(),initial.advance()]);
 assert.deepEqual(attempts.sort(),['alpha','board']);
 await initial.advance();assert.equal(attempts.length,2);
 assert.equal(view.rollout.complete,false);
 clock.advance(ROLLOUT_GRACE_MS);
 const fresh=make();
 await fresh.advance();
 assert.equal(view.rollout.complete,true);
 assert.equal(view.issuance.alpha['event-envelope'],null);
 assert.equal(managed.get('board').signingKid,null);
 const states=async()=>Object.fromEntries(fresh.describe(await fresh.view())!.peers.map(p=>[p.issuer,p.state]));
 assert.deepEqual(await states(),{alpha:'paused',beta:'current',board:'paused',disabled:'inactive',unseen:'inactive'});
 success.add('alpha');success.add('board');
 clock.advance(5000);await fresh.advance();
 assert.deepEqual(await states(),{alpha:'current',beta:'current',board:'current',disabled:'inactive',unseen:'inactive'});
});

test('unavailable peers cannot starve healthy late peers and completed withdrawals do not require a response',async()=>{
 const {make,view,managed,success,attempts,next}=fixture();
 view.rollout.emergencyKid='old';view.rollout.previousKids=[];
 view.issuance.alpha['event-envelope']=null;
 for(let i=0;i<11;i++)managed.set('rp'+i,{signingKid:'old',acceptance:'ok'});
 success.add('rp9');
 const driver=make();
 for(let i=0;i<3;i++)await driver.advance();
 assert.equal(view.rollout.complete,true);
 assert.equal(new Set(attempts).size,12);
 assert.equal(managed.get('rp9').signingKid,next);
 assert.equal(managed.get('rp0').signingKid,null);
});

test('an interrupted static suspension is reconciled exactly once without re-enabling that client',async()=>{
 const {make,view,managed,attempts,cleared}=fixture();
 managed.set('alpha',{staticPin:'original',signingKid:null,suspendedBy:'owner'});
 const driver=make();await driver.advance();await driver.advance();
 assert.deepEqual(cleared,['alpha']);assert.equal(view.rollout.complete,true);
 assert.deepEqual(attempts,[]);
});

test('paused request and scheduler share a single pending proof and bounded retry schedule',async()=>{
 const gate=Promise.withResolvers<void>(),started=Promise.withResolvers<void>();
 const {make,view,clock,attempts,success}=fixture(async()=>{started.resolve();await gate.promise;});
 view.issuance.alpha['event-envelope']=null;
 const driver=make(),id=view.rollout.operationId;
 const pending=driver.advance();
 await started.promise;
 const concurrent=Promise.allSettled(Array.from({length:12},()=>driver.contact('alpha',id)));
 gate.resolve();await pending;
 assert.ok((await concurrent).every(r=>r.status==='rejected'));
 assert.deepEqual(attempts,['alpha']);
 for(const delay of [5_000,10_000,20_000,40_000,60_000,60_000]) {
   const attempt=driver.describe(await driver.view())!.peers.find(p=>p.issuer==='alpha')!;
   assert.equal(attempt.nextAttemptWallMs!-attempt.lastAttemptWallMs!,delay);
   const count=attempts.length;
   clock.advance(delay-1);
   await assert.rejects(driver.contact('alpha',id),{reason:'rollout_backoff'});
   await driver.advance();
   assert.equal(attempts.length,count);
   clock.advance(1);
   await assert.rejects(driver.contact('alpha',id),/offline/);
   assert.equal(attempts.length,count+1);
 }
 success.add('alpha');clock.advance(60_000);await driver.advance();
 assert.equal(driver.state(await driver.view(),'alpha'),'current');
});

test('clock uncertainty or rollback pauses the previous key without changing the durable deadline',async()=>{
 const {make,view,clock}=fixture();
 const driver=make(),deadline=view.rollout.deadlineWallMs;
 const state=async()=>driver.state(await driver.view(),'alpha');
 assert.equal(await state(),'waiting');
 clock.value.wallTimeTrusted=false;
 assert.equal(await state(),'paused');
 clock.value.wallTimeTrusted=true;
 clock.value.wallTimeMs--;
 assert.equal(await state(),'paused');
 clock.value.wallTimeMs++;
 clock.value.monotonicMs--;
 assert.equal(await state(),'paused');
 clock.value.monotonicMs++;
 assert.equal(await state(),'waiting');assert.equal(view.rollout.deadlineWallMs,deadline);
});
