import test from 'node:test';
import assert from 'node:assert/strict';
import {randomUUID} from 'node:crypto';
import {LinuxClockGuard,type ClockSample,type ClockFloor,type ClockFloorStore} from '../../src/pqc/linuxClock.js';
function fixture(){
 const sample:ClockSample={bootId:randomUUID(),monotonicMs:10000,wallTimeMs:100000,rtcTimeMs:100000};
 let value:ClockFloor={version:1,...sample,lowerBoundMs:sample.wallTimeMs};delete(value as any).rtcTimeMs;
 let generation='0',fail=false;
 const store:ClockFloorStore={read:()=>({generation,value:{...value},digest:'fixture'}),compareAndSwap:async(g,next)=>{
  if(fail)throw Error('durability unavailable');if(g!==generation)return false;value={...next};generation=String(Number(generation)+1);return true;
 }};
 return{sample,store,clock:new LinuxClockGuard(store,()=>({...sample})),floor:()=>value,fail:()=>{fail=true;}};
}
function advance(f:ReturnType<typeof fixture>,ms:number){f.sample.monotonicMs+=ms;f.sample.wallTimeMs+=ms;f.sample.rtcTimeMs+=ms;}

test('same boot and suspend advance freshness without relying on process uptime',()=>{
 const f=fixture();advance(f,3600000);assert.equal(f.clock.read().wallTimeTrusted,true);
 assert.equal(new LinuxClockGuard(f.store,()=>f.sample).assertBusinessTime().wallTimeMs,f.sample.wallTimeMs);
});

test('a frozen clock cannot rebase through a peer that reports the same frozen time',async()=>{
 const f=fixture();f.sample.monotonicMs+=5000;f.sample.rtcTimeMs+=5000;
 assert.equal(f.clock.read().wallTimeTrusted,false);
 await assert.rejects(f.clock.confirmPeerTime(f.sample.wallTimeMs/1000,f.sample.monotonicMs,f.sample.bootId));
 assert.equal(f.floor().lowerBoundMs,100000);
 f.sample.wallTimeMs+=5000;assert.equal(f.clock.read().wallTimeTrusted,true);
});

test('a forward clock glitch is never persisted and correct time recovers automatically',async()=>{
 const f=fixture();advance(f,1000);const correct=f.sample.wallTimeMs;
 f.sample.wallTimeMs+=86400000;f.sample.rtcTimeMs+=86400000;
 await assert.rejects(f.clock.confirmPeerTime(f.sample.wallTimeMs/1000,f.sample.monotonicMs,f.sample.bootId));
 assert.equal(f.floor().lowerBoundMs,100000);
 f.sample.wallTimeMs=correct;f.sample.rtcTimeMs=correct;
 await f.clock.confirmPeerTime(correct/1000,f.sample.monotonicMs,f.sample.bootId);
 assert.equal(f.clock.read().wallTimeTrusted,true);assert.equal(f.floor().lowerBoundMs,correct);
});

test('ordinary eight-hour reboot requires one fresh proof then resumes without operator reset',async()=>{
 const f=fixture();f.sample.bootId=randomUUID();f.sample.monotonicMs=5000;f.sample.wallTimeMs+=28800000;f.sample.rtcTimeMs=f.sample.wallTimeMs;
 assert.equal(f.clock.read().wallTimeTrusted,false);
 await f.clock.confirmPeerTime(f.sample.wallTimeMs/1000,4000,f.sample.bootId);
 assert.equal(f.clock.read().wallTimeTrusted,true);
});

test('bad clock at boot clears after correction but never accepts an unpersisted floor',async()=>{
 const f=fixture();f.sample.bootId=randomUUID();f.sample.monotonicMs=1000;f.sample.wallTimeMs=0;f.sample.rtcTimeMs=100000;
 await assert.rejects(f.clock.confirmPeerTime(0,1000,f.sample.bootId));
 f.sample.wallTimeMs=110000;f.sample.rtcTimeMs=110000;f.fail();
 await assert.rejects(f.clock.confirmPeerTime(110,1000,f.sample.bootId));assert.equal(f.clock.read().wallTimeTrusted,false);
});

test('proof from an old boot, overly slow roundtrip or disagreeing clock is rejected',async()=>{
 const f=fixture();advance(f,40000);
 await assert.rejects(f.clock.confirmPeerTime(140,10000,f.sample.bootId));
 await assert.rejects(f.clock.confirmPeerTime(140,50000,randomUUID()));
 await assert.rejects(f.clock.confirmPeerTime(200,50000,f.sample.bootId));
 assert.equal(f.floor().lowerBoundMs,100000);
});

test('business verification also requires time agreement with that exact directory issuer',()=>{
 const f=fixture(),lease={bootId:f.sample.bootId,sentAtMonotonicMs:9000,receivedAtMonotonicMs:10000,
 refreshAtMonotonicMs:129000,expiresAtMonotonicMs:609000,publisherTimeSeconds:100};
 assert.equal(f.clock.assertBusinessTime('peer',lease).wallTimeTrusted,true);
 advance(f,2000);assert.equal(f.clock.assertBusinessTime('peer',lease).wallTimeTrusted,true);
 assert.throws(()=>f.clock.assertBusinessTime('peer',{...lease,publisherTimeSeconds:200}));
 assert.throws(()=>f.clock.assertBusinessTime('peer',{...lease,bootId:randomUUID()}));
 assert.throws(()=>f.clock.assertBusinessTime('peer',{...lease,expiresAtMonotonicMs:10001}));
});
