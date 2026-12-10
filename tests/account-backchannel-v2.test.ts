import test from 'node:test';
import assert from 'node:assert/strict';
import {createLogoutReadinessCache,LogoutV2Error} from '../account/server/src/logout-v2.js';
function gate(){let resolve!:()=>void,reject!:(error:Error)=>void;return{promise:new Promise<void>((yes,no)=>{resolve=yes;reject=no;}),open:()=>resolve(),fail:()=>reject(Error('synthetic-secret-detail'))};}

test('health readiness coalesces concurrent checks and expires positive and negative results after five seconds',async()=>{
  let now=0,calls=0,current=gate();
  const cached=createLogoutReadinessCache(async()=>{calls++;await current.promise;},()=>now);
  const waiting=Promise.all(Array.from({length:12},()=>cached('redis://synthetic-one')));
  assert.equal(calls,1);now=1000;current.open();await waiting;
  now=5999;await cached('redis://synthetic-one');assert.equal(calls,1);
  now=6000;current=gate();const failed=Promise.allSettled([cached('redis://synthetic-one'),cached('redis://synthetic-one')]);
  assert.equal(calls,2);current.fail();const failures=await failed;
  assert.ok(failures.every(value=>value.status==='rejected'&&value.reason instanceof LogoutV2Error&&!value.reason.message.includes('synthetic-secret')));
  now=10999;await assert.rejects(cached('redis://synthetic-one'),LogoutV2Error);assert.equal(calls,2);
  now=11000;current=gate();const retry=cached('redis://synthetic-one');assert.equal(calls,3);current.open();await retry;
});

test('a late check for an old Redis URL cannot replace the latest cached readiness result',async()=>{
  const a=gate(),b=gate(),calls:string[]=[];
  const cached=createLogoutReadinessCache(async url=>{calls.push(url);await(url==='a'?a.promise:b.promise);},()=>0);
  const first=cached('a'),second=cached('b');b.open();await second;a.open();await first;
  await cached('b');assert.deepEqual(calls,['a','b']);
  await cached('a');assert.deepEqual(calls,['a','b','a']);
});
