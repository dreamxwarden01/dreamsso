import test from 'node:test';
import assert from 'node:assert/strict';
import {randomUUID} from 'node:crypto';
import {canonicalDigest,canonicalJson} from '../../src/pqc/canonical.js';
import {bootstrapFingerprint} from '../../src/pqc/bootstrap.js';
import {parsePeerRequest,peerPlan} from '../../src/ops/peerLifecycle.js';
import {catalogScope} from '../../src/ops/peerScope.js';
import {parseOperatorRequest} from '../../src/pqc/operatorCli.js';
import {publisherFixture,rotationFixture,signedAck} from './rotation-fixtures.js';
import {RotationDriver} from '../../src/pqc/rotationDriver.js';
import {directoryAdmission} from '../../src/clientTrust.js';
import {memberState} from '../../src/pqc/localPublisher.js';

const base={version:1,operationId:randomUUID(),service:'sso',command:'provision-prepare'};
const origin='https://fixture.invalid',peer='new-app';
const initial={issuer:origin,storeId:randomUUID(),origin,peers:[{issuer:peer,origin:'https://rp.invalid'}]};
test('strict bootstrap and membership grammar disallow downgrade fields and caller-selected paths',()=>{
 const strict={...initial,pqOnly:true};
 assert.equal(parseOperatorRequest(canonicalJson({...base,initial:strict}),'sso').initial?.pqOnly,true);
 for(const value of [false,0,'true',null])assert.throws(()=>parseOperatorRequest(canonicalJson({...base,initial:{...initial,pqOnly:value}}),'sso'));
 const member={operationId:randomUUID(),version:1,change:'add',peer,origin:initial.peers[0].origin,
  expectedGeneration:'2',expectedDigest:'a'.repeat(64),fingerprint:'b'.repeat(64),businessQuiesced:true};
 assert.deepEqual(parsePeerRequest(canonicalJson(member)),member);
 for (const patch of [{path:'/tmp/key'},{change:'reset'},{peer:'__proto__'},{peer:'constructor'},{origin:'http://rp.invalid'},{businessQuiesced:false},{fingerprint:''}])
   assert.throws(()=>parsePeerRequest(canonicalJson({...member,...patch})));
});
test('the operator can only append an independently confirmed new pin without modifying any existing one',async t=>{
 const a=await publisherFixture(origin,['old-app']),b=await publisherFixture('old-app',[origin]),c=await publisherFixture(peer,[origin]);
 t.after(()=>{a.close();b.close();c.close();});
 const previous={version:1 as const,issuer:origin,storeId:a.binding.storeId,ownAnchor:a.options.anchorPin.anchor,
  privateSealing:'aes-256-gcm' as const,bootstrapAssurance:'physical-console' as const,
  peers:[{issuer:b.issuer,origin:'https://old.invalid',anchor:b.options.anchorPin.anchor}]};
 const pin={...initial.peers[0],anchor:c.options.anchorPin.anchor};
 const pins={...previous,peers:[...previous.peers,pin]};
 const request={version:1 as const,operationId:randomUUID(),peer,change:'add' as const,origin:pin.origin,
   fingerprint:bootstrapFingerprint(pin.anchor),expectedGeneration:'0',expectedDigest:'1'.repeat(64),businessQuiesced:true as const};
 const check=(v= pins,r=request)=>peerPlan(v,r,canonicalDigest(previous),[b.issuer]);
 assert.equal(check().pinsDigest,canonicalDigest(pins));
 assert.throws(()=>check(pins,{...request,fingerprint:'0'.repeat(64)}));
 assert.throws(()=>check({...pins,peers:[{...previous.peers[0],origin:'https://wrong.invalid'},pin]}));
 assert.throws(()=>check({...pins,storeId:randomUUID()}));
});
test('catalog acceptance follows the pinned, configured roster and excludes only Account and inactive participants',()=>{
 const ids=['account','original','new-app','retired'];
 assert.deepEqual(catalogScope(ids,'new-app,account,original,retired','account',id=>id!=='retired'),['new-app','original']);
 assert.throws(()=>catalogScope(ids,'account,original,retired','account',()=>true));
 assert.throws(()=>catalogScope([...ids,peer],[...ids,peer].join(','),'account',()=>true));
});
async function complete(driver:RotationDriver,peers:string[]){
 await driver.start({operationId:randomUUID(),purposes:['event-envelope'],peers});
 for(let i=0;i<48;i++){
  const phase=await driver.advance();
  if (phase?.phase==='complete')return phase;
 }
 assert.fail('rotation did not complete');
}
test('append is retryable, preserves the existing key, requires two real ACKs and leaves a permanent removal record',async t=>{
 const f=await rotationFixture(), newApp=await publisherFixture(peer,['a']);
 t.after(async()=>{newApp.close();await f.close();});
 const old=await complete(f.driver,['b','c']);
 const original=await f.a.pub.inspect();
 const oldDigest='1'.repeat(64),newDigest='2'.repeat(64);
 const common={peer,pinsDigest:newDigest,previousPinsDigest:newDigest,guard:()=>{},prepare:async()=>{}};
 const add={...common,...await f.a.expectation(),previousPinsDigest:oldDigest,change:'add' as const};
 await assert.rejects(f.a.pub.changePeer({...add,prepare:async()=>{throw Error('interruption');}}));
 assert.equal((await f.a.pub.inspect()).digest,original.digest);
 assert.equal((await f.a.pub.changePeer(add)).outcome,'committed');
 assert.equal((await f.a.pub.changePeer(add)).outcome,'confirmed');
 await assert.rejects(f.a.pub.changePeer({...add,pinsDigest:'f'.repeat(64)}));
 const pending=await f.a.pub.inspect();
 assert.equal(pending.issuance.b['event-envelope'],old.kid);
 assert.deepEqual(pending.snapshot.keys,original.snapshot.keys);
 assert.equal(pending.snapshot.peers[peer].policy,'pq_only');
 await assert.rejects(f.a.pub.signer(peer,'event-envelope'));
 await newApp.stage();
 const driver=new RotationDriver({...f.options,performReadiness:async(id,phase)=>id===peer?signedAck(f.a,newApp,phase):f.options.performReadiness(id,phase)});
 t.after(()=>driver.close());
 const next=await complete(driver,['b','c',peer]);
 assert(next.peers.every(entry=>entry.active&&entry.staged&&entry.switched));
 assert.equal((await f.a.pub.signer(peer,'event-envelope')).kind,'pq');
 const change=async(kind:'suspend'|'resume'|'remove')=>f.a.pub.changePeer({...common,...await f.a.expectation(),change:kind});
 await assert.rejects(change('remove'));
 await change('suspend');
 await assert.rejects(f.a.pub.signer(peer,'key-readiness'));
 await change('resume');
 await assert.rejects(f.a.pub.signer(peer,'event-envelope'));
 await change('suspend');await change('remove');
 await assert.rejects(change('resume'));
 await assert.rejects(f.a.pub.changePeer({...add,...await f.a.expectation()}));
 const final=await f.a.pub.inspectLocal();
 assert.equal(memberState(final.membership,peer),'removed');
 assert.equal(final.snapshot.peers[peer].policy,'pq_only');
 assert.equal((await f.a.pub.signer('b','event-envelope')).kind,'pq');
});

test('a missing directory binding or a mismatched hostname never initiates a proof',async()=>{
 let called=false;
 const runtime={peerIds:()=>[peer],peerStatus:async()=>({state:'active',origin:'https://registered.invalid',ready:true}),
  performReadiness:async()=>{called=true;throw Error();}} as unknown as Parameters<typeof directoryAdmission>[0];
 assert.ok(await directoryAdmission(runtime,'unknown','registered.invalid'));
 assert.ok(await directoryAdmission(runtime,peer,'different.invalid'));
 assert.equal(called,false);
 assert.ok(await directoryAdmission(runtime,peer,'registered.invalid'));
 assert.equal(called,true);
});
