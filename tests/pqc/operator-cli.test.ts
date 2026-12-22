import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {PassThrough} from 'node:stream';
import {randomUUID} from 'node:crypto';
import {canonicalJson} from '../../src/pqc/canonical.js';
import {parseOperatorRequest,executeOperator,safeOperatorError,OPERATOR_COMMANDS,type OperatorApplication} from '../../src/pqc/operatorCli.js';
import {readOperatorInput} from '../../src/pqc/operatorMain.js';
import {createOperatorApplication,existingOperatorEnv,readOperatorFile} from '../../src/pqc/operatorApplication.js';
import {lazyOperatorTransport} from '../../src/pqc/operatorTransport.js';
import {openPqRuntime} from '../../src/pqc/runtime.js';
import {rotationFixture} from './rotation-fixtures.js';
const operationId=randomUUID(),base={version:1,operationId,command:'local-status',service:'account'};
const rejects=(value:unknown)=>assert.throws(()=>parseOperatorRequest(canonicalJson(value),'account'));
test('fixed canonical command grammar rejects arbitrary paths, payloads, purpose lists and cross-service selection',()=>{
 assert.equal(parseOperatorRequest(canonicalJson(base)+'\n','account').command,'local-status');
 for(const key of ['path','module','payload','purpose','url','key','algorithm','args'])rejects({...base,[key]:'injected'});
 for(const value of [{...base,service:'sso'},{...base,version:2},{...base,operationId:'../x'},{...base,command:'eval'},null,[],{...base,operationId:operationId.toUpperCase()}])rejects(value);
 assert.throws(()=>parseOperatorRequest(JSON.stringify(base),'account'));assert.throws(()=>parseOperatorRequest(canonicalJson(base)+'\n\n','account'));assert.throws(()=>parseOperatorRequest(' '.repeat(32769),'account'));
});
test('provisioning binds explicit origin, peers and assurance; policy accepts only exact CAS plus quiescence',()=>{
 const initial={issuer:'account',storeId:randomUUID(),origin:'https://account.invalid',peers:[{issuer:'https://sso.invalid',origin:'https://sso.invalid'}]};
 assert.equal(parseOperatorRequest(canonicalJson({...base,command:'provision-prepare',initial}),'account').initial?.issuer,'account');
 for(const patch of [{origin:'http://account.invalid'},{origin:'https://account.invalid/'},{peers:[{issuer:'account',origin:'https://account.invalid'}]},{peers:[...initial.peers,...initial.peers]},{storeId:'not-a-uuid'}])rejects({...base,command:'provision-prepare',initial:{...initial,...patch}});
 for(const bootstrapAssurance of ['local-filesystem','physical-console',null])rejects({...base,command:'provision-publish',bootstrapAssurance});
 const raise={...base,command:'policy-raise',peer:'https://sso.invalid',expectedGeneration:'1',expectedDigest:'a'.repeat(64),businessQuiesced:true};
 assert.equal(parseOperatorRequest(canonicalJson(raise),'account').expectedGeneration,'1');for(const patch of [{businessQuiesced:false},{expectedGeneration:1},{expectedDigest:'f'},{purposes:['client-assertion']}])rejects({...raise,...patch});
 assert(OPERATOR_COMMANDS.includes('canary'));
});
test('a canonical pins digest is optional only on initial publication and never overrides a seal',async()=>{
 const publish={...base,command:'provision-publish',bootstrapAssurance:'classical-integrity-at-bootstrap'};
 const expectedPinsDigest='a'.repeat(64);
 const parse=(value:unknown)=>parseOperatorRequest(canonicalJson(value),'account');
 assert.deepEqual(parse(publish),publish);
 const pinned={...publish,expectedPinsDigest};
 assert.deepEqual(parse(pinned),pinned);
 for(const invalid of [null,'',false,1,'a'.repeat(63),'a'.repeat(65),'G'.repeat(64),'A'.repeat(64),[expectedPinsDigest]])
  rejects({...publish,expectedPinsDigest:invalid});
 for(const command of OPERATOR_COMMANDS.filter(c=>c!=='provision-publish'))rejects({...base,command,expectedPinsDigest});
 rejects({...publish,expectedTrustConfigDigest:expectedPinsDigest});
 let closes=0;
 const app={service:'account',expectedTrustConfigDigest:expectedPinsDigest,close(){closes++;}} as unknown as OperatorApplication;
 for(const request of [publish,pinned])await assert.rejects(executeOperator(parse(request),app),{code:'operator_already_sealed'});
 assert.equal(closes,2);
});
test('stdin framing rejects excessive bytes and invalid UTF8 and accepts exact bounded public input',async()=>{
 const stream=new PassThrough(),read=readOperatorInput(stream);stream.end(canonicalJson(base));assert.equal(await read,canonicalJson(base));
 for(const bytes of [Buffer.alloc(32769,65),Buffer.from([0xc0,0x80])]){const input=new PassThrough(),result=readOperatorInput(input);input.end(bytes);await assert.rejects(result);}
});
test('operator errors never return raw provider messages or arbitrary codes',()=>{
 for(const value of [Error('secret=synthetic'),{code:'EIO',message:'synthetic secret'},null,{code:'operator_bad\nsecret'}])assert.equal(safeOperatorError(value),'operator_unavailable');
 assert.equal(safeOperatorError({code:'state_io_fault'}),'state_io_fault');
});
test('private local file reader rejects links, writable group, oversized and foreign file shapes',()=>{
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'pq-operator-file-')),file=path.join(root,'input');try{
  fs.writeFileSync(file,'synthetic',{mode:0o600});assert.equal(readOperatorFile(file,20).toString(),'synthetic');
  fs.chmodSync(file,0o660);assert.throws(()=>readOperatorFile(file,20));fs.chmodSync(file,0o600);assert.throws(()=>readOperatorFile(file,2));
  fs.linkSync(file,file+'.hard');assert.throws(()=>readOperatorFile(file,20));fs.unlinkSync(file+'.hard');fs.symlinkSync(file,file+'.link');assert.throws(()=>readOperatorFile(file+'.link',20));
 }finally{fs.rmSync(root,{recursive:true,force:true});}
});
test('application owns a hidden sealing copy and closes once after transport settles',async()=>{
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'pq-operator-app-'));fs.chmodSync(root,0o700);const key=Buffer.alloc(32,7);let finishes!:()=>void,closes=0;
 const app=createOperatorApplication({service:'account',env:{PQC_REQUIRED:'1',PQC_TRUST_FILE:path.join(root,'pins'),PQC_STATE_DIRECTORY:root,PQC_BUILD_ID:'a'.repeat(40),PQC_HOST_TIME_READY_FILE:path.join(root,'ready.json')},origin:'https://account.invalid',sealing:{mode:'aes-256-gcm',key},transport:async()=>{throw Error();},close:()=>{closes++;return new Promise<void>(resolve=>finishes=resolve);}});
 try{assert.equal(JSON.stringify(app),'{}');assert.deepEqual(Object.keys(app),[]);key.fill(0);assert(app.sealing.mode==='aes-256-gcm'&&app.sealing.key[0]===7);
  const first=app.close(),second=app.close();await Promise.resolve();assert.equal(closes,1);assert(app.sealing.mode==='aes-256-gcm'&&app.sealing.key[0]===7);finishes();await Promise.all([first,second]);assert(app.sealing.mode==='aes-256-gcm'&&app.sealing.key.every(value=>value===0));
  assert.throws(()=>app.assertQuiesced(operationId));
 }finally{fs.rmSync(root,{recursive:true,force:true});}
});
test('invalid direct execution still closes capabilities and preserves its primary fixed error',async()=>{
 let closed=0;const app={service:'account',close:async()=>{closed++;throw Error('secondary');}} as unknown as OperatorApplication;
 await assert.rejects(executeOperator({...base,service:'sso'} as any,app),error=>safeOperatorError(error)==='operator_input_invalid');assert.equal(closed,1);
});
test('missing host-time gate refuses runtime before touching proposed state or transport',async()=>{
 let reads=0;await assert.rejects(openPqRuntime({hostTimeReadyFile:'/nonexistent-pq-fixture/ready.json',transport:async()=>{reads++;throw Error();}} as any),error=>safeOperatorError(error)==='host_time_ready_unavailable');assert.equal(reads,0);
});
test('transport remains offline until requested and never falls back after loader refusal',async()=>{
 let loads=0;const transport=lazyOperatorTransport(async()=>{loads++;throw Error('private provider detail');});assert.equal(loads,0);
 await transport.close();assert.equal(loads,0);await assert.rejects(transport.request('https://peer.invalid/pq-directory/v1/challenge',{method:'POST'}));assert.equal(loads,0);
});
test('operation-scoped advance rejects wrong or absent work without publishing or peer calls',async t=>{
 const f=await rotationFixture();t.after(f.close);await assert.rejects(f.driver.advance(operationId),error=>safeOperatorError(error)==='rotation_operation_missing');
 const plan={operationId:randomUUID(),peers:['b','c'],purposes:['event-envelope' as const]};await f.driver.start(plan);const before=f.a.files.writes;
 await assert.rejects(f.driver.advance(randomUUID()),error=>safeOperatorError(error)==='rotation_operation_mismatch');assert.equal(f.a.files.writes,before);assert.equal(f.ackCalls,0);
 const value=await f.driver.advance(plan.operationId);assert.equal(value?.operationId,plan.operationId);assert(f.a.files.writes>before);
});

test('fixed canary performs real ML signatures and fresh readiness and rejects Ed before a legacy resolver',async()=>{
 const {runtimePair}=await import('./runtime-fixtures.js'),{runOperatorCanary}=await import('../../src/pqc/operatorCli.js');
 const rotation={status:async()=>({operationId,phase:'complete'}),close:async()=>{},operatorRequired:()=>false};
 const f=await runtimePair(undefined,rotation as any);
 try{
  f.publish(f.a,s=>{s.keys[0]!.purposes=['key-readiness','client-assertion','event-receipt','key-control'];s.peers[f.b.issuer]!.policy='pq_only';});
  const pins={peers:[{issuer:f.b.issuer}]} as any;
  const result=await runOperatorCanary(f.a.runtime,pins,operationId,'account',()=>({...f.clock.read(),rtcTimeMs:f.clock.read().wallTimeMs}));
  assert.equal(result.peers[0]!.purposes,3);assert.equal(result.peers[0]!.legacyAlgorithmsRejected,3);assert.equal(result.peers[0]!.servingVerified,true);assert.equal(result.peers[0]!.policy,'pq_only');
  assert.equal(/requestToken|responseToken|private|sealing/.test(JSON.stringify(result)),false);
  f.clock.advance(5001);
  await assert.rejects(runOperatorCanary(f.a.runtime,pins,operationId,'account',()=>({...f.clock.read(),monotonicMs:f.clock.read().monotonicMs+31000,rtcTimeMs:f.clock.read().wallTimeMs})),error=>safeOperatorError(error)==='operator_canary_stale');
 }finally{await f.close();}
});
test('canary never declares acceptance for a mixed legacy/PQ policy',async()=>{
 const {runtimePair}=await import('./runtime-fixtures.js'),{runOperatorCanary}=await import('../../src/pqc/operatorCli.js');
 const rotation={status:async()=>({operationId,phase:'complete'}),close:async()=>{},operatorRequired:()=>false},f=await runtimePair(undefined,rotation as any);
 try{f.publish(f.a,s=>{s.keys[0]!.purposes=['key-readiness','client-assertion','event-receipt','key-control'];});
  await assert.rejects(runOperatorCanary(f.a.runtime,{peers:[{issuer:f.b.issuer}]} as any,operationId,'account',()=>({...f.clock.read(),rtcTimeMs:f.clock.read().wallTimeMs})),error=>safeOperatorError(error)==='operator_policy_not_pq_only');
 }finally{await f.close();}
});
