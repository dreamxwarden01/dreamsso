import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash,randomUUID} from 'node:crypto';
import path from 'node:path';
import {canonicalJson} from '../../src/pqc/canonical.js';
import {generatePrivateSlot} from '../../src/pqc/privateStore.js';
import {StateFileError} from '../../src/pqc/stateFile.js';
import {resetClockFloor,inspectClockRecovery,type ClockRecoveryInput,type ClockRecoveryPorts} from '../../src/pqc/clockRecovery.js';
import {runtimeStatePaths} from '../../src/pqc/runtime.js';
import {clockRecoveryCommand} from '../../src/pqc/clockRecoveryCli.js';
const hash=(value:Buffer)=>createHash('sha256').update(value).digest('hex');
const code=(expected:string)=>(error:any)=>error?.code===expected||error?.message===expected;
async function fixture(){
 const self=await generatePrivateSlot('directory'),peer=await generatePrivateSlot('directory'),issuer='self',storeId=randomUUID(),directory='/synthetic/private-pq';
 const pins={version:1 as const,issuer,storeId,ownAnchor:{issuer,epoch:'1',publicKey:self.publicJwk},peers:[{issuer:'peer',origin:'https://peer.invalid',anchor:{issuer:'peer',epoch:'1',publicKey:peer.publicJwk}}],privateSealing:'os-protected' as const,bootstrapAssurance:'classical-integrity-at-bootstrap' as const};
 self.privateDer.fill(0);peer.privateDer.fill(0);const files=new Map<string,Buffer>(),writes:string[]=[],paths=runtimeStatePaths(directory,issuer);
 const put=(file:string,value:unknown)=>{files.get(file)?.fill(0);files.set(file,Buffer.from(canonicalJson(value)));};
 const clock={version:1 as const,bootId:'11111111-1111-4111-8111-111111111111',monotonicMs:1000,wallTimeMs:100000,lowerBoundMs:100000};
 const frame=(kind:string,who:string,value:unknown)=>({version:1,issuer:who,storeId,kind,generation:'0',value});
 put(paths.clock,frame('clock-floor',issuer,clock));
 const floor=(who:string)=>({version:1,issuer:who,anchorEpoch:'1',revision:'0',contentDigest:null,peers:{},revokedKids:[]});
 put(paths.publisher,frame('publisher-floor',issuer,floor(issuer)));put(paths.receiver('peer'),frame('receiver-floor','peer',floor('peer')));
 let sample={bootId:clock.bootId,monotonicMs:2000,wallTimeMs:900000,rtcTimeMs:900000},failAfter:string|undefined,blockedRead:string|undefined,hook:((file:string)=>void)|undefined;
 const ports:ClockRecoveryPorts={loadPins:()=>pins,read:file=>{if(file===blockedRead)throw new StateFileError('state_unavailable');const bytes=files.get(file);return bytes?{bytes:Buffer.from(bytes),digest:hash(bytes)}:null;},
  compareAndSwap:async(file,expected,bytes)=>{hook?.(file);const old=files.get(file);if(old?.equals(bytes))return;if(expected===null?!!old:!old||hash(old)!==expected)throw new StateFileError('state_conflict');put(file,JSON.parse(bytes.toString()));writes.push(path.basename(file));if(file===failAfter){failAfter=undefined;throw new StateFileError('state_unavailable');}},sample:()=>({...sample})};
 const input:ClockRecoveryInput={operationId:randomUUID(),trustFile:'/root/pins.json',stateDirectory:directory,expectedGeneration:'0',expectedDigest:hash(files.get(paths.clock)!),businessQuiesced:true,operatorTimeConfirmed:true,reason:'ntp-step'};
 return{pins,files,writes,paths,ports,input,put,setSample:(value:typeof sample)=>{sample=value;},sample:()=>sample,fail:(file:string)=>{failAfter=file;},block:(file:string)=>{blockedRead=file;},hook:(value:typeof hook)=>{hook=value;},close(){for(const value of files.values())value.fill(0);}};
}

test('explicit recovery writes only one clock floor and one intent, preserving exact policy bytes and pins',async()=>{
 const f=await fixture();try{
  const publisher=hash(f.files.get(f.paths.publisher)!),receiver=hash(f.files.get(f.paths.receiver('peer'))!),pin=canonicalJson(f.pins);
  const viewed=inspectClockRecovery(f.input.trustFile,f.input.stateDirectory,f.ports);assert.equal(viewed.generation,'0');assert.equal(viewed.guardCount,2);assert.equal(f.writes.length,0);
  assert.equal((await resetClockFloor(f.input,f.ports)).outcome,'committed');assert.equal(f.writes.length,2);
  assert.equal(hash(f.files.get(f.paths.publisher)!),publisher);assert.equal(hash(f.files.get(f.paths.receiver('peer'))!),receiver);assert.equal(canonicalJson(f.pins),pin);
  f.setSample({...f.sample(),monotonicMs:999999,wallTimeMs:123,rtcTimeMs:123});
  assert.equal((await resetClockFloor(f.input,f.ports)).outcome,'confirmed');assert.equal(f.writes.length,2,'confirmed retry is read-only even after execution window');
 }finally{f.close();}
});

test('unsafe declaration, malformed state and inaccessible/corrupt existing intent never start a replacement operation',async()=>{
 const f=await fixture();try{
  for(const patch of [{businessQuiesced:false},{operatorTimeConfirmed:false},{reason:'other'},{expectedGeneration:'01'},{expectedDigest:'bad'},{extra:true}])await assert.rejects(resetClockFloor({...f.input,...patch} as ClockRecoveryInput,f.ports));
  assert.equal(f.writes.length,0);const intent=path.join(f.input.stateDirectory,'clock-reset-'+f.input.operationId+'.json');
  f.files.set(intent,Buffer.from('{private-marker'));await assert.rejects(resetClockFloor(f.input,f.ports),code('clock_recovery_intent_invalid'));assert.equal(f.writes.length,0);
  f.files.delete(intent);f.block(intent);await assert.rejects(resetClockFloor(f.input,f.ports),code('state_unavailable'));assert.equal(f.writes.length,0);
 }finally{f.close();}
});

test('unknown intent and clock write outcomes retry only the saved target, never sample a new baseline',async()=>{
 for(const phase of ['intent','clock']){const f=await fixture();try{
  f.fail(phase==='intent'?path.join(f.input.stateDirectory,'clock-reset-'+f.input.operationId+'.json'):f.paths.clock);
  await assert.rejects(resetClockFloor(f.input,f.ports),code('state_unavailable'));
  f.setSample({...f.sample(),monotonicMs:2500,wallTimeMs:900500,rtcTimeMs:900500});
  await resetClockFloor(f.input,f.ports);const stored=JSON.parse(f.files.get(f.paths.clock)!.toString());assert.equal(stored.value.wallTimeMs,900000);assert.equal(stored.generation,'1');
  assert.equal(f.writes.filter(file=>file==='clock-floor.json').length,1);
 }finally{f.close();}}
});

test('changed policy or pin guards before the clock CAS refuse; after-CAS drift remains explicitly unconfirmed',async()=>{
 for(const phase of ['before','after']){const f=await fixture();try{
  const original=f.ports.compareAndSwap!;
  f.ports.compareAndSwap=async(file,expected,bytes)=>{await original(file,expected,bytes);if(phase==='before'&&file.includes('clock-reset-')||phase==='after'&&file===f.paths.clock){const value=JSON.parse(f.files.get(f.paths.publisher)!.toString());value.generation='1';f.put(f.paths.publisher,value);}};
  await assert.rejects(resetClockFloor(f.input,f.ports),code('clock_recovery_guard_changed'));
  assert.equal(f.writes.includes('clock-floor.json'),phase==='after');
 }finally{f.close();}}
 const f=await fixture();try{const original=f.ports.compareAndSwap!;f.ports.compareAndSwap=async(file,expected,bytes)=>{await original(file,expected,bytes);if(file.includes('clock-reset-'))f.pins.bootstrapAssurance='local-filesystem' as any;};await assert.rejects(resetClockFloor(f.input,f.ports),code('clock_recovery_pins_changed'));assert.equal(f.writes.includes('clock-floor.json'),false);}finally{f.close();}
});

test('intent lower bound, policy-floor identity and current clock agreement are strict',async()=>{
 const f=await fixture();try{
  f.fail(path.join(f.input.stateDirectory,'clock-reset-'+f.input.operationId+'.json'));await assert.rejects(resetClockFloor(f.input,f.ports));
  const intentFile=path.join(f.input.stateDirectory,'clock-reset-'+f.input.operationId+'.json'),intent=JSON.parse(f.files.get(intentFile)!.toString());intent.next.lowerBoundMs=0;f.put(intentFile,intent);
  await assert.rejects(resetClockFloor(f.input,f.ports),code('clock_recovery_intent_invalid'));assert.equal(f.writes.includes('clock-floor.json'),false);
 }finally{f.close();}
 for(const patch of [{rtcTimeMs:1},{bootId:'bad'},{monotonicMs:NaN}]){const f=await fixture();try{f.setSample({...f.sample(),...patch});await assert.rejects(resetClockFloor(f.input,f.ports));assert.equal(f.writes.length,0);}finally{f.close();}}
 const bad=await fixture();try{const floor=JSON.parse(bad.files.get(bad.paths.receiver('peer'))!.toString());floor.value.anchorEpoch='2';bad.put(bad.paths.receiver('peer'),floor);await assert.rejects(resetClockFloor(bad.input,bad.ports),code('clock_recovery_guard_binding'));assert.equal(bad.writes.length,0);}finally{bad.close();}
});

test('CLI rejects implicit resets, duplicate or unknown flags and never loads environment credentials',async()=>{
 assert.equal(typeof(await clockRecoveryCommand(['--help'])).usage,'string');
 for(const args of [[],['reset'],['inspect','--env-file','private'],['reset','--trust-file','/pins','--state-directory','/state'],['inspect','--trust-file','/one','--trust-file','/two','--state-directory','/state']])await assert.rejects(clockRecoveryCommand(args));
});
