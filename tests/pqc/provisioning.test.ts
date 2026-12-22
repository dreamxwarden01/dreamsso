import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {randomUUID,randomBytes,createHash} from 'node:crypto';
import {InitialProvisioner,ProvisioningError,type InitialProvisioningRequest,type ProvisioningIO} from '../../src/pqc/provisioning.js';
import {generatePrivateSlot} from '../../src/pqc/privateStore.js';
import {StateFileError} from '../../src/pqc/stateFile.js';
import {canonicalDigest} from '../../src/pqc/canonical.js';
import {runtimeStatePaths} from '../../src/pqc/runtime.js';
import type {RuntimeTrustConfig} from '../../src/pqc/runtimeConfig.js';
const digest=(bytes:Buffer)=>createHash('sha256').update(bytes).digest('hex');
class Files implements ProvisioningIO {
 values=new Map<string,Buffer>();writes:string[]=[];failBefore:string|null=null;failAfter:string|null=null;
 read(file:string){const bytes=this.values.get(file);return bytes?Buffer.from(bytes):null;}
 async compareAndSwap(file:string,expected:string|null,bytes:Buffer){
  await Promise.resolve();const name=path.basename(file);
  if(name===this.failBefore){this.failBefore=null;throw new StateFileError('state_unavailable');}
  const old=this.values.get(file);if(old?.equals(bytes))return;
  if(expected===null?!!old:!old||digest(old)!==expected)throw new StateFileError('state_conflict');
  this.values.set(file,Buffer.from(bytes));old?.fill(0);this.writes.push(name);
  if(name===this.failAfter){this.failAfter=null;throw new StateFileError('state_unavailable');}
 }
 close(){for(const value of this.values.values())value.fill(0);this.values.clear();}
}
const baseline={bootId:'11111111-1111-4111-8111-111111111111',monotonicMs:1000,wallTimeMs:1_800_000_000_000,rtcTimeMs:1_800_000_000_000};
function input(mode:'os-protected'|'aes-256-gcm'='os-protected'):InitialProvisioningRequest {
 return{version:1,issuer:'account',storeId:randomUUID(),operationId:randomUUID(),origin:'https://account.synthetic.invalid',peers:[{issuer:'https://sso.synthetic.invalid',origin:'https://sso.synthetic.invalid'}],sealingMode:mode,clockBaseline:{...baseline}};
}
async function fixture(mode:'os-protected'|'aes-256-gcm'='os-protected'){
 const files=new Files(),request=input(mode),key=randomBytes(32),directory='/synthetic/private-pq';let generated=0,pins:RuntimeTrustConfig|undefined;
 const peer=await generatePrivateSlot('directory'),peerKey=peer.publicJwk;peer.privateDer.fill(0);
 const sealing=mode==='aes-256-gcm'?{mode,key} as const:{mode} as const;
 const options={directory,sealing,io:files,sample:()=>({...baseline}),generateRoot:async()=>{generated++;return generatePrivateSlot('directory');},loadPins:()=>{if(!pins)throw Error('missing');return pins;}};
 const tool=new InitialProvisioner(options);
 async function prepare(){const value=await tool.prepareInitial(request);pins={version:1,issuer:request.issuer,storeId:request.storeId,ownAnchor:value.anchor!,peers:[{...request.peers[0]!,anchor:{issuer:request.peers[0]!.issuer,epoch:'1',publicKey:peerKey}}],privateSealing:mode,bootstrapAssurance:'classical-integrity-at-bootstrap'};return value;}
 return{files,request,key,directory,options,tool,prepare,generated:()=>generated,pins:()=>pins!,setPins:(next:RuntimeTrustConfig)=>{pins=next;},close(){tool.close();files.close();key.fill(0);}};
}
const code=(expected:string)=>(error:unknown)=>error instanceof ProvisioningError&&error.code===expected;

test('initial preparation generates once and publishes only exact prepared bytes after root pin confirmation',async()=>{
 const f=await fixture();try{
  assert.equal(JSON.stringify(f.tool),'{}');assert.deepEqual(Object.keys(f.tool),[]);
  assert.equal((await f.tool.inspectInitial(f.request)).phase,'empty');const prepared=await f.prepare();assert.equal(f.generated(),1);
  assert.equal((await f.tool.prepareInitial(f.request)).fingerprint,prepared.fingerprint);assert.equal(f.generated(),1);
  const paths=runtimeStatePaths(f.directory,f.request.issuer);assert.equal(f.files.values.has(paths.purpose),false);
  assert.deepEqual(f.files.writes,['provision-intent.json','provision-prepared.bin','provision-prepared.json']);
  await assert.rejects(f.tool.publishInitial(f.request,'/root/pins','physical-console'),code('provision_pins_invalid'));assert.equal(f.files.values.has(paths.publisher),false);
  const published=await f.tool.publishInitial(f.request,'/root/pins','classical-integrity-at-bootstrap');assert.equal(published.fingerprint,prepared.fingerprint);
  assert.equal((await f.tool.inspectInitial(f.request)).phase,'published');const writes=f.files.writes.length;
  await f.tool.publishInitial(f.request,'/root/pins','classical-integrity-at-bootstrap');assert.equal(f.files.writes.length,writes);
  assert(f.files.writes.indexOf('purpose.bin')>f.files.writes.indexOf(path.basename(paths.receiver(f.request.peers[0]!.issuer))));
  const publicText=JSON.stringify(published);assert.equal(/privateDer|sealingKey|ownerNonce|slots|clockBaseline/.test(publicText),false);
  assert.equal(f.generated(),1);
 }finally{f.close();}
});

test('initial publication checks the approved pins digest before writing and records the same snapshot',async()=>{
 const f=await fixture();
 let loads=0;
 const tool=new InitialProvisioner({...f.options,loadPins(){loads++;return f.pins();}});
 try{
  await f.prepare();
  const assurance=f.pins().bootstrapAssurance;
  const approved=canonicalDigest(f.pins()),writes=f.files.writes.length;
  const mismatch=canonicalDigest({other:'synthetic'});
  await assert.rejects(tool.publishInitial(f.request,'/root/pins',assurance,mismatch),code('provision_pins_invalid'));
  assert.equal(f.files.writes.length,writes);
  assert.equal((await tool.inspectInitial(f.request)).phase,'prepared');
  assert.equal(loads,1);
  assert.equal((await tool.publishInitial(f.request,'/root/pins',assurance,approved)).phase,'published');
  assert.equal(loads,2);
  const receipt=f.files.values.get(path.join(f.directory,'provision-complete.json'))!;
  assert.equal(JSON.parse(receipt.toString()).pinConfigDigest,approved);
  const complete=f.files.writes.length;
  await assert.rejects(tool.publishInitial(f.request,'/root/pins',assurance,mismatch),code('provision_pins_invalid'));
  assert.equal((await tool.publishInitial(f.request,'/root/pins',assurance,approved)).phase,'published');
  assert.equal(f.files.writes.length,complete);
 }finally{tool.close();f.close();}
});

test('simultaneous same-input prepare has one root generator; changed input never replaces existing intent',async()=>{
 const f=await fixture();try{
  const second=new InitialProvisioner(f.options),results=await Promise.allSettled([f.tool.prepareInitial(f.request),second.prepareInitial(f.request)]);
  assert.equal(results.filter(result=>result.status==='fulfilled').length,1);assert.equal(f.generated(),1);second.close();
  for(const patch of [{operationId:randomUUID()},{storeId:randomUUID()},{origin:'https://different.invalid'},{clockBaseline:{...baseline,wallTimeMs:baseline.wallTimeMs+1}},{peers:[{issuer:'other',origin:'https://other.invalid'}]}])
   await assert.rejects(f.tool.prepareInitial({...f.request,...patch}),code('provision_conflict'));
  assert.equal(f.generated(),1);
 }finally{f.close();}
});

test('uncertain claim and unsaved generated root are never retried by generating another root',async()=>{
 for(const phase of ['claim','unsaved'] as const){const f=await fixture();try{
  if(phase==='claim')f.files.failAfter='provision-intent.json';else f.files.failBefore='provision-prepared.bin';
  await assert.rejects(f.tool.prepareInitial(f.request),code('provision_unavailable'));
  assert.equal(f.generated(),phase==='claim'?0:1);assert.equal((await f.tool.inspectInitial(f.request)).phase,'reserved');
  await assert.rejects(f.tool.prepareInitial(f.request),code('provision_incomplete'));assert.equal(f.generated(),phase==='claim'?0:1);
 }finally{f.close();}}
});

test('unknown prepared/publication results resume the same material and reject foreign initial state',async()=>{
 const f=await fixture();try{
  f.files.failAfter='provision-prepared.bin';await assert.rejects(f.tool.prepareInitial(f.request),code('provision_unavailable'));
  const before=await f.tool.inspectInitial(f.request);assert.equal(before.phase,'prepared');assert.equal(before.preparedReceiptReady,false);
  const ready=await f.prepare();assert.equal(ready.fingerprint,before.fingerprint);assert.equal(f.generated(),1);
  f.files.failAfter='clock-floor.json';await assert.rejects(f.tool.publishInitial(f.request,'/root/pins','classical-integrity-at-bootstrap'),code('provision_unavailable'));
  assert.equal(f.files.values.has(runtimeStatePaths(f.directory,f.request.issuer).purpose),false);
  await f.tool.publishInitial(f.request,'/root/pins','classical-integrity-at-bootstrap');assert.equal(f.generated(),1);
  const clockFile=runtimeStatePaths(f.directory,f.request.issuer).clock,old=f.files.values.get(clockFile)!;f.files.values.set(clockFile,Buffer.from('foreign'));old.fill(0);
  const count=f.files.writes.length;await assert.rejects(f.tool.publishInitial(f.request,'/root/pins','classical-integrity-at-bootstrap'),code('provision_conflict'));
  assert.equal(f.files.writes.length,count);await assert.rejects(f.tool.inspectInitial(f.request),code('provision_conflict'));
 }finally{f.close();}
});

test('AES mode requires the same explicit key and pin inventory; no plaintext or assurance substitution',async()=>{
 const f=await fixture('aes-256-gcm');try{
  const before=Buffer.from(f.key),prepared=await f.prepare();assert.equal(f.key.equals(before),true);before.fill(0);
  const wrongKey=randomBytes(32),wrong=new InitialProvisioner({...f.options,sealing:{mode:'aes-256-gcm',key:wrongKey}});
  try{await assert.rejects(wrong.prepareInitial(f.request),code('provision_unavailable'));}finally{wrong.close();wrongKey.fill(0);}
  await assert.rejects(f.tool.prepareInitial({...f.request,sealingMode:'os-protected'}),code('provision_input_invalid'));
  const pins=f.pins();f.setPins({...pins,peers:[{...pins.peers[0]!,origin:'https://wrong.invalid'}]});
  await assert.rejects(f.tool.publishInitial(f.request,'/root/pins','classical-integrity-at-bootstrap'),code('provision_pins_invalid'));
  f.setPins(pins);assert.equal((await f.tool.publishInitial(f.request,'/root/pins','classical-integrity-at-bootstrap')).fingerprint,prepared.fingerprint);
  assert.equal(f.generated(),1);
 }finally{f.close();}
});

test('invalid clocks, modes, missing directories and unsafe permission states fail before generation',async()=>{
 const f=await fixture();try{
  assert.throws(()=>new InitialProvisioner({...f.options,sealing:{mode:'aes-256-gcm',key:Buffer.alloc(32)}}),code('provision_input_invalid'));
  assert.equal(f.generated(),0);assert.equal(f.files.writes.length,0);
  for(const patch of [{peers:[]},{peers:[f.request.peers[0]!,f.request.peers[0]!]},{issuer:'bad issuer'},{version:2},{unexpected:true}])
   await assert.rejects(f.tool.prepareInitial({...f.request,...patch} as InitialProvisioningRequest),code('provision_input_invalid'));
  const stale=new InitialProvisioner({...f.options,sample:()=>({...baseline,monotonicMs:baseline.monotonicMs+30_001,wallTimeMs:baseline.wallTimeMs+30_001,rtcTimeMs:baseline.rtcTimeMs+30_001})});
  await assert.rejects(stale.prepareInitial(f.request),code('provision_clock_invalid'));stale.close();assert.equal(f.generated(),0);
 }finally{f.close();}
 const parent=fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(),'pq-initial-permissions-'))),request=input();let generated=0;
 const tool=new InitialProvisioner({directory:parent,sealing:{mode:'os-protected'},sample:()=>({...baseline}),generateRoot:async()=>{generated++;throw Error('secret-marker-must-not-escape');}});
 try{
  fs.chmodSync(parent,0o750);await assert.rejects(tool.prepareInitial(request),code('provision_unavailable'));fs.chmodSync(parent,0o700);
  const intent=path.join(parent,'provision-intent.json');fs.writeFileSync(intent,'{}',{mode:0o644});await assert.rejects(tool.inspectInitial(request),code('provision_unavailable'));
  fs.unlinkSync(intent);fs.symlinkSync(path.join(parent,'missing'),intent);await assert.rejects(tool.inspectInitial(request),code('provision_unavailable'));assert.equal(generated,0);
 }finally{tool.close();fs.rmSync(parent,{recursive:true,force:true});}
});

test('a PQ-only initial plan binds both directions and cannot be replayed as a legacy request', async () => {
 const f=await fixture('aes-256-gcm');
 try {
  f.request.pqOnly=true;
  await f.prepare();
  const {pqOnly,...changed}=f.request;
  await assert.rejects(f.tool.prepareInitial(changed),code('provision_conflict'));
  await f.tool.publishInitial(f.request,'/root/pins','classical-integrity-at-bootstrap');
  const paths=runtimeStatePaths(f.directory,f.request.issuer);
  const receiver=JSON.parse(f.files.values.get(paths.receiver(f.request.peers[0]!.issuer))!.toString());
  assert.equal(receiver.value.peers[f.request.issuer].policy,'pq_only');
  const {decodePrivateStore,clearPrivateStore}=await import('../../src/pqc/privateStore.js');
  const store=await decodePrivateStore(f.files.values.get(paths.purpose)!,{issuer:f.request.issuer,storeId:f.request.storeId,sealing:f.options.sealing});
  try {
   const snapshot=store.state.snapshot as {peers:Record<string,{policy:string}>};
   assert.equal(snapshot.peers[f.request.peers[0]!.issuer]!.policy,'pq_only');
   assert.deepEqual(store.slots.map(row=>row.role),['directory']);
  } finally {clearPrivateStore(store);}
 } finally {f.close();}
});
