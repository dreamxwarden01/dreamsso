import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {randomBytes,randomUUID} from 'node:crypto';
import {ManagedPeers} from '../../src/pqc/managedPeers.js';
import {bootstrapFingerprint} from '../../src/pqc/bootstrap.js';
import {advancePublisherFloor,persistReceiverFloor} from '../../src/pqc/policy.js';
import {beginReadiness,signReadinessReply,verifyReadinessReply,verifyReadinessRequest} from '../../src/pqc/readiness.js';
import {signDirectoryReply,verifyDirectoryReply} from '../../src/pqc/directory.js';
import {ChallengeBook} from '../../src/pqc/challenge.js';
import {FixtureClock,material,MemoryFloors,snapshot} from './fixtures.js';
import type {PeerPin,RuntimeTrustConfig} from '../../src/pqc/runtimeConfig.js';
import type {DirectorySnapshot,TrustFloorStore} from '../../src/pqc/types.js';

const owner='https://issuer.example',ok=async()=>{},linux={skip:process.platform!=='linux'};
type Keys=Awaited<ReturnType<typeof material>>;
async function pin(issuer:string,epoch='1',keys?:Keys):Promise<PeerPin>{
  return {issuer,origin:'https://'+issuer+'.invalid',anchor:{issuer,epoch,publicKey:(keys??await material()).directoryPublic}};
}
async function fixture(t:test.TestContext){
  const key=randomBytes(32),dir=fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()),'root-transition-'));
  fs.chmodSync(dir,0o700);
  const source=await pin('bootstrap');
  const cfg:RuntimeTrustConfig={version:1,issuer:owner,storeId:randomUUID(),privateSealing:'aes-256-gcm',
    bootstrapAssurance:'local-filesystem',ownAnchor:{issuer:owner,epoch:'1',publicKey:(await material()).directoryPublic},peers:[source]};
  const open=()=>new ManagedPeers(dir,cfg,key);
  const store=open();
  t.after(async()=>{await store.close();key.fill(0);fs.rmSync(dir,{recursive:true,force:true});});
  return {key,dir,cfg,source,store,open};
}
function floorFor(p:PeerPin){
  return advancePublisherFloor(null,{version:2,issuer:p.issuer,anchorEpoch:p.anchor.epoch,revision:'6',
    keys:[],revokedKids:[],peers:{[owner]:{policy:'pq_only'}}});
}
test('replace requires a suspended peer, the existing root, the same origin and a new unused key',linux,async t=>{
  const {store,open,source,cfg}=await fixture(t);
  const a=await pin('board'),b=await pin('board'),c=await pin('board','2');
  const fp=bootstrapFingerprint(a.anchor),id=a.issuer;
  await store.approve(a,'admin',ok);
  const old=store.boundFloors(a);
  const activeRecord=store.read(id);
  assert.throws(()=>store.checkReplacement(b,fp),{code:'managed_suspend_required'});
  assert.deepEqual(store.read(id),activeRecord);
  await assert.rejects(store.replaceRoot(b,fp,'admin',ok));
  await store.hold(id,'admin');
  await assert.rejects(old.read(id));
  const before=store.read(id);
  for(const invalid of [a,{...b,origin:'https://else.invalid'},await pin(id,'3'),{...b,anchor:{...b.anchor,publicKey:source.anchor.publicKey}},
    {...b,anchor:{...b.anchor,publicKey:cfg.ownAnchor.publicKey}}])
    await assert.rejects(store.replaceRoot(invalid,fp,'admin',ok));
  await assert.rejects(store.replaceRoot(b,bootstrapFingerprint(b.anchor),'admin',ok));
  await assert.rejects(store.replaceRoot(b,fp,'admin',async()=>{throw Error('expired');}));
  assert.deepEqual(store.read(id),before);
  const changes=await Promise.allSettled([store.replaceRoot(b,fp,'admin',ok),store.replaceRoot(c,fp,'admin',ok)]);
  assert.deepEqual(changes.map(v=>v.status),['fulfilled','rejected']);
  const changed=store.read(id).value;
  assert.equal(changed.suspendedBy,'admin');assert.equal(changed.signingKid,null);
  assert.equal(changed.trustGeneration,'2');assert.equal(changed.pin.anchor.epoch,'1');
  assert.equal(changed.acceptance,null);assert.equal(changed.floor.revision,'0');
  assert.equal(changed.lastRootChange?.previousFingerprint,fp);
  await store.replaceRoot(c,bootstrapFingerprint(b.anchor),'admin',ok);
  const saved=store.read(id).value;
  assert.equal(saved.trustGeneration,'3');assert.equal(saved.pin.anchor.epoch,'2');
  assert.deepEqual(saved.previousRoots,[a.anchor.publicKey.kid,b.anchor.publicKey.kid]);
  const reopened=open();t.after(()=>reopened.close());
  assert.deepEqual(reopened.read(id).value,saved);
  for(const p of [a,b]) {
    await assert.rejects(reopened.replaceRoot(p,bootstrapFingerprint(c.anchor),'admin',ok));
    await assert.rejects(reopened.approve({...p,issuer:'second',origin:'https://second.invalid',anchor:{...p.anchor,issuer:'second'}},'admin',ok));
  }
  await reopened.resume(id,ok);
  await assert.rejects(old.read(id));assert.throws(()=>reopened.boundFloors(a));
  const current=reopened.boundFloors(c),entry=await current.read(id);
  await assert.rejects(reopened.advanceFloor(id,entry.generation,floorFor(c)));
  assert.ok(await current.compareAndSwap(id,entry.generation,floorFor(c)));
  assert.equal((await current.read(id)).floor!.revision,'6');
  await reopened.hold(id,'admin');await reopened.resume(id,ok);
  await assert.rejects(current.read(id));
});

test('a static overlay protects its source binding, rejects missing and rolled-back records after restart',linux,async t=>{
  const {dir,source,cfg,store,open}=await fixture(t);
  const id=source.issuer,fp=bootstrapFingerprint(source.anchor);
  const floor={...floorFor(source),revokedKids:[(await material()).operationalPublic.kid]};
  await assert.rejects(store.suspendStatic(id,'admin',{...floor,version:1}));
  await assert.rejects(store.suspendStatic('other','admin',floor));
  await assert.rejects(store.approve(source,'admin',ok));
  const staticRecord=await store.suspendStatic(id,'admin',floor);
  cfg.peers=[];assert.throws(open,{code:'managed_static_binding'});
  cfg.peers=[{...source,origin:'https://changed.invalid'}];assert.throws(open,{code:'managed_static_binding'});
  cfg.peers=[source];
  assert.equal(staticRecord.value.staticPin,fp);
  assert.equal(staticRecord.value.signingKid,null);assert.equal(staticRecord.value.suspendedBy,'admin');
  assert.deepEqual(staticRecord.value.floor,floor);
  const file=path.join(dir,fs.readdirSync(dir).find(s=>/^scoped-peer-.*\.json$/.test(s))!);
  const original=fs.readFileSync(file),next=await pin(id);
  await store.replaceRoot(next,fp,'admin',ok);
  const first=open();t.after(()=>first.close());
  assert.equal(first.read(id).value.pin.anchor.publicKey.kid,next.anchor.publicKey.kid);
  assert.deepEqual(first.read(id).value.floor.revokedKids,floor.revokedKids);
  assert.deepEqual(cfg.peers,[source]);
  cfg.peers=[];assert.throws(open);
  cfg.peers=[await pin(id)];assert.throws(open);cfg.peers=[source];
  await first.resume(id,ok);
  assert.equal(first.read(id).value.signingKid,null);
  await first.hold(id,'admin');
  const held=first.read(id);
  assert.throws(()=>first.checkReplacement(source,bootstrapFingerprint(next.anchor)),{code:'managed_reserved_identity'});
  assert.deepEqual(first.read(id),held);
  await assert.rejects(first.replaceRoot(source,bootstrapFingerprint(next.anchor),'admin',ok));
  fs.writeFileSync(file,original);assert.throws(open);
  fs.unlinkSync(file);assert.throws(open);
  fs.unlinkSync(path.join(dir,fs.readdirSync(dir).find(s=>/^scoped-root-.*\.json$/.test(s))!));
  assert.throws(open);
});

test('a root replacement interrupted before the witness commit stays suspended until recovered',linux,async t=>{
  const {store,open,dir,source}=await fixture(t);
  const id=source.issuer;
  await store.suspendStatic(id,'admin',floorFor(source));
  const f=path.join(dir,fs.readdirSync(dir).find(s=>/^scoped-root-.*\.json$/.test(s))!);
  const old=fs.readFileSync(f),next=await pin(id);
  await store.replaceRoot(next,bootstrapFingerprint(source.anchor),'admin',ok);
  const saved=fs.readFileSync(f);fs.writeFileSync(f,old);
  const restored=open();t.after(()=>restored.close());
  assert.equal(restored.read(id).value.suspendedBy,'admin');
  assert.throws(()=>restored.boundFloors(next));
  await restored.resume(id,ok);
  assert.deepEqual(fs.readFileSync(f),saved);
  fs.writeFileSync(f,old);assert.throws(open);
});

async function freshProof(keys:Keys,responder:Keys,store:TrustFloorStore,revision:string){
  const clock=new FixtureClock(),book=new ChallengeBook();
  const a={build:'build-origin',instance:'instance-a'},b={build:'build-rp',instance:'instance-b'};
  const from:DirectorySnapshot={...snapshot(keys),version:2,revision,peers:{account:{policy:'pq_only'}}};
  const to:DirectorySnapshot={...snapshot(responder),version:2,issuer:'account',peers:{[owner]:{policy:'pq_only'}}};
  const directory=async(issuer:Keys,view:DirectorySnapshot,requester:string,serving:typeof a,floors:TrustFloorStore)=>{
    const challenges=new ChallengeBook(),pending=challenges.issue(view.issuer,requester,clock.read(),2);
    const token=await signDirectoryReply(view,pending.request,{issuer:view.issuer,anchorEpoch:'1',publicKey:issuer.directoryPublic,
      key:issuer.directory.privateKey,serving},advancePublisherFloor(null,view),Math.floor(clock.value.wallTimeMs/1000));
    const result=await verifyDirectoryReply(token,{pending,challenges,clock,anchor:{issuer:view.issuer,epoch:'1',publicKey:issuer.directoryPublic}});
    await persistReceiverFloor(result,floors,clock);
    return result;
  };
  const pending=await beginReadiness(from,advancePublisherFloor(null,from),{issuer:owner,publicKey:keys.operationalPublic,
    key:keys.operational.privateKey},'account','active',a,book,clock);
  const sourceFloors=new MemoryFloors();
  const request=await verifyReadinessRequest(pending.requestToken,{directory:await directory(keys,from,'account',a,sourceFloors),
    floors:sourceFloors,clock,expectedIssuer:owner,expectedAudience:'account',expectedRequester:a});
  const answer=await signReadinessReply(request,to,advancePublisherFloor(null,to),{issuer:'account',publicKey:responder.operationalPublic,
    key:responder.operational.privateKey},b);
  return verifyReadinessReply(answer,{pending,challenges:book,directory:await directory(responder,to,owner,b,store),floors:store,clock,expectedResponder:b});
}

test('fresh active proof switches issuance, expiry preserves retry state and old access cannot restore it',linux,async t=>{
  const {store}=await fixture(t);
  const id='account',rp=await material(),a=await material(),b=await material();
  const p=await pin(id,'1',rp),root=p.anchor.publicKey.kid;
  await store.approve(p,'admin',ok);
  const floor=store.boundFloors(p);
  const first=await freshProof(a,rp,floor,'2');
  await store.record(id,first,'enroll',()=>{},ok,root,'0');
  const second=await freshProof(b,rp,floor,'3');
  await assert.rejects(store.record(id,structuredClone(second),'switch',()=>{},ok,root,'0'));
  await store.record(id,second,'switch',()=>{},ok,root,'0');
  assert.equal(store.read(id).value.signingKid,b.operationalPublic.kid);
  assert.equal(await store.expire(id,a.operationalPublic.kid),false);
  assert.equal(await store.expire(id,b.operationalPublic.kid),true);
  assert.equal(store.read(id).value.signingKid,null);assert.ok(store.read(id).value.acceptance);
  await assert.rejects(floor.read(id));
  await assert.rejects(store.record(id,first,'enroll',()=>{},ok,root,'0'));
  await assert.rejects(store.record(id,first,'enroll',()=>{},ok,root));
  await store.hold(id,'admin');
  const replacement=await pin(id);
  await store.replaceRoot(replacement,bootstrapFingerprint(p.anchor),'admin',ok);
  await store.resume(id,ok);
  const fresh=store.boundFloors(replacement);
  // Even if the new RP reuses its operational key set at the same wire epoch,
  // a proof verified under a retired root must not restore the old pointer.
  const copy=store.read(id);
  assert.ok(await fresh.compareAndSwap(id,copy.generation,{...copy.value.floor,revision:first.binding.responderRevision,contentDigest:first.binding.responderDigest}));
  await assert.rejects(store.record(id,first,'enroll',()=>{},ok,root));
});
