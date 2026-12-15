import test from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { jwtVerify, SignJWT } from 'jose';
import { PqRuntime, type RuntimePorts } from '../../src/pqc/runtime.js';
import { LocalPublisher, ROLLOUT_GRACE_MS, rolloutExpired, rolloutReplayed } from '../../src/pqc/localPublisher.js';
import { clearPrivateStore, decodePrivateStore, encodePrivateStore, generatePrivateSlot } from '../../src/pqc/privateStore.js';
import { ChallengeBook } from '../../src/pqc/challenge.js';
import { advancePublisherFloor, persistReceiverFloor } from '../../src/pqc/policy.js';
import { beginReadiness, verifyReadinessRequest, signReadinessReply, verifyReadinessReply } from '../../src/pqc/readiness.js';
import { verifyDirectoryReply } from '../../src/pqc/directory.js';
import { MemoryFloors } from './fixtures.js';
import { publisherFixture, signedAck } from './rotation-fixtures.js';

type Party = Awaited<ReturnType<typeof publisherFixture>>;
const purpose = 'event-envelope';
const hasCode = (code:string) => (e:any) => e?.code === code;
async function selected(p: Party, peer: string) {
  const signer = await p.pub.signer(peer,purpose);
  assert.equal(signer.kind, 'pq');
  return signer.kid;
}
async function fixture(t:test.TestContext) {
  const a = await publisherFixture('sso',['b','c']), b = await publisherFixture('b',['sso']), c = await publisherFixture('c',['sso']);
  t.after(()=>{a.close();b.close();c.close();});
  const initial = await a.stage(), left = await b.stage(), right = await c.stage();
  for (const [owner,peers,rotationId] of [[a,[b,c],initial.input.operationId],[b,[a],left.input.operationId],
      [c,[a],right.input.operationId]] as const) {
    for (const peer of peers)
      await owner.pub.recordVerifiedAck({...await owner.expectation(),proof:await signedAck(owner,peer,'staged')});
    await owner.pub.activate({...await owner.expectation(),rotationId});
    for (const peer of peers) {
      await owner.pub.switchIssuance({...await owner.expectation(),rotationId,peer:peer.issuer,
        activeProof:await signedAck(owner,peer,'active')});
      await owner.pub.raisePolicy({...await owner.expectation(),peer:peer.issuer,policy:'pq_only',inUsePurposes:[purpose]});
    }
  }
  const old = await selected(a,b.issuer);
  async function request(emergencyKid?: string) {
    const slot = await generatePrivateSlot('operational');
    t.after(()=>slot.privateDer.fill(0));
    return {...await a.expectation(),slot,purposes:[purpose] as const,emergencyKid};
  }
  async function start(emergencyKid?: string) {
    const input=await request(emergencyKid);
    await a.pub.beginRollout(input);
    const rollout=(await a.pub.inspect()).rollout!;
    assert.equal(rollout.operationId,input.operationId);
    return rollout;
  }
  async function accept(peer:Party) {
    const proof = await signedAck(a,peer,'active');
    return a.pub.acceptRollout({...await a.expectation(),peer:peer.issuer,proof});
  }
  async function finish(rolloutId:string,managedSettled=true) {
    return a.pub.finishRollout({...await a.expectation(),rolloutId,managedSettled});
  }
  function elapse(ms:number) { for (const party of [a,b,c]) party.clock.advance(ms); }
  return {a,b,c,old,request,start,accept,finish,elapse};
}

test('an online peer switches independently, an offline peer loses old issuance at the deadline and can recover',async t=>{
  const {a,b,c,old,start,accept,finish,elapse} = await fixture(t);
  const r=await start();
  assert.notEqual(r.kid,old);
  assert.deepEqual(r.previousKids,[old]);
  assert.equal(r.deadlineWallMs-r.startedAtWallMs,ROLLOUT_GRACE_MS);
  assert.equal(rolloutExpired(r,a.clock),false);
  const reopened = new LocalPublisher(a.options);
  assert.deepEqual((await reopened.inspectLocal()).rollout,r);
  assert.equal(await selected(a,'b'),old);
  await accept(b);
  assert.equal(await selected(a,'b'),r.kid);
  assert.equal(await selected(a,'c'),old);
  await assert.rejects(finish(r.operationId),hasCode('publisher_key_still_issuing'));
  await assert.rejects(start(),hasCode('publisher_rotation_busy'));
  elapse(ROLLOUT_GRACE_MS-1);
  const lease = await a.pub.signer('c',purpose);
  const dynamic = await a.pub.scopedSigner('extra',purpose,()=>old);
  elapse(1);
  assert.equal(rolloutExpired(r,a.clock),true);
  await assert.rejects(lease.assertCurrent(),hasCode('publisher_issuance_blocked'));
  await assert.rejects(dynamic.assertCurrent(),hasCode('publisher_issuance_blocked'));
  await assert.rejects(a.pub.signer('c',purpose),hasCode('publisher_issuance_blocked'));
  await assert.rejects(a.pub.scopedSigner('extra',purpose,()=>old),hasCode('publisher_issuance_blocked'));
  assert.equal(await selected(a,'b'),r.kid);
  await finish(r.operationId,false);
  const view = await reopened.inspect();
  assert.ok(view.rollout!.complete);
  assert.equal(view.issuance.c![purpose],null);
  assert.equal(view.snapshot.keys.find(k=>k.publicKey.kid===old)?.state,'retiring');
  const store = await decodePrivateStore(a.files.bytes!,a.binding);
  try { assert.equal(store.slots.some(s=>s.publicJwk.kid===old),false); } finally { clearPrivateStore(store); }
  await assert.rejects(a.pub.signer('c',purpose));
  await accept(c);
  assert.equal(await selected(a,'c'),r.kid);
});

test('wrong-peer, stale and serialized proofs never authorize a rollout switch, including after static rebind',async t=>{
  const {a,b,old,start,accept,elapse} = await fixture(t);
  const initial = await signedAck(a,b,'active');
  await a.pub.clearIssuance({...await a.expectation(),peer:'b'});
  await assert.rejects(a.pub.acceptRollout({...await a.expectation(),peer:'b',proof:initial}));
  await accept(b);
  assert.equal(await selected(a,'b'),old);
  const r=await start();
  const proof=await signedAck(a,b,'active');
  const mutation={...await a.expectation(),peer:'b',proof};
  await assert.rejects(a.pub.acceptRollout({...mutation,proof:structuredClone(proof)}));
  await assert.rejects(a.pub.acceptRollout({...mutation,peer:'c'}));
  let n=0;
  await assert.rejects(a.pub.acceptRollout({...mutation,guard(){if (++n===2)throw Error('disabled');}}));
  assert.equal(n,2);
  elapse(30_001);
  await assert.rejects(a.pub.acceptRollout(mutation),hasCode('publisher_switch_proof_stale'));
  assert.equal(await selected(a,'b'),old);
  await accept(b);
  assert.equal(await selected(a,'b'),r.kid);
});

test('emergency revocation mid-rollout preserves the new key, blocks compromised issuance and supports new proofs',async t=>{
  const {a,b,c,old,start,accept,finish,elapse}=await fixture(t);
  const r=await start();
  await accept(b);
  elapse(250);
  const stale = await a.pub.signer('c',purpose);
  const late=await signedAck(a,c,'active');
  const urgent = await start(old);
  assert.equal(urgent.kid,r.kid);
  assert.equal(urgent.deadlineWallMs,r.deadlineWallMs);
  assert.equal(urgent.emergencyKid,old);
  assert.equal(await selected(a,'b'),r.kid);
  await assert.rejects(stale.assertCurrent());
  await assert.rejects(a.pub.signer('c',purpose));
  await assert.rejects(a.pub.scopedSigner('extra',purpose,()=>old));
  await assert.rejects(a.pub.acceptRollout({...await a.expectation(),peer:'c',proof:late}));
  assert.deepEqual((await a.pub.readPublic()).revokedKids,[old]);
  await finish(urgent.operationId);
  await accept(c);
  assert.equal(await selected(a,'c'),r.kid);
  const store = await decodePrivateStore(a.files.bytes!,a.binding);
  try { assert.ok(!store.slots.some(s=>s.publicJwk.kid===old)); } finally { clearPrivateStore(store); }
});

test('emergency can replace the rollout key but never renews a prior grace interval',async t=>{
  const {a,b,old,start,accept,elapse} = await fixture(t);
  const r=await start();
  await accept(b); elapse(5000);
  const urgent=await start(r.kid);
  assert.notEqual(urgent.kid,r.kid);
  assert.notEqual(urgent.kid,old);
  assert.equal(urgent.deadlineWallMs,r.deadlineWallMs);
  await assert.rejects(a.pub.signer('b',purpose));
  assert.equal(await selected(a,'c'),old);
  await accept(b);
  assert.equal(await selected(a,'b'),urgent.kid);
  assert.ok((await a.pub.readPublic()).revokedKids.includes(r.kid));
});

test('a full ring enforces normal retention but allows immediate revocation and later ordinary pruning',async t=>{
  const {a,b,c,start,accept,finish,elapse} = await fixture(t);
  for(let index=0;index<3;index++){
    const r=await start();
    await accept(b);await accept(c);
    await assert.rejects(finish(r.operationId,false));
    await finish(r.operationId);
  }
  const active=await selected(a,'b');
  assert.equal((await a.pub.readPublic()).keys.length,4);
  await assert.rejects(start(),hasCode('publisher_rollout_capacity_wait'));
  const urgent=await start(active);
  assert.notEqual(urgent.kid,active);
  assert.equal((await a.pub.readPublic()).keys.length,4);
  for(const p of [b,c])await assert.rejects(a.pub.signer(p.issuer,purpose));
  await accept(b);await accept(c);
  await finish(urgent.operationId);
  elapse(ROLLOUT_GRACE_MS);
  await start();
  assert.ok((await a.pub.readPublic()).revokedKids.includes(active));
});

test('rollout creation is recoverable after lost CAS, and persisted grace metadata is verified',async t=>{
  const {a,request} = await fixture(t);
  const input=await request();
  a.files.failAfter=true;
  await assert.rejects(a.pub.beginRollout(input));
  assert.equal((await a.pub.beginRollout(input)).outcome,'confirmed');
  const current=await a.pub.inspectLocal();
  assert.equal(current.rollout!.kid,input.slot.publicJwk.kid);
  const slot=await generatePrivateSlot('operational');
  try { await assert.rejects(a.pub.beginRollout({...input,slot})); } finally {slot.privateDer.fill(0);}
  const store = await decodePrivateStore(a.files.bytes!,a.binding);
  try {
    const original=a.files.bytes!;
    const rollout=store.state.rollout as any;
    rollout.deadlineWallMs++;
    a.files.bytes=await encodePrivateStore(store,a.binding);
    try{await assert.rejects(a.pub.inspectLocal(),hasCode('publisher_rollout_invalid'));}
    finally{a.files.bytes.fill(0);a.files.bytes=original;}
  } finally {clearPrivateStore(store);}
});

test('publishing a replacement never admits a legacy direction or extends a grace across a host reset',async t=>{
  const a=await publisherFixture('a',['b']);
  t.after(()=>a.close());
  const slot=await generatePrivateSlot('operational');
  try {
    await assert.rejects(a.pub.beginRollout({...await a.expectation(),slot,purposes:[purpose]}));
  } finally { slot.privateDer.fill(0); }
  const {a:sso,start}=await fixture(t);
  const r=await start();
  sso.clock.value.wallTimeTrusted=false;
  assert.throws(()=>rolloutExpired(r,sso.clock));
  sso.clock.value.wallTimeTrusted=true;
  sso.clock.value.bootId='another-boot';
  sso.clock.value.monotonicMs=10;
  sso.clock.value.wallTimeMs=r.deadlineWallMs;
  assert.ok(rolloutExpired(r,sso.clock));
});

async function scopedDirectory(owner:Party,receiver:Party) {
  const challenges=new ChallengeBook();
  const pending=challenges.issue(owner.issuer,receiver.issuer,receiver.clock.read(),2);
  return verifyDirectoryReply(await owner.pub.answerScoped(pending.request),{
    pending,challenges,clock:receiver.clock,anchor:owner.options.anchorPin.anchor,
  });
}

async function scopedProof(a:Party,b:Party) {
  const request = await a.pub.signer(b.issuer,'key-readiness');
  const response = await b.pub.signer(a.issuer,'key-readiness');
  assert(request.kind==='pq' && response.kind==='pq');
  const view = await scopedDirectory(a,b);
  const book = new ChallengeBook(), pending=await beginReadiness(view.snapshot,advancePublisherFloor(null,view.snapshot),
    {issuer:a.issuer,publicKey:request.permission.key!.publicKey,key:request.key},b.issuer,'active',a.serving,book,a.clock);
  await request.assertCurrent();
  const incoming=new MemoryFloors(),outgoing=new MemoryFloors();
  await persistReceiverFloor(view,incoming,b.clock);
  const challenge=await verifyReadinessRequest(pending.requestToken,{directory:view,floors:incoming,clock:b.clock,
    expectedIssuer:a.issuer,expectedAudience:b.issuer,expectedRequester:a.serving});
  const answer=(await b.pub.scopedView(a.issuer)).snapshot;
  const token=await signReadinessReply(challenge,answer,advancePublisherFloor(null,answer),
    {issuer:b.issuer,publicKey:response.permission.key!.publicKey,key:response.key},b.serving);
  await response.assertCurrent();
  const directory=await scopedDirectory(b,a);
  await persistReceiverFloor(directory,outgoing,a.clock);
  return verifyReadinessReply(token,{pending,challenges:book,directory,floors:outgoing,clock:a.clock,expectedResponder:b.serving});
}

test('a reboot keeps its original deadline and peers use only fresh scoped proofs in the new boot',async t=>{
  const {a,b,c,start,old,finish,elapse}=await fixture(t);
  const r=await start();
  const proof=await scopedProof(a,b);
  assert.equal(proof.version,2);
  elapse(ROLLOUT_GRACE_MS-1000);
  a.clock.value.bootId='recovered-boot';a.clock.value.monotonicMs=0;
  a.pub=new LocalPublisher(a.options);
  assert.equal((await a.pub.inspectLocal()).rollout!.deadlineWallMs,r.deadlineWallMs);
  await assert.rejects(a.pub.acceptRollout({...await a.expectation(),peer:'b',proof}),hasCode('publisher_switch_proof_stale'));
  assert.equal(await selected(a,'b'),old);
  await a.pub.acceptRollout({...await a.expectation(),peer:'b',proof:await scopedProof(a,b)});
  assert.equal(await selected(a,'b'),r.kid);
  elapse(1000);
  await assert.rejects(a.pub.signer('c',purpose),hasCode('publisher_issuance_blocked'));
  await finish(r.operationId,false);
  a.pub=new LocalPublisher(a.options);
  await a.pub.acceptRollout({...await a.expectation(),peer:'c',proof:await scopedProof(a,c)});
  assert.equal(await selected(a,'c'),r.kid);
});

test('uncertain time or a rollback cannot reopen previous issuance or finish an unfinished overlap',async t=>{
  const {a,start,finish}=await fixture(t);
  const r=await start();
  const baseline=a.clock.read();
  for(const delta of [{wallTimeTrusted:false},{wallTimeMs:r.startedAtWallMs-1},{monotonicMs:r.startedAtMonotonicMs-1}]){
    a.clock.value={...baseline,...delta};
    await assert.rejects(a.pub.signer('b',purpose),hasCode('time_uncertain'));
    await assert.rejects(finish(r.operationId),hasCode('time_uncertain'));
  }
  a.clock.value={...baseline,monotonicMs:baseline.monotonicMs+ROLLOUT_GRACE_MS};
  assert.ok(rolloutExpired(r,a.clock));
  await assert.rejects(a.pub.signer('b',purpose),hasCode('publisher_issuance_blocked'));
});

test('emergency revocation of a retained public key preserves the healthy current issuer and ordinary rollover state',async t=>{
  const {a,b,c,old,start,accept,finish}=await fixture(t);
  const normal=await start();
  await accept(b);await accept(c);await finish(normal.operationId);
  const oldProof=await scopedProof(a,b);
  const stopping=await start(old);
  assert.equal(stopping.kid,normal.kid);
  assert.equal(stopping.emergencyKid,old);
  assert.deepEqual(stopping.previousKids,[]);
  await finish(stopping.operationId);
  a.pub=new LocalPublisher(a.options);
  const reopened=await a.pub.inspect();
  assert.deepEqual(reopened.snapshot.revokedKids,[old]);
  assert.deepEqual(reopened.snapshot.keys.map(k=>k.publicKey.kid),[normal.kid]);
  assert.equal(reopened.retirements[old],undefined);
  await assert.rejects(a.pub.acceptRollout({...await a.expectation(),peer:'b',proof:oldProof}));
  assert.equal(await selected(a,'b'),normal.kid);
  await assert.rejects(start(a.root.publicJwk.kid),hasCode('publisher_rollout_key_unknown'));
  await assert.rejects(start(old),hasCode('publisher_rollout_key_unknown'));
});

test('late A after completed A and B cannot create a third key, including after process restart',async t=>{
  const {a,b,c,start,accept,finish,request}=await fixture(t);
  const first=(await a.pub.inspect()).rotation!.id;
  const left=await start();
  await accept(b);await accept(c);await finish(left.operationId);
  const right=await start();
  await accept(b);await accept(c);await finish(right.operationId);
  a.pub=new LocalPublisher(a.options);
  const before=await a.pub.inspect();
  assert.ok(rolloutReplayed(before.rollout!,first));
  assert.ok(rolloutReplayed(before.rollout!,left.operationId));
  assert.equal(rolloutReplayed(before.rollout!,right.operationId),false);
  for(const operationId of [left.operationId,first]) {
    await assert.rejects(a.pub.beginRollout({...await request(),operationId}),hasCode('rotation_operation_completed'));
    await assert.rejects(a.pub.beginRollout({...await request(right.kid),operationId}),hasCode('rotation_operation_completed'));
  }
  assert.deepEqual(await a.pub.inspect(),before);
});

test('a pending independent rollout blocks an offline roster change before its side effects',async t=>{
  const {a,b,c,start,accept,finish}=await fixture(t);
  const r=await start();
  let prepared=0;
  const change=async()=>a.pub.changePeer({...await a.expectation(),peer:b.issuer,change:'suspend',
    pinsDigest:'a'.repeat(64),previousPinsDigest:'a'.repeat(64),guard:()=>{},prepare:async()=>{prepared++;}});
  await assert.rejects(change(),hasCode('publisher_rotation_busy'));
  assert.equal(prepared,0);
  await accept(b);await accept(c);await finish(r.operationId);
  await change();
  assert.equal(prepared,1);
  assert.deepEqual((await a.pub.inspectLocal()).membership?.suspended,['b']);
});

test('a rollout without history remains readable, but malformed and oversized histories are rejected',async t=>{
  const {a,start}=await fixture(t);
  await start();
  const original=a.files.bytes!,store=await decodePrivateStore(original,a.binding);
  try{
    const rollout=store.state.rollout as {recentOperationDigests?:string[]};
    delete rollout.recentOperationDigests;
    a.files.bytes=await encodePrivateStore(store,a.binding);
    assert.ok((await a.pub.inspectLocal()).rollout);
    for(const values of [['bad'],['0'.repeat(64),'0'.repeat(64)],Array.from({length:65},(_,i)=>i.toString(16).padStart(64,'0'))]){
      rollout.recentOperationDigests=values;
      a.files.bytes.fill(0);
      a.files.bytes=await encodePrivateStore(store,a.binding);
      await assert.rejects(a.pub.inspectLocal());
    }
  }finally{
    if(a.files.bytes!==original)a.files.bytes?.fill(0);
    a.files.bytes=original;clearPrivateStore(store);
  }
});

function localRuntime(a:Party,b:Party,c:Party) {
  // Static peers only. The SSO rollout still owns the normal signing and
  // verification path, including reads of the real encrypted publisher.
  const links={binding:()=> 'static',has:()=>false,managed:{has:()=>false},close:async()=>{}};
  return new PqRuntime({
    links:links as unknown as RuntimePorts['links'],
    serviceProfile:'sso',origin:'https://sso.invalid',clock:a.clock,serving:a.serving,
    publisher:a.pub,publisherFloor:a.floor,channelForPurpose:a.options.channelForPurpose,
    config:{version:1,issuer:a.issuer,storeId:a.binding.storeId,ownAnchor:a.options.anchorPin.anchor,
      peers:[b,c].map(peer=>({issuer:peer.issuer,origin:'https://'+peer.issuer+'.invalid',anchor:peer.options.anchorPin.anchor})),
      privateSealing:a.binding.sealing.mode,bootstrapAssurance:'local-filesystem'},
    floors:{read:async()=>{const {value,generation}=a.floor.read();return {floor:value,generation};},
      compareAndSwap:async()=>false},confirmClock:async()=>{},
    transport:async()=>{throw Error('self verification must be local');},
  });
}

test('static signing uses one reconciled view and shares automatic retry pressure across calls',async t=>{
  const {a,b,c,old,start,elapse}=await fixture(t);
  const runtime=localRuntime(a,b,c);
  t.after(()=>runtime.close());
  const local=t.mock.method(a.pub,'inspectLocal');
  const shared=t.mock.method(a.pub,'readForSigning');
  const published=t.mock.method(a.pub,'readPublic');
  const signer=await runtime.signer(b.issuer,purpose);
  assert.equal(signer.kid,old);
  await runtime.verification(a.issuer,purpose,{peer:b.issuer});
  assert.equal(shared.mock.callCount(),2);
  assert.equal(local.mock.callCount(),0);
  assert.equal(published.mock.callCount(),0);
  const proof=t.mock.method(runtime,'performReadiness',async()=>{throw Error('offline');});
  await start(old);
  await assert.rejects(runtime.signer(b.issuer,purpose),/offline/);
  await assert.rejects(runtime.verification(a.issuer,purpose,{peer:b.issuer}),{reason:'rollout_backoff'});
  await assert.rejects(runtime.signer(b.issuer,purpose),{reason:'rollout_backoff'});
  assert.equal(proof.mock.callCount(),1);
  // An explicit refresh must check its own administrator, not join or
  // depend on a failed automatic attempt.
  let checks=0;
  await assert.rejects(runtime.refreshPeer(b.issuer,async()=>{checks++;throw Error('denied');}),/denied/);
  assert.equal(checks,1);assert.equal(proof.mock.callCount(),1);
  await assert.rejects(runtime.refreshPeer(b.issuer,async()=>{checks++;}),/offline/);
  assert.equal(checks,2);assert.equal(proof.mock.callCount(),2);
  elapse(5_000);
  await assert.rejects(runtime.signer(b.issuer,purpose),/offline/);
  assert.equal(proof.mock.callCount(),3);
  await assert.rejects(signer.assertCurrent());
});

test('emergency publication fences the cached self verifier even when the floor write is delayed',async t=>{
  const {a,b,c,old,request}=await fixture(t);
  const runtime=localRuntime(a,b,c);
  t.after(()=>runtime.close());
  const signer=await a.pub.signer(b.issuer,purpose);
  assert.equal(signer.kind,'pq');
  const token=await new SignJWT({}).setProtectedHeader({kid:old,alg:'ML-DSA-65'}).sign(signer.key);
  const cached=await runtime.verification(a.issuer,purpose,{peer:b.issuer});
  const verify=()=>jwtVerify(token,cached.keys,{algorithms:[...cached.algorithms]});
  const {protectedHeader}=await verify();
  await cached.assertCurrent(protectedHeader);
  const urgent=await request(old);
  const write=a.floor.compareAndSwap.bind(a.floor);
  a.floor.compareAndSwap=async()=>false;
  try {
    await assert.rejects(a.pub.beginRollout(urgent),hasCode('publisher_floor_busy'));
    assert.equal((await a.pub.inspectLocal()).reconciliation,'advance_floor');
    await assert.rejects(cached.assertCurrent(protectedHeader));
    await assert.rejects(verify());
  }finally{a.floor.compareAndSwap=write;}
  assert.equal((await a.pub.beginRollout(urgent)).outcome,'confirmed');
  assert.ok(a.floor.read().value.revokedKids.includes(old));
  await assert.rejects(cached.assertCurrent(protectedHeader));
  await assert.rejects(verify());
});

test('legacy mutations refuse a rollout key before the private store CAS',async t=>{
  const {a,b,c,start,accept,finish,old}=await fixture(t);
  const rollout=await start();
  await accept(b);await accept(c);
  const before=await a.pub.inspect(),writes=a.files.writes;
  for(const kid of [old,rollout.kid]){
    await assert.rejects(a.pub.revoke({...await a.expectation(),kid}),hasCode('publisher_rollout_required'));
    await assert.rejects(a.pub.retire({...await a.expectation(),kid}),hasCode('publisher_rollout_required'));
  }
  assert.equal(a.files.writes,writes);
  assert.deepEqual(await new LocalPublisher(a.options).inspect(),before);
  await finish(rollout.operationId);
  await assert.rejects(a.pub.revoke({...await a.expectation(),kid:old}),hasCode('publisher_rollout_required'));
  assert.equal(await selected(a,'b'),rollout.kid);
});

test('two legacy active keys in reverse order and a suspended peer survive adoption and retirement',async t=>{
  const {a,b,c,old,start,accept,finish}=await fixture(t);
  const staged=await a.stage();
  const rotationId=staged.input.operationId;
  for(const peer of [b,c])await a.pub.recordVerifiedAck({...await a.expectation(),proof:await signedAck(a,peer,'staged')});
  await a.pub.activate({...await a.expectation(),rotationId});
  for(const peer of [b,c])await a.pub.switchIssuance({...await a.expectation(),peer:peer.issuer,rotationId,activeProof:await signedAck(a,peer,'active')});
  const pinsDigest='f'.repeat(64);
  await a.pub.changePeer({...await a.expectation(),peer:c.issuer,change:'suspend',pinsDigest,previousPinsDigest:pinsDigest,
    guard:()=>{},prepare:async()=>{}});
  // Synthesize a prior release's non-canonical insertion order, keeping the
  // same normalized snapshot digest and both authentic private slots.
  const data=await decodePrivateStore(a.files.bytes!,a.binding);
  const keys=[old,staged.slot.publicJwk.kid].sort();
  try{
    const snapshot=data.state.snapshot as import('../../src/pqc/types.js').DirectorySnapshot;
    snapshot.keys.reverse();
    assert.deepEqual(snapshot.keys.map(k=>k.publicKey.kid),keys.slice().reverse());
    a.files.bytes!.fill(0);
    a.files.bytes=await encodePrivateStore(data,a.binding);
  }finally{clearPrivateStore(data);}
  const r=await start();
  assert.deepEqual(r.previousKids,keys);
  await accept(b);
  await finish(r.operationId);
  const reopened=await new LocalPublisher(a.options).inspect();
  assert.ok(reopened.rollout!.complete);
  assert.ok(Object.values(reopened.issuance.c!).every(k=>k===null));
  assert.deepEqual(Object.keys(reopened.retirements).sort(),keys);
  await assert.rejects(a.pub.signer('c',purpose),hasCode('publisher_peer_inactive'));
});
