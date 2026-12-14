import test from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { decodeProtectedHeader } from 'jose';
import { ChallengeBook } from '../../src/pqc/challenge.js';
import { signDirectoryReply, verifyDirectoryReply } from '../../src/pqc/directory.js';
import { LocalPublisher } from '../../src/pqc/localPublisher.js';
import { advancePublisherFloor, issuanceReady, persistReceiverFloor } from '../../src/pqc/policy.js';
import { clearPrivateStore, decodePrivateStore, encodePrivateStore, importSlotSigner } from '../../src/pqc/privateStore.js';
import { beginReadiness, requireFreshVerifiedReadinessProof, signReadinessReply, verifyReadinessReply,
  verifyReadinessRequest, SCOPED_READINESS_REPLY_TYPE, SCOPED_READINESS_REQUEST_TYPE } from '../../src/pqc/readiness.js';
import { directoryDigest, scopedDirectorySnapshot } from '../../src/pqc/schema.js';
import type { DirectorySnapshot } from '../../src/pqc/types.js';
import { MemoryFloors } from './fixtures.js';
import { publisherFixture, signedAck } from './rotation-fixtures.js';

type Party = Awaited<ReturnType<typeof publisherFixture>>;
type Phase = 'staged' | 'active';

async function completeV1(owner: Party, peers: Party[], rotationId: string) {
  for (const peer of peers) await owner.pub.recordVerifiedAck({...await owner.expectation(),proof:await signedAck(owner,peer,'staged')});
  await owner.pub.activate({...await owner.expectation(),rotationId});
  for (const peer of peers) await owner.pub.switchIssuance({...await owner.expectation(),rotationId,peer:peer.issuer,
    activeProof:await signedAck(owner,peer,'active')});
}

async function projected(p:Party, peer:Party) {
  const full=await p.pub.readPublic();
  return scopedDirectorySnapshot(full,peer.issuer,String(BigInt(full.revision)+1n));
}

async function directory(p:Party, peer:Party, view:DirectorySnapshot) {
  const challenges=new ChallengeBook(),clock=peer.clock;
  const pending=challenges.issue(p.issuer,peer.issuer,clock.read(),2);
  const token=await signDirectoryReply(view,pending.request,{issuer:p.issuer,anchorEpoch:'1',publicKey:p.root.publicJwk,
    key:await importSlotSigner(p.root),serving:p.serving},advancePublisherFloor(null,view),Math.floor(clock.value.wallTimeMs/1000));
  const verified=await verifyDirectoryReply(token,{pending,challenges,clock,anchor:p.options.anchorPin.anchor});
  const floors=new MemoryFloors();
  await persistReceiverFloor(verified,floors,clock);
  return {directory:verified,clock,floors};
}

async function scopedAck(p:Party, peer:Party, phase:Phase) {
  const sender=await p.pub.signer(peer.issuer,'key-readiness'),responder=await peer.pub.signer(p.issuer,'key-readiness');
  assert(sender.kind==='pq' && responder.kind==='pq');
  const from=await projected(p,peer),to=await projected(peer,p),challenges=new ChallengeBook();
  const pending=await beginReadiness(from,advancePublisherFloor(null,from),
    {issuer:p.issuer,publicKey:sender.permission.key!.publicKey,key:sender.key},peer.issuer,phase,p.serving,challenges,p.clock);
  await sender.assertCurrent();
  assert.equal(decodeProtectedHeader(pending.requestToken).typ,SCOPED_READINESS_REQUEST_TYPE);
  const incoming=await directory(p,peer,from);
  const requestContext={...incoming,expectedIssuer:p.issuer,expectedAudience:peer.issuer,expectedRequester:p.serving};
  const request=await verifyReadinessRequest(pending.requestToken,requestContext);
  const signer={issuer:peer.issuer,publicKey:responder.permission.key!.publicKey,key:responder.key};
  const full=await peer.pub.readPublic();
  await assert.rejects(signReadinessReply(request,full,advancePublisherFloor(null,full),signer,peer.serving));
  const reply=await signReadinessReply(request,to,advancePublisherFloor(null,to),signer,peer.serving);
  await responder.assertCurrent();
  assert.equal(decodeProtectedHeader(reply).typ,SCOPED_READINESS_REPLY_TYPE);
  const proof=await verifyReadinessReply(reply,{pending,challenges,...await directory(peer,p,to),expectedResponder:peer.serving});
  requireFreshVerifiedReadinessProof(proof);
  assert.equal(proof.version,2);
  assert.equal(proof.binding.digest,directoryDigest(from));
  assert.equal(proof.binding.responderDigest,directoryDigest(to));
  return proof;
}

async function mixedFixture(t:test.TestContext){
  const a=await publisherFixture('primary',['modern','old']),b=await publisherFixture('modern',['primary']),c=await publisherFixture('old',['primary']);
  t.after(()=>{a.close();b.close();c.close();});
  const previous=await a.stage(), reverse=await b.stage();
  await c.stage();
  await completeV1(a,[b,c],previous.input.operationId);
  await completeV1(b,[a],reverse.input.operationId);
  for (const [p,peer] of [[a,b],[b,a]] as const) await p.pub.raisePolicy({...await p.expectation(),peer:peer.issuer,
    policy:'pq_only',inUsePurposes:['event-envelope']});
  const staged=await a.stage();
  return {a,b,c,rotationId:staged.input.operationId,kid:staged.slot.publicJwk.kid};
}

test('one rotation can retain a v1 peer and a v2 peer with exact, independently verifiable publication bindings', async t=>{
  const {a,b,c,rotationId,kid}=await mixedFixture(t);
  const first=await scopedAck(a,b,'staged');
  await a.pub.recordVerifiedAck({...await a.expectation(),proof:first});
  await assert.rejects(a.pub.recordVerifiedAck({...await a.expectation(),proof:await signedAck(a,b,'staged')}));
  await a.pub.recordVerifiedAck({...await a.expectation(),proof:await signedAck(a,c,'staged')});
  await a.pub.activate({...await a.expectation(),rotationId});
  const oldActive=await signedAck(a,b,'active');
  await assert.rejects(a.pub.recordVerifiedAck({...await a.expectation(),proof:oldActive}));
  await assert.rejects(a.pub.switchIssuance({...await a.expectation(),rotationId,peer:b.issuer,activeProof:oldActive}));
  const active=await scopedAck(a,b,'active');
  await a.pub.recordVerifiedAck({...await a.expectation(),proof:active});
  await a.pub.recordVerifiedAck({...await a.expectation(),proof:await signedAck(a,c,'active')});
  const view=await projected(a,b);
  assert.equal(issuanceReady(view,b.issuer,kid,first.binding,active.binding),true);
  assert.equal(issuanceReady(view,b.issuer,kid,{...first.binding,profile:undefined},active.binding),false);
  await a.pub.revoke({...await a.expectation(),kid:randomBytes(32).toString('base64url')});
  await assert.rejects(a.pub.switchIssuance({...await a.expectation(),rotationId,peer:b.issuer,activeProof:active}));
  const request={...await a.expectation(),rotationId,peer:b.issuer,activeProof:await scopedAck(a,b,'active')};
  await a.pub.switchIssuance(request);
  assert.equal((await a.pub.switchIssuance(request)).outcome,'confirmed');
  await a.pub.switchIssuance({...await a.expectation(),rotationId,peer:c.issuer,activeProof:await signedAck(a,c,'active')});
  const reopened=new LocalPublisher(a.options);
  const current=await reopened.inspect();
  assert.equal(current.rotation?.status,'complete');
  assert.equal(current.issuance[b.issuer]!['event-envelope'],kid);
  assert.equal(current.issuance[c.issuer]!['event-envelope'],kid);
  const stored=await decodePrivateStore(a.files.bytes!,a.binding);
  try {
    const record=stored.state.lastRotation as any;
    assert.equal(record.acks.modern.staged.version,2);
    assert.equal(record.acks.old.staged.version,1);
    delete record.publications.staged[0].scopedDigests;
    const original=a.files.bytes!;
    try {
      a.files.bytes=await encodePrivateStore(stored,a.binding);
      await assert.rejects(reopened.inspectLocal());
    } finally {a.files.bytes?.fill(0);a.files.bytes=original;}
  } finally {clearPrivateStore(stored);}
});

test('a late v2 ACK must be re-challenged after any change, while accepted historical proofs survive revocation pressure', async t=>{
  const {a,b,c,rotationId}=await mixedFixture(t);
  const revoke=async()=>a.pub.revoke({...await a.expectation(),kid:randomBytes(32).toString('base64url')});
  const pending=await scopedAck(a,b,'staged');
  await revoke();
  await assert.rejects(a.pub.recordVerifiedAck({...await a.expectation(),proof:pending}));
  const accepted=await scopedAck(a,b,'staged');
  await a.pub.recordVerifiedAck({...await a.expectation(),proof:accepted});
  await a.pub.recordVerifiedAck({...await a.expectation(),proof:await signedAck(a,c,'staged')});
  await a.pub.activate({...await a.expectation(),rotationId});
  for(let i=0;i<31;i++) await revoke();
  const view=await a.pub.inspect();
  assert.equal(view.snapshot.revokedKids.length,32);
  assert.equal(view.rotation?.acknowledgements[b.issuer]!.staged,true);
  const persisted=await decodePrivateStore(a.files.bytes!,a.binding);
  try {
    const record=persisted.state.rotation as any;
    assert.ok(record.publications.staged.some((source:any)=>source.scopedDigests?.modern===accepted.binding.digest));
  } finally {clearPrivateStore(persisted);}
});
