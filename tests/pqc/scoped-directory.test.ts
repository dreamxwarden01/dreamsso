import assert from 'node:assert/strict';
import test from 'node:test';
import { randomBytes } from 'node:crypto';
import { CompactSign, decodeProtectedHeader } from 'jose';
import { canonicalDigest, canonicalJson } from '../../src/pqc/canonical.js';
import { ChallengeBook, validateChallenge } from '../../src/pqc/challenge.js';
import { DirectoryClient, type DirectoryClientOptions, type DirectoryIssuerConfig } from '../../src/pqc/client.js';
import { signDirectoryReply, verifyDirectoryReply } from '../../src/pqc/directory.js';
import { advancePublisherFloor, advanceReceiverFloor, persistReceiverFloor, raisePeerFloor,
  upgradePublisherFloor, upgradeReceiverFloor, validateTrustFloor } from '../../src/pqc/policy.js';
import { directoryDigest, scopedDirectorySnapshot, SCOPED_DIRECTORY_CHALLENGE_TYPE,
  DIRECTORY_CHALLENGE_TYPE, SCOPED_DIRECTORY_CHALLENGE_PATH, validateDirectorySnapshot } from '../../src/pqc/schema.js';
import { RequestVerifier, signRequest } from '../../src/pqc/scopedChallenge.js';
import type { BootstrapChallenge, DirectorySnapshot, DirectoryVersion } from '../../src/pqc/types.js';
import { FixtureClock, material, MemoryFloors, snapshot } from './fixtures.js';

const keys = await material(), clientKeys = await material();
const client = 'client-a', host = snapshot(keys).issuer;
const ownAnchor = { issuer: host, epoch: '1', publicKey: keys.directoryPublic };
const clientAnchor = { issuer: client, epoch: '1', publicKey: clientKeys.directoryPublic };
const signer = { issuer: host, anchorEpoch: '1', publicKey: keys.directoryPublic, key: keys.directory.privateKey,
  serving: { build: 'test-build', instance: 'test-instance' } };
const encode = canonicalJson;
function legacy(count = 3): DirectorySnapshot {
  const peers = Array.from({ length: count }, (_, index) => index === 0 ? client : 'other-' + index);
  return validateDirectorySnapshot({
    ...snapshot(keys), revision: '19', revokedKids: [randomBytes(32).toString('base64url')],
    peers: Object.fromEntries(peers.map(peer => [peer, {policy: 'pq_only'}])),
  });
}
function context(version: DirectoryVersion = 2, nonce?: string) {
  const clock = new FixtureClock(), challenges = new ChallengeBook(nonce ? () => nonce : undefined);
  const pending = challenges.issue(host, client, clock.read(), version);
  return { pending, clock, challenges, anchor: ownAnchor };
}
function sign(snapshot: DirectorySnapshot, request: BootstrapChallenge) {
  return signDirectoryReply(snapshot, request, signer, advancePublisherFloor(null, snapshot), 1_800_000_000);
}
async function verified(snapshot: DirectorySnapshot) {
  const ctx = context(snapshot.version);
  return verifyDirectoryReply(await sign(snapshot, ctx.pending.request), ctx);
}

test('v2 uses a separately authenticated single strict recipient with no external self view', async () => {
  const original = legacy(8), view = scopedDirectorySnapshot(original, client, '20');
  assert.deepEqual(Object.keys(view.peers), [client]);
  assert.throws(() => scopedDirectorySnapshot(original, 'missing'));
  assert.throws(() => scopedDirectorySnapshot({...original, peers: {[client]: {policy: 'both'}}}, client));
  assert.throws(() => validateDirectorySnapshot({...original, version: 2}));
  assert.throws(() => validateDirectorySnapshot({...view, peers: {[host]: {policy: 'pq_only'}}}));
  assert.throws(() => validateDirectorySnapshot({...view, peers: {[client]: {policy: 'legacy'}}}));
  const ctx = context();
  assert.throws(() => validateChallenge(ctx.pending.request));
  assert.throws(() => ctx.challenges.issue(host, host, ctx.clock.read(), 2));
  await assert.rejects(sign(original, ctx.pending.request));
  await assert.rejects(sign(view, {...ctx.pending.request, requester:'other-1'}));
  const token = await sign(view, ctx.pending.request);
  assert.equal(decodeProtectedHeader(token).typ, SCOPED_DIRECTORY_CHALLENGE_TYPE);
  const directory = await verifyDirectoryReply(token, ctx);
  assert.equal(directory.snapshot.version, 2);
  assert.deepEqual(Object.keys(directory.snapshot.peers), [client]);
  assert.equal(directory.contentDigest, canonicalDigest({domain:'dreamsso/pair/v2',view}));
  const altered = legacy(3); altered.revokedKids = [...original.revokedKids];
  assert.equal(directoryDigest(scopedDirectorySnapshot(altered, client, '20')), directory.contentDigest);
  assert.notEqual(directoryDigest({...view,version:1}), directory.contentDigest);
  assert.notEqual(directoryDigest(scopedDirectorySnapshot(original,'other-1','20')), directory.contentDigest);
  await assert.rejects(verifyDirectoryReply(token, ctx));
});

test('even correctly signed mixed versions, wrong audience, extra peers and v1 digests cannot satisfy a v2 nonce', async () => {
  const full = legacy(), view = scopedDirectorySnapshot(full,client,'20');
  const ctx = context(), v1ctx = context(1,ctx.pending.request.nonce);
  const old = await sign(full,v1ctx.pending.request), current = await sign(view,ctx.pending.request);
  await assert.rejects(verifyDirectoryReply(old,ctx));
  await assert.rejects(verifyDirectoryReply(current,v1ctx));
  const data = JSON.parse(Buffer.from(current.split('.')[1]!,'base64url').toString());
  for (const [patch, typ] of [
    [{v:1},SCOPED_DIRECTORY_CHALLENGE_TYPE], [{},DIRECTORY_CHALLENGE_TYPE],
    [{peers:full.peers},SCOPED_DIRECTORY_CHALLENGE_TYPE], [{aud:'other-1'},SCOPED_DIRECTORY_CHALLENGE_TYPE],
    [{digest:directoryDigest({...view,version:1})},SCOPED_DIRECTORY_CHALLENGE_TYPE],
  ] as const) {
    const invalid = await new CompactSign(Buffer.from(encode({...data,...patch})))
      .setProtectedHeader({alg:'ML-DSA-87',kid:keys.directoryPublic.kid,typ}).sign(keys.directory.privateKey);
    await assert.rejects(verifyDirectoryReply(invalid,ctx));
  }
  assert.equal((await verifyDirectoryReply(current,ctx)).contentDigest,directoryDigest(view));
  assert.equal((await verifyDirectoryReply(old,v1ctx)).contentDigest,directoryDigest(full));
});

for (const count of [3,8]) test('a ' + count + '-peer v1 floor can only transition explicitly to a newer bound v2 pair', async () => {
  const full = legacy(count), original = advancePublisherFloor(null, full), bytes = encode(original);
  const view = scopedDirectorySnapshot(full,client,'20'), next = await verified(view), clock = new FixtureClock();
  const stored = upgradeReceiverFloor(original,client,next,clock);
  const publishing = upgradePublisherFloor(original,client,view);
  assert.deepEqual(stored,publishing);
  assert.equal(stored.version,2);
  assert.deepEqual(Object.keys(stored.peers),[client]);
  assert.deepEqual(stored.revokedKids,original.revokedKids);
  assert.equal(stored.contentDigest,directoryDigest(view));
  assert.equal(encode(original),bytes);
  assert.throws(() => upgradeReceiverFloor(original,client,structuredClone(next),clock));
  assert.throws(() => upgradeReceiverFloor(original,'other-1',next,clock));
  assert.throws(() => upgradePublisherFloor({...original,issuer:'wrong'},client,view));
  assert.throws(() => upgradePublisherFloor({...original,anchorEpoch:'2'},client,view));
  assert.throws(() => upgradePublisherFloor(original,client,{...view,revision:full.revision}));
  assert.throws(() => upgradePublisherFloor({...original,peers:{[client]:{policy:'both'}}},client,view));
  assert.throws(() => upgradePublisherFloor(original,client,{...view,revokedKids:[]}));
  assert.throws(() => upgradePublisherFloor(stored,client,{...view,revision:'21'}));
  assert.throws(() => advanceReceiverFloor(original,view));
  assert.throws(() => advanceReceiverFloor(stored,{...full,revision:'21'}));
  assert.throws(() => advanceReceiverFloor(stored,scopedDirectorySnapshot(full,'other-1','21')));
  assert.throws(() => advanceReceiverFloor(stored,{...view,keys:[]}));
  assert.throws(() => validateTrustFloor({...stored,peers:full.peers}));
  assert.throws(() => raisePeerFloor(stored,'other-1','pq_only'));
  const missing = await verified({...view,revokedKids:[]});
  assert.deepEqual(upgradeReceiverFloor(original,client,missing,clock).revokedKids,original.revokedKids);
  clock.advance(600_000);
  assert.throws(() => upgradeReceiverFloor(original,client,next,clock));
});

test('a scoped client signs requests, persists verified transitions, verifies the CAS result and never tries a JSON retry', async t => {
  const full = legacy(), view = scopedDirectorySnapshot(full,client,'20');
  const clock = new FixtureClock(), store = new MemoryFloors(), verifier = new RequestVerifier();
  const config: DirectoryIssuerConfig = { version:2,issuer:host,anchor:ownAnchor,challengeUrl:host+SCOPED_DIRECTORY_CHALLENGE_PATH,
    signChallenge: request => signRequest(request,clientAnchor,clientKeys.directory.privateKey,clock.read()) };
  const media:string[]=[];
  let committed=false,confirmations=0, outage=false;
  store.floor=advancePublisherFloor(null,full);
  const opts:DirectoryClientOptions = { requester:client, issuers:[config], floors:store,clock,
    confirmClock:async()=>{confirmations++;},
    persistVerified:async value=>{
      if (!committed) return;
      if (store.floor?.version===1) {
        const next=upgradeReceiverFloor(store.floor,client,value,clock);
        await store.compareAndSwap(host,store.generation,next);
      } else await persistReceiverFloor(value,store,clock);
    },
    transport:async(url,init)=>{
      assert.equal(url,config.challengeUrl);
      media.push(new Headers(init.headers).get('content-type')!);
      const input=String(init.body);
      const request=await verifier.verify(input,clientAnchor,host,()=>clock.read());
      await assert.rejects(verifier.verify(input,clientAnchor,host,()=>clock.read()));
      if (outage) throw Error('Synthetic failure');
      return new Response(await sign(view,request),{headers:{'content-type':'application/jose'}});
    }};
  const active = new DirectoryClient(opts);
  t.after(()=>active.close());
  await assert.rejects(active.refresh(host));
  assert.equal(confirmations,0);
  assert.equal(store.floor.version,1);
  committed=true;clock.advance(5000);
  const fresh=await active.refresh(host);
  assert.equal(confirmations,1);
  assert.equal(fresh.snapshot.version,2);
  assert.equal(store.floor.version,2);
  assert.equal(store.writes,1);
  outage=true;clock.advance(600_000);
  await assert.rejects(active.getVerified(host));
  assert.deepEqual(media,['application/jose','application/jose','application/jose']);
  const {signChallenge:_,...missing}=config;
  assert.throws(()=>new DirectoryClient({...opts,issuers:[missing]}));
  assert.throws(()=>new DirectoryClient({...opts,issuers:[{...config,version:1}]}));
  assert.throws(()=>new DirectoryClient({...opts,requester:host,issuers:[config]}));
});

test('completed exchanges with other identities do not consume outstanding slots or evict a recent cooldown',()=>{
  const book = new ChallengeBook(), clock = new FixtureClock();
  for (let i=0;i<1024;i++){
    const pending = book.issue(host,'rp-'+i,clock.read(),2);
    book.consume(pending,clock.read());
  }
  assert.throws(()=>book.issue(host,'rp-0',clock.read(),2));
  clock.advance(5_000);
  for (let i=0;i<8;i++) book.issue(host,'rp-'+i,clock.read(),2);
  assert.throws(()=>book.issue(host,'rp-8',clock.read(),2));
});

test('a concurrent v2 directory update can satisfy a pending permission without another challenge', async t => {
  const base = legacy(), clock = new FixtureClock(), floors = new MemoryFloors(), verifier = new RequestVerifier();
  let revision = '20', requests = 0;
  const directory = new DirectoryClient({
    requester:client, clock, floors, confirmClock:async()=>{},
    issuers:[{version:2,issuer:host,anchor:ownAnchor,challengeUrl:host+SCOPED_DIRECTORY_CHALLENGE_PATH,
      signChallenge: req=>signRequest(req,clientAnchor,clientKeys.directory.privateKey,clock.read())}],
    transport:async (_,init)=>{
      requests++;
      const request=await verifier.verify(String(init.body),clientAnchor,host,()=>clock.read());
      return new Response(await sign(scopedDirectorySnapshot(base,client,revision),request),
        {headers:{'content-type':'application/jose'}});
    },
  });
  t.after(()=>directory.close());
  await directory.refresh(host);
  clock.advance(6_000);
  const read=floors.read.bind(floors);
  const entered=Promise.withResolvers<void>(), resume=Promise.withResolvers<void>();
  let reads=0;
  floors.read=async issuer=>{
    if (++reads===2) { entered.resolve(); await resume.promise; }
    return read(issuer);
  };
  const pending=directory.permission({issuer:host,peer:client,purpose:'event-envelope',operation:'verify',
    channel:'backchannel-v2',algorithm:'ML-DSA-65',kid:keys.operationalPublic.kid});
  await entered.promise;
  try { revision='21'; await directory.refresh(host); } finally { resume.resolve(); }
  assert.equal((await pending).revision,'21');
  assert.equal(requests,2);
});
