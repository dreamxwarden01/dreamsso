import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPair, jwtVerify, SignJWT } from 'jose';
import { runtimePair } from './runtime-fixtures.js';
import { requireVerifiedReadinessProof, requireFreshVerifiedReadinessProof } from '../../src/pqc/readiness.js';
import { runtimeStatePaths, PqRuntime, type RuntimePorts } from '../../src/pqc/runtime.js';
import { material } from './fixtures.js';

async function token(fixture: Awaited<ReturnType<typeof runtimePair>>, key = fixture.a.keys.operational.privateKey,
  algorithm = 'ML-DSA-65', kid = fixture.a.keys.operationalPublic.kid) {
  const now = Math.floor(fixture.clock.value.wallTimeMs / 1000);
  return new SignJWT({ nonce: 'fixture' }).setProtectedHeader({ alg: algorithm, typ: 'id+jwt', kid })
    .setIssuer(fixture.a.issuer).setAudience(fixture.b.issuer).setIssuedAt(now).setExpirationTime(now + 60).sign(key);
}
const unusedLegacy = async () => { throw new Error('Legacy resolver must not run for ML token'); };

test('runtime startup is local-only and serializing runtime cannot expose ports, callbacks or keys', async t => {
  const f = await runtimePair(); t.after(f.close);
  assert.equal(f.a.transports, 0); assert.equal(f.a.reads, 0);
  await f.a.runtime.initializeLocal();
  assert.equal(f.a.transports, 0); assert.equal(f.a.confirmed, 0); assert.equal(f.a.reads, 1);
  assert.deepEqual(Object.keys(f.a.runtime).sort(), ['issuer', 'serving']);
  assert.deepEqual(JSON.parse(JSON.stringify(f.a.runtime)), { issuer: f.a.issuer, serving: f.a.serving });
  assert.equal(JSON.stringify({ ...f.a.runtime }).includes('SECRET_FIXTURE'), false);
  await assert.rejects(f.a.runtime.sessionPolicy('https://unconfigured.example'));
  assert.equal(f.a.transports, 0);
});

test('real ML65 token verifies through pinned directory, exact header currentness and dynamic evidence', async t => {
  const f = await runtimePair(); t.after(f.close);
  const policy = await f.b.runtime.verification(f.a.issuer, 'oidc-id-token', { legacyKeys: unusedLegacy });
  const signed = await token(f);
  await assert.rejects(policy.metadataFor({ alg: 'ML-DSA-65', kid: f.a.keys.operationalPublic.kid }), /verification|validation/i);
  const result = await jwtVerify(signed, policy.keys, { algorithms: [...policy.algorithms], issuer: f.a.issuer,
    audience: f.b.issuer, typ: 'id+jwt', currentDate: new Date(f.clock.value.wallTimeMs) });
  await policy.assertCurrent(result.protectedHeader);
  assert.equal((await policy.metadataFor(result.protectedHeader)).revision, '1');
  f.clock.advance(6_000); f.publish(f.a, () => {});
  f.b.receiver.get(f.a.issuer)!.floor = structuredClone(f.a.floor);
  assert.equal((await policy.metadataFor(result.protectedHeader)).revision, '2');
  assert.ok(f.b.transports >= 2);
});

test('local initialization refuses a validly shaped receiver floor for a different issuer or anchor epoch', async t => {
  const f = await runtimePair(); t.after(f.close);
  const row = f.a.receiver.get(f.b.issuer)!;
  row.floor.anchorEpoch = '2';
  await assert.rejects(f.a.runtime.initializeLocal(), /validation/i);
  row.floor.anchorEpoch = '1'; row.floor.issuer = 'different-issuer';
  await assert.rejects(f.a.runtime.initializeLocal(), /validation/i);
  assert.equal(f.a.transports, 0); assert.equal(f.a.confirmed, 0);
});

test('post-verification policy raise rejects already-resolved Ed token; no implicit legacy resolver', async t => {
  const f = await runtimePair(); t.after(f.close);
  await assert.rejects(f.b.runtime.verification(f.a.issuer, 'oidc-id-token'), /validation/i);
  const ed = await generateKeyPair('EdDSA'); let legacyCalls = 0;
  const policy = await f.b.runtime.verification(f.a.issuer, 'oidc-id-token', { legacyKeys: async () => { legacyCalls++; return ed.publicKey; } });
  const signed = await token(f, ed.privateKey, 'EdDSA', 'legacy-key');
  const result = await jwtVerify(signed, policy.keys, { algorithms: [...policy.algorithms], currentDate: new Date(f.clock.value.wallTimeMs) });
  assert.equal(legacyCalls, 1);
  f.clock.advance(6_000); f.publish(f.a, value => { value.peers[f.b.issuer]!.policy = 'pq_only'; });
  f.b.receiver.get(f.a.issuer)!.floor = structuredClone(f.a.floor);
  await assert.rejects(policy.assertCurrent(result.protectedHeader));
  const next = await f.b.runtime.verification(f.a.issuer, 'oidc-id-token');
  assert.deepEqual(next.algorithms, ['ML-DSA-65']);
  await assert.rejects(jwtVerify(signed, next.keys, { algorithms: [...next.algorithms] }));
  assert.equal(legacyCalls, 1);
});

test('concurrent two-key verification retains per-header binding, not one mutable last kid', async t => {
  const f = await runtimePair(); t.after(f.close);
  const second = await material();
  f.publish(f.a, value => value.keys.push({ publicKey: second.operationalPublic, state: 'active', purposes: ['oidc-id-token'] }));
  const policy = await f.b.runtime.verification(f.a.issuer, 'oidc-id-token', { legacyKeys: unusedLegacy });
  const signed = [await token(f), await token(f, second.operational.privateKey, 'ML-DSA-65', second.operationalPublic.kid)];
  const results = await Promise.all(signed.map(value => jwtVerify(value, policy.keys, { algorithms: [...policy.algorithms], currentDate: new Date(f.clock.value.wallTimeMs) })));
  await Promise.all(results.map(value => policy.assertCurrent(value.protectedHeader)));
  const evidence = await Promise.all(results.map(value => policy.metadataFor(value.protectedHeader)));
  assert.deepEqual(evidence.map(value => value.kid), [f.a.keys.operationalPublic.kid, second.operationalPublic.kid]);
  await assert.rejects(policy.assertCurrent({ alg: 'ML-DSA-65', kid: 'unresolved' }));
});

test('business policy rejects staged keys, directory role, wrong purpose and ML over v1', async t => {
  const f = await runtimePair(); t.after(f.close);
  const deniedPurpose = await f.b.runtime.verification(f.a.issuer, 'event-receipt', { legacyKeys: unusedLegacy });
  await assert.rejects(jwtVerify(await token(f), deniedPurpose.keys, { algorithms: [...deniedPurpose.algorithms] }));
  const v1 = await f.b.runtime.verification(f.a.issuer, 'event-envelope', { legacyKeys: unusedLegacy, channel: 'backchannel-v1' });
  await assert.rejects(jwtVerify(await token(f), v1.keys, { algorithms: [...v1.algorithms] }));
  const directory = await token(f, f.a.keys.directory.privateKey, 'ML-DSA-87', f.a.keys.directoryPublic.kid);
  await assert.rejects(jwtVerify(directory, v1.keys, { algorithms: [...v1.algorithms] }));
  f.clock.advance(6_000); f.publish(f.a, value => { value.keys[0]!.state = 'staged'; });
  f.b.receiver.get(f.a.issuer)!.floor = structuredClone(f.a.floor);
  const staged = await f.b.runtime.verification(f.a.issuer, 'oidc-id-token', { legacyKeys: unusedLegacy });
  await assert.rejects(jwtVerify(await token(f), staged.keys, { algorithms: [...staged.algorithms] }));
});

test('session policy reports the original directory lease through cache hits and failed refresh', async t => {
  const f = await runtimePair(); t.after(f.close);
  const read = () => f.b.runtime.sessionPolicy(f.a.issuer);
  const first = await read();
  assert.equal(first.metadata.directoryAgeMs, 0);
  assert.equal(first.metadata.leaseRemainingMs, 600_000);
  assert.ok(Object.isFrozen(first.metadata));
  f.clock.advance(15_000);
  const cached = await read();
  assert.equal(f.b.transports, 1);
  assert.equal(cached.metadata.directoryAgeMs, 15_000);
  assert.equal(cached.metadata.leaseRemainingMs, 585_000);

  f.b.transportOverride = async () => { throw Error('Synthetic offline issuer'); };
  f.clock.advance(575_000);
  const fallback = await read();
  assert.equal(f.b.transports, 2);
  assert.equal(fallback.metadata.revision, first.metadata.revision);
  assert.equal(fallback.metadata.directoryAgeMs, 590_000);
  assert.equal(fallback.metadata.leaseRemainingMs, 10_000);
  f.clock.advance(10_000);
  await assert.rejects(read());
  await assert.rejects(fallback.assertCurrent());

  // A fresh proof can renew the same revision. Time in transit is already spent.
  f.clock.advance(6_000);
  f.b.transportOverride = async (_url, init) => {
    const reply = await f.a.runtime.answerChallenge(JSON.parse(String(init.body)));
    f.clock.advance(750);
    return new Response(reply, { headers: { 'content-type': 'application/jose' } });
  };
  const renewed = await read();
  assert.equal(renewed.metadata.revision, first.metadata.revision);
  assert.equal(renewed.metadata.directoryAgeMs, 750);
  assert.equal(renewed.metadata.leaseRemainingMs, 599_250);
});

test('session policy separates explicit revocation from ordinary retiring/unpublished history', async t => {
  const f = await runtimePair(); t.after(f.close);
  const policy = await f.b.runtime.sessionPolicy(f.a.issuer);
  assert.equal(policy.issuer, f.a.issuer); assert.deepEqual(policy.revokedKids, []);
  f.clock.advance(6_000); f.publish(f.a, value => { value.keys[0]!.state = 'retiring'; });
  f.b.receiver.get(f.a.issuer)!.floor = structuredClone(f.a.floor);
  await policy.assertCurrent();
  const replacement = await material();
  f.clock.advance(6_000); f.publish(f.a, value => {
    value.keys = [{ publicKey: replacement.operationalPublic, state: 'active', purposes: ['key-readiness', 'oidc-id-token'] }];
    value.revokedKids = [f.a.keys.operationalPublic.kid];
  });
  f.b.receiver.get(f.a.issuer)!.floor = structuredClone(f.a.floor);
  await assert.rejects(policy.assertCurrent());
  assert.deepEqual((await f.b.runtime.sessionPolicy(f.a.issuer)).revokedKids, [f.a.keys.operationalPublic.kid]);
});

test('zero-key directory remains available while business signer, verifier and session admission fail closed', async t => {
  const f = await runtimePair(); t.after(f.close);
  f.publish(f.a, value => { value.revokedKids = [value.keys[0]!.publicKey.kid]; value.keys = []; });
  assert.deepEqual(await f.a.runtime.publicJwks(), { keys: [] });
  await assert.rejects(f.b.runtime.verification(f.a.issuer, 'oidc-id-token', { legacyKeys: unusedLegacy }));
  await assert.rejects(f.b.runtime.sessionPolicy(f.a.issuer));
  await assert.rejects(f.a.runtime.signer(f.b.issuer, 'oidc-id-token'));
});

test('runtime performs genuine stage/active readiness exchanges and returns only branded matching proofs', async t => {
  const f = await runtimePair(); t.after(f.close);
  f.publish(f.a, value => { value.keys[0]!.state = 'staged'; });
  const staged = await f.a.runtime.performReadiness(f.b.issuer, 'staged');
  requireVerifiedReadinessProof(staged);
  assert.equal(staged.binding.phase, 'staged'); assert.deepEqual(staged.responder, f.b.serving);
  assert.throws(() => requireVerifiedReadinessProof(structuredClone(staged)));
  f.clock.advance(6_000); f.publish(f.a, value => { value.keys[0]!.state = 'active'; });
  const active = await f.a.runtime.performReadiness(f.b.issuer, 'active');
  requireVerifiedReadinessProof(active);
  assert.equal(active.binding.phase, 'active'); assert.equal(active.binding.revision, f.a.snapshot.revision);
  assert.notEqual(active.binding.nonce, staged.binding.nonce);
});

test('readiness rejects unsigned 204/challenge/oversized replies and releases bounded streams', async t => {
  const f = await runtimePair(); t.after(f.close);
  for (const make of [() => new Response(null, { status: 204 }),
    () => new Response('<html>secret-error</html>', { status: 403, headers: { 'cf-mitigated': 'challenge' } }),
    () => new Response('x'.repeat(17_000), { status: 200, headers: { 'content-type': 'application/jose' } })]) {
    f.clock.advance(6_000); f.a.transportOverride = async () => make();
    await assert.rejects(f.a.runtime.performReadiness(f.b.issuer, 'active'));
  }
});

test('runtime public JWKS never includes staged/root/private fields and closed runtime does no new work', async t => {
  const f = await runtimePair(); t.after(f.close);
  const staged = await material();
  f.publish(f.a, value => value.keys.push({ publicKey: staged.operationalPublic, state: 'staged', purposes: ['key-readiness'] }));
  const publicSet = await f.a.runtime.publicJwks();
  assert.deepEqual(publicSet.keys.map(key => key.kid), [f.a.keys.operationalPublic.kid]);
  assert.deepEqual(Object.keys(publicSet.keys[0]!).sort(), ['alg', 'kid', 'kty', 'pub', 'use']);
  await f.a.runtime.close();
  await assert.rejects(f.a.runtime.publicJwks());
  await assert.rejects(f.a.runtime.signer(f.b.issuer, 'oidc-id-token'));
  assert.equal(f.a.disposeCalls, 1);
  await f.a.runtime.close(); assert.equal(f.a.disposeCalls, 1);
  const paths = runtimeStatePaths('/private-pq', f.a.issuer);
  assert.match(paths.receiver(f.b.issuer), /^\/private-pq\/receiver-[0-9a-f]{64}\.json$/);
});

test('runtime close aborts an outstanding readiness transport and never returns late ACK evidence', async t => {
  const f = await runtimePair(); t.after(f.close);
  let started!: () => void;
  const requestStarted = new Promise<void>(resolve => { started = resolve; });
  f.a.transportOverride = async (_url, init) => new Promise((_resolve, reject) => {
    const signal = init.signal!;
    signal.addEventListener('abort', () => reject(new Error('Fixture aborted')), { once: true });
    started();
  });
  const attempt = f.a.runtime.performReadiness(f.b.issuer, 'active');
  const rejected = assert.rejects(attempt);
  await requestStarted; await f.a.runtime.close(); await rejected;
  assert.equal(f.a.disposeCalls, 1);
});

test('two immediate publisher revisions do not impose the remote5s cooldown on in-process self trust', async t => {
  const f = await runtimePair(); t.after(f.close);
  await f.a.runtime.signer(f.b.issuer, 'oidc-id-token');
  for (let index = 0; index < 2; index++) {
    f.publish(f.a, () => {});
    const selected = await f.a.runtime.signer(f.b.issuer, 'oidc-id-token');
    assert.equal(selected.kind, 'pq'); assert.equal(selected.permission.revision, f.a.snapshot.revision);
  }
  assert.equal(f.a.transports, 0);
});

test('failed readiness post-sign guard cancels nonce and permits retry after5s rather than30s', async t => {
  const f = await runtimePair(); t.after(f.close); f.a.failReadinessPost = true;
  await assert.rejects(f.a.runtime.prepareReadiness(f.b.issuer, 'active'));
  f.a.failReadinessPost = false; f.clock.advance(5_001);
  const next = await f.a.runtime.prepareReadiness(f.b.issuer, 'active');
  assert.equal(next.phase, 'active');
});

test('switch readiness obtains a nonce-fresh peer directory even when the previous cache is younger than5s', async t => {
  const f = await runtimePair(); t.after(f.close);
  await f.a.runtime.sessionPolicy(f.b.issuer);
  const before = f.a.transports;
  const proof = await f.a.runtime.performReadiness(f.b.issuer, 'active', { freshDirectory: true });
  requireFreshVerifiedReadinessProof(proof);
  assert.equal(f.a.transports, before + 2, 'one live ACK and one new peer directory challenge');
});

test('own verification cannot use a cached key after private revocation with an unreconciled publisher floor', async t => {
  const f = await runtimePair(); t.after(f.close);
  const policy = await f.a.runtime.verification(f.a.issuer, 'oidc-id-token', { peer: f.b.issuer, legacyKeys: unusedLegacy });
  const signed = await token(f);
  const result = await jwtVerify(signed, policy.keys, { algorithms: [...policy.algorithms], currentDate: new Date(f.clock.value.wallTimeMs) });
  await policy.assertCurrent(result.protectedHeader);
  const retained = f.a.floor;
  f.publish(f.a, value => { value.revokedKids = [f.a.keys.operationalPublic.kid]; value.keys = []; });
  f.a.floor = retained; f.a.failPublicationRead = true;
  await assert.rejects(policy.assertCurrent(result.protectedHeader));
  await assert.rejects(policy.metadataFor(result.protectedHeader));
  await assert.rejects(jwtVerify(signed, policy.keys, { algorithms: [...policy.algorithms], currentDate: new Date(f.clock.value.wallTimeMs) }));
  await assert.rejects(f.a.runtime.verification(f.a.issuer, 'oidc-id-token', { peer: f.b.issuer, legacyKeys: unusedLegacy }));
});


test('all close callers wait for in-flight mutation settlement before sealing material is disposed',async t=>{
 let release!:()=>void;const gate=new Promise<void>(resolve=>release=resolve);let closes=0;
 const rotation={operatorRequired:()=>false,close:async()=>{closes++;await gate;}} as unknown as import('../../src/pqc/rotationDriver.js').RotationDriver;
 const f=await runtimePair(undefined,rotation);t.after(f.close);
 const first=f.a.runtime.close(),second=f.a.runtime.close();assert.equal(first,second);let settled=false;void second.then(()=>settled=true);
 await Promise.resolve();await Promise.resolve();assert.equal(f.a.disposeCalls,0);assert.equal(settled,false);assert.equal(closes,1);
 release();await Promise.all([first,second]);assert.equal(f.a.disposeCalls,1);assert.equal(settled,true);
});

test('registration requires a fresh reply from an active, fully capable PQ-only responder', async t => {
  for (const scenario of ['staged','legacy-compatible','missing-purpose','active']) {
    const f = await runtimePair();
    t.after(f.close);
    f.publish(f.b, snapshot => {
      if (scenario !== 'legacy-compatible') snapshot.peers[f.a.issuer]!.policy = 'pq_only';
      if (scenario === 'staged') snapshot.keys[0]!.state = 'staged';
      if (scenario !== 'missing-purpose') snapshot.keys[0]!.purposes.push('client-assertion');
    });
    const proof = await f.a.runtime.performReadiness(f.b.issuer,'active',{freshDirectory:true});
    const result = f.a.runtime.assertPeerActivation(f.b.issuer,proof,['client-assertion']);
    if (scenario === 'active') await result;
    else await assert.rejects(result);
  }
});


test('committed suspension and failed-registration holds survive a concurrent management operation',async t=>{
  const holds:Array<[string,string|null]>=[];
  const {promise:blocked,resolve:release}=Promise.withResolvers<void>();
  class BusyRuntime extends PqRuntime {
    constructor(ports:RuntimePorts){
      super({...ports,links:{forget:async()=>{},managed:{
        has:()=>true,read:()=>({value:{}}),resume:async()=>blocked,
        hold:async(id:string,actor:string|null)=>{holds.push([id,actor]);}
      },close:async()=>{}} as unknown as RuntimePorts['links']});
    }
  }
  const f=await runtimePair(BusyRuntime);
  t.after(f.close);
  const active=f.a.runtime.resumePeer('other',async()=>{});
  try {
    await f.a.runtime.suspendPeer('board','admin');
    await f.a.runtime.holdPeer('orphan');
    assert.deepEqual(holds,[['board','admin'],['orphan',null]]);
  }finally{release();await active;}
});

test('old staged rotation rejects static suspension before writing the overlay, and Account stays protected',async t=>{
  let writes=0;
  class InFlight extends PqRuntime {
    constructor(ports:RuntimePorts){
      super({...ports,rotation:{status:async()=>({phase:'staged'}),close:async()=>{},operatorRequired:()=>false} as unknown as RuntimePorts['rotation'],
        links:{managed:{has:()=>false,suspendStatic:async()=>{writes++;}},close:async()=>{}} as unknown as RuntimePorts['links']});
    }
  }
  const f=await runtimePair(InFlight);t.after(f.close);
  await assert.rejects(f.a.runtime.suspendPeer(f.b.issuer,'admin'),{code:'publisher_legacy_transition'});
  await assert.rejects(f.a.runtime.suspendPeer('account','admin'),{code:'system_client'});
  await assert.rejects(f.a.runtime.withDisableGuard('account',async()=>{writes++;}),{code:'system_client'});
  await assert.rejects(f.a.runtime.replacePeerRoot({...f.a.runtime.peerPin(f.b.issuer),issuer:'account'},'test','admin',async()=>{writes++;}),{code:'system_client'});
  assert.equal(writes,0);
});
