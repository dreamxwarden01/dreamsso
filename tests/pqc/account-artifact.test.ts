import test from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { SignJWT } from 'jose';
import { PqRuntime as AccountRuntime } from '../../account/server/src/pqc/runtime.js';
import { createAccountOidcCrypto } from '../../account/server/src/oidc-crypto.js';
import { verificationPolicy } from '../../account/server/src/signature-policy.js';
import { runtimePair } from './runtime-fixtures.js';

test('Account ID provenance uses the installed runtime artifact verifier after actual nonce/profile validation', async t => {
  const f = await runtimePair(AccountRuntime as any); t.after(f.close); f.clock.value.wallTimeMs = Date.now();
  const policy = await f.b.runtime.verification(f.a.issuer, 'oidc-id-token', { legacyKeys: async () => { throw Error('Legacy must not run'); } });
  assert.throws(()=>verificationPolicy({...policy,artifactRequired:true,verifyArtifact:undefined}));
  let artifactCalls = 0, fake = false;
  const client = createAccountOidcCrypto({ context: () => ({ issuer: f.a.issuer, clientId: f.b.issuer }),
    selectSigner: async () => { throw Error('No signing in fixture'); }, verification: () => ({ ...policy,
      verifyArtifact: async (...args) => {
        artifactCalls++; const artifact = await policy.verifyArtifact(...args);
        return fake ? structuredClone(artifact) : artifact;
      } }) });
  const now = Math.floor(Date.now() / 1000);
  const token = await new SignJWT({ nonce: 'bound', azp: f.b.issuer, sid: randomUUID() }).setSubject(randomUUID())
    .setProtectedHeader({ alg: 'ML-DSA-65', kid: f.a.keys.operationalPublic.kid, typ: 'JWT' })
    .setIssuer(f.a.issuer).setAudience(f.b.issuer).setIssuedAt(now).setExpirationTime(now + 60).sign(f.a.keys.operational.privateKey);
  const result = await client.verifyIdTokenWithEvidence(token, 'bound');
  assert.equal(artifactCalls, 1); assert.equal(result.evidence?.algorithm, 'ML-DSA-65');
  assert.equal(result.evidence?.kid, f.a.keys.operationalPublic.kid); assert.equal(result.evidence?.issuer, f.a.issuer);
  await assert.rejects(client.verifyIdTokenWithEvidence(token, 'wrong'));
  fake = true; await assert.rejects(client.verifyIdTokenWithEvidence(token, 'bound'));
  assert.equal(artifactCalls, 3, 'failed installed verifier never falls back to direct JOSE');
});

test('Account refuses a genuine runtime artifact for a different token, peer or signing purpose',async t=>{
 const f=await runtimePair(AccountRuntime as any);t.after(f.close);f.clock.value.wallTimeMs=Date.now();
 const {verifiedArtifactEvidence}=await import('../../account/server/src/signature-policy.js');
 const legacyKeys=async()=>{throw Error('Legacy must not run');};
 const policy=await f.b.runtime.verification(f.a.issuer,'oidc-id-token',{legacyKeys});
 const now=Math.floor(Date.now()/1000),claims={nonce:'bound',azp:f.b.issuer,sid:randomUUID()};
 const sign=(typ:string,jti:string)=>new SignJWT(claims).setSubject(randomUUID()).setJti(jti).setProtectedHeader({alg:'ML-DSA-65',kid:f.a.keys.operationalPublic.kid,typ})
  .setIssuer(f.a.issuer).setAudience(f.b.issuer).setIssuedAt(now).setExpirationTime(now+60).sign(f.a.keys.operational.privateKey);
 const token=await sign('JWT','first'),different=await sign('JWT','second');
 const artifact=await policy.verifyArtifact(token,{audience:f.b.issuer,typ:'JWT'},()=>{});
 assert.equal(verifiedArtifactEvidence(artifact,f.a.issuer,f.b.issuer).kid,f.a.keys.operationalPublic.kid);
 assert.throws(()=>verifiedArtifactEvidence(artifact,f.a.issuer,'different-client'),/invalid_verified_provenance/);
 const replaced=verificationPolicy({...policy,verifyArtifact:async()=>artifact});
 await assert.rejects(replaced.verifyArtifact!(different,{audience:f.b.issuer,typ:'JWT'},()=>{}),/invalid_verified_provenance/);
 assert.equal(await replaced.verifyArtifact!(token,{audience:f.b.issuer,typ:'JWT'},()=>{}),artifact);
 const events=await f.b.runtime.verification(f.a.issuer,'event-envelope',{legacyKeys}),eventToken=await sign('events-v2+jwt','event');
 const eventArtifact=await events.verifyArtifact(eventToken,{audience:f.b.issuer,typ:'events-v2+jwt'},()=>{});
 assert.throws(()=>verifiedArtifactEvidence(eventArtifact,f.a.issuer,f.b.issuer),/invalid_verified_provenance/);
});
