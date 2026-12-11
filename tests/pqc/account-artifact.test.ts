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
