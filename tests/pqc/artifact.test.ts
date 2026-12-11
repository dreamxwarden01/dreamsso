import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { SignJWT } from 'jose';
import { requireVerifiedJwtArtifact } from '../../src/pqc/runtime.js';
import { runtimePair } from './runtime-fixtures.js';

const legacy = async () => { throw Error('Unexpected legacy lookup'); };
test('artifact branding follows actual signature, nonce/profile checks and exact current policy, never key resolution alone', async t => {
  const f = await runtimePair(); t.after(f.close);
  const now = Math.floor(f.clock.value.wallTimeMs / 1000);
  const token = await new SignJWT({ nonce: 'expected' }).setProtectedHeader({ alg: 'ML-DSA-65', kid: f.a.keys.operationalPublic.kid, typ: 'JWT' })
    .setIssuer(f.a.issuer).setAudience(f.b.issuer).setIssuedAt(now).setExpirationTime(now + 60).sign(f.a.keys.operational.privateKey);
  const policy = await f.b.runtime.verification(f.a.issuer, 'oidc-id-token', { legacyKeys: legacy });
  const options = { typ: 'JWT', audience: f.b.issuer, currentDate: new Date(f.clock.value.wallTimeMs) };
  const parts = token.split('.'); const signature = Buffer.from(parts[2]!, 'base64url'); signature[0] = signature[0]! ^ 1;
  const invalid = [parts[0], parts[1], signature.toString('base64url')].join('.');
  await assert.rejects(policy.verifyArtifact(invalid, options, () => {}));
  // The compatibility primitives expose only permission metadata even if JOSE
  // resolved a key before rejecting its signature. It cannot become evidence.
  const header = { alg: 'ML-DSA-65', kid: f.a.keys.operationalPublic.kid };
  await policy.assertCurrent(header);
  const policyOnly = await policy.metadataFor(header);
  assert.throws(() => requireVerifiedJwtArtifact(policyOnly as any));
  await assert.rejects(policy.verifyArtifact(token, options, () => { throw Error('nonce mismatch'); }));
  let checks = 0;
  const proof = await policy.verifyArtifact(token, options, payload => {
    checks++; assert.equal(payload.nonce, 'expected'); assert.equal(Object.isFrozen(payload), true);
  });
  requireVerifiedJwtArtifact(proof);
  assert.equal(checks, 2); assert.equal(proof.tokenDigest, createHash('sha256').update(token).digest('hex'));
  assert.equal(proof.metadata.purpose, 'oidc-id-token'); assert.equal(Object.isFrozen(proof.metadata), true);
  assert.throws(() => requireVerifiedJwtArtifact(structuredClone(proof)));
});
test('directory/readiness JWTs cannot become business evidence even with the same operational key', async t => {
  const f = await runtimePair(); t.after(f.close);
  const pending = await f.a.runtime.prepareReadiness(f.b.issuer, 'active');
  const policy = await f.b.runtime.verification(f.a.issuer, 'oidc-id-token', { legacyKeys: legacy });
  for (const typ of ['pq-key-readiness-request-v1+jwt', 'pq-key-readiness-reply-v1+jwt', 'pq-directory-v1+jwt']) {
    await assert.rejects(policy.verifyArtifact(pending.requestToken, { audience: f.b.issuer, typ }, () => {}));
  }
  await assert.rejects(policy.verifyArtifact(pending.requestToken, { audience: f.b.issuer, typ: 'JWT' }, () => {}));
});

test('artifact callback/currentness failure and explicit type profile cannot be bypassed by late metadata reads', async t => {
  const f = await runtimePair(); t.after(f.close);
  const now = Math.floor(f.clock.value.wallTimeMs / 1000);
  const token = await new SignJWT({ nonce: 'expected' }).setProtectedHeader({ alg: 'ML-DSA-65', kid: f.a.keys.operationalPublic.kid, typ: 'JWT' })
    .setIssuer(f.a.issuer).setAudience(f.b.issuer).setIssuedAt(now).setExpirationTime(now + 60).sign(f.a.keys.operational.privateKey);
  let first = true;
  await assert.rejects(f.b.runtime.verifyArtifact(f.a.issuer, 'oidc-id-token', token,
    { audience: f.b.issuer, typ: 'JWT', currentDate: new Date(f.clock.value.wallTimeMs) }, () => {
      if (first) { first = false; f.clock.advance(6_000); f.publish(f.a, snapshot => {
        snapshot.revokedKids = [f.a.keys.operationalPublic.kid]; snapshot.keys = [];
      }); f.b.receiver.get(f.a.issuer)!.floor = structuredClone(f.a.floor); }
    }, { legacyKeys: legacy }));
});

test('final metadata await cannot carry an expired artifact across the final synchronous claims gate', async t => {
  const f = await runtimePair(); t.after(f.close);
  const now = Math.floor(f.clock.value.wallTimeMs / 1000);
  const token = await new SignJWT({ nonce: 'expected' }).setProtectedHeader({ alg: 'ML-DSA-65', kid: f.a.keys.operationalPublic.kid, typ: 'JWT' })
    .setIssuer(f.a.issuer).setAudience(f.b.issuer).setIssuedAt(now).setExpirationTime(now + 1).sign(f.a.keys.operational.privateKey);
  const policy = await f.b.runtime.verification(f.a.issuer, 'oidc-id-token', { legacyKeys: legacy });
  let validated = false, readsAfterValidation = 0;
  f.b.beforeFloorRead = async () => {
    if (validated && ++readsAfterValidation === 3) { await Promise.resolve(); f.clock.advance(2_000); }
  };
  await assert.rejects(policy.verifyArtifact(token, { typ: 'JWT', audience: f.b.issuer }, payload => {
    assert.equal(payload.nonce, 'expected'); validated = true;
  }), (error: any) => error.code === 'artifact_expired');
  assert.ok(readsAfterValidation >= 3);
});

test('artifact verification rejects async claims callbacks instead of leaving an unchecked final await', async t => {
  const f = await runtimePair(); t.after(f.close);
  const now = Math.floor(f.clock.value.wallTimeMs / 1000);
  const token = await new SignJWT({}).setProtectedHeader({ alg: 'ML-DSA-65', kid: f.a.keys.operationalPublic.kid, typ: 'JWT' })
    .setIssuer(f.a.issuer).setAudience(f.b.issuer).setIssuedAt(now).setExpirationTime(now + 60).sign(f.a.keys.operational.privateKey);
  const policy = await f.b.runtime.verification(f.a.issuer, 'oidc-id-token', { legacyKeys: legacy });
  await assert.rejects(policy.verifyArtifact(token, { typ: 'JWT', audience: f.b.issuer }, async () => {}),
    (error: any) => error.code === 'artifact_claims_must_be_synchronous');
});
