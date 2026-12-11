import { jwtVerify, type JWTVerifyGetKey, type JWTVerifyOptions, type SignJWT } from 'jose';
import {requireVerifiedJwtArtifact,type RuntimeVerificationPolicy,type ArtifactVerifyOptions,type ArtifactClaimsCheck} from './pqc/runtime.js';

export type ApplicationAlgorithm = 'EdDSA' | 'ML-DSA-65';
export interface SelectedSigner {
  algorithm: ApplicationAlgorithm;
  kid: string;
  key: Parameters<SignJWT['sign']>[0];
  assertCurrent(): void | Promise<void>;
}
export interface VerificationPolicy {
  algorithms: readonly ApplicationAlgorithm[];
  keys: JWTVerifyGetKey;
  assertCurrent(header: { alg?: string; kid?: string }): void | Promise<void>;
  verifyArtifact?: RuntimeVerificationPolicy['verifyArtifact'];
}
export function assertAlgorithm(value: unknown): ApplicationAlgorithm {
  if (value !== 'EdDSA' && value !== 'ML-DSA-65') throw new Error('invalid_signature_policy');
  return value;
}
export function checkVerificationPolicy(value: VerificationPolicy): VerificationPolicy {
  if (!value || typeof value.keys !== 'function' || typeof value.assertCurrent !== 'function'
    || !Array.isArray(value.algorithms) || !value.algorithms.length || value.algorithms.length > 2
    || new Set(value.algorithms).size !== value.algorithms.length) throw new Error('invalid_signature_policy');
  if(value.verifyArtifact!==undefined&&typeof value.verifyArtifact!=='function')throw new Error('invalid_signature_policy');
  return { keys: value.keys, algorithms: value.algorithms.map(assertAlgorithm), assertCurrent: value.assertCurrent,
    ...(value.verifyArtifact?{verifyArtifact:value.verifyArtifact}:{}) };
}
export async function signSelected(token: SignJWT, signer: SelectedSigner): Promise<string> {
  if (!signer || !signer.kid || typeof signer.assertCurrent !== 'function') throw new Error('invalid_signature_policy');
  assertAlgorithm(signer.algorithm);
  const result = await token.sign(signer.key);
  await signer.assertCurrent();
  return result;
}
export async function verifySelected(token: string, supplied: VerificationPolicy, options: JWTVerifyOptions, validateClaims: ArtifactClaimsCheck) {
  const policy = checkVerificationPolicy(supplied);
  if(policy.verifyArtifact){
    const result=await policy.verifyArtifact(token,options as ArtifactVerifyOptions,validateClaims);
    requireVerifiedJwtArtifact(result);
    return result;
  }
  const result = await jwtVerify(token, policy.keys, { ...options, algorithms: [...policy.algorithms] });
  await validateClaims(result.payload,result.protectedHeader);
  await policy.assertCurrent(result.protectedHeader);
  await validateClaims(result.payload,result.protectedHeader);
  return result;
}
/** A named adapter for the explicitly selected legacy deployment profile.
 * Generic crypto helpers never invent a policy when it was omitted.
 */
export function legacyVerificationPolicy(keys: JWTVerifyGetKey): VerificationPolicy {
  return { keys, algorithms: ['EdDSA'], assertCurrent: () => {} };
}
