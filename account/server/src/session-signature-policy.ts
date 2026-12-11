export interface SessionSignatureEvidence {
  algorithm: 'EdDSA' | 'ML-DSA-65';
  kid: string;
  issuer: string;
  revision: string;
  policy: 'legacy' | 'both' | 'pq_only';
}
export interface SessionSignaturePolicy {
  issuer: string;
  algorithms: readonly ('EdDSA' | 'ML-DSA-65')[];
  revokedKids: readonly string[];
  assertCurrent(): void | Promise<void>;
}
export type SessionSignatureProvider = () => SessionSignaturePolicy | Promise<SessionSignaturePolicy>;
const bad = (): never => { throw new Error('session_signature_policy_unavailable'); };

export function sessionSignatureEvidence(value: unknown): SessionSignatureEvidence | null {
  if (value === undefined || value === null) return null;
  if (!value || typeof value !== 'object' || Array.isArray(value)) return bad();
  const v = value as Record<string, unknown>;
  if (Object.keys(v).sort().join(',') !== 'algorithm,issuer,kid,policy,revision'
    || !['EdDSA', 'ML-DSA-65'].includes(String(v.algorithm)) || typeof v.kid !== 'string'
    || !/^[A-Za-z0-9_.:-]{1,200}$/.test(v.kid) || typeof v.issuer !== 'string' || !v.issuer || v.issuer.length > 500
    || typeof v.revision !== 'string' || !/^[1-9][0-9]{0,18}$/.test(v.revision) || BigInt(v.revision) > 9223372036854775807n
    || !['legacy', 'both', 'pq_only'].includes(String(v.policy))
    || v.algorithm === 'EdDSA' && v.policy === 'pq_only' || v.algorithm === 'ML-DSA-65' && v.policy === 'legacy') return bad();
  return { algorithm: v.algorithm as SessionSignatureEvidence['algorithm'], kid: v.kid, issuer: v.issuer,
    revision: v.revision, policy: v.policy as SessionSignatureEvidence['policy'] };
}

/** Stored evidence comes only from a completed ID-token verification. This gate
 * never upgrades an old record from a renewed access token or current config.
 */
export function createSessionSignatureGate(provider: SessionSignatureProvider) {
  if (typeof provider !== 'function') return bad();
  return async (input: unknown): Promise<'allow' | 'fresh-login'> => {
    const policy = await provider();
    if (!policy || typeof policy.issuer !== 'string' || !policy.issuer || typeof policy.assertCurrent !== 'function'
      || !Array.isArray(policy.algorithms) || !policy.algorithms.length || policy.algorithms.length > 2
      || new Set(policy.algorithms).size !== policy.algorithms.length || policy.algorithms.some(a => a !== 'EdDSA' && a !== 'ML-DSA-65')
      || !Array.isArray(policy.revokedKids) || policy.revokedKids.length > 32 || policy.revokedKids.some(k => typeof k !== 'string' || !k)) return bad();
    const evidence = sessionSignatureEvidence(input);
    const allowed = evidence === null ? policy.algorithms.includes('EdDSA')
      : evidence.issuer === policy.issuer && policy.algorithms.includes(evidence.algorithm) && !policy.revokedKids.includes(evidence.kid);
    await policy.assertCurrent();
    return allowed ? 'allow' : 'fresh-login';
  };
}
