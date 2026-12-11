import {config} from './config.js';
import {createSessionSignatureGate,type SessionSignatureProvider} from './session-signature-policy.js';
const legacyPolicy: SessionSignatureProvider = () => ({ issuer: config.issuer,
  algorithms: ['EdDSA'], revokedKids: [], assertCurrent: () => {} });
let provider: SessionSignatureProvider = legacyPolicy, consumed = false, installed = false;
export function installSessionSignaturePolicy(value: SessionSignatureProvider): void {
  if (consumed || installed || typeof value !== 'function') throw new Error('session_signature_policy_unavailable');
  provider = value; installed = true;
}
export async function checkSessionSignature(evidence: unknown): Promise<'allow' | 'fresh-login'> {
  consumed = true;
  return createSessionSignatureGate(provider)(evidence);
}
