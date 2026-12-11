import type pg from 'pg';
import { createLocalJWKSet } from 'jose';
import { getSigningKey, getJwks } from './keys.js';
import { clientKeySet, type ClientKeyRegistration, type ClientKeyContext } from './clientKeys.js';
import type { SignaturePurpose } from './pqc/types.js';
import { legacyVerificationPolicy, type SelectedSigner, type VerificationPolicy } from './signaturePolicy.js';

export interface ApplicationTrust {
  signer(peer: string, purpose: SignaturePurpose): Promise<SelectedSigner>;
  clientVerification(client: ClientKeyRegistration, purpose: SignaturePurpose, context: ClientKeyContext): Promise<VerificationPolicy | null>;
  ownVerification(peer: string, purpose: SignaturePurpose, db?: pg.PoolClient): Promise<VerificationPolicy>;
}

const legacy: ApplicationTrust = {
  async signer() {
    const value = await getSigningKey();
    return { algorithm: 'EdDSA', kid: value.kid, key: value.privateKey, assertCurrent: () => {} };
  },
  async clientVerification(client, _purpose, context) {
    const keys = clientKeySet(client, context);
    return keys ? legacyVerificationPolicy(keys) : null;
  },
  async ownVerification(_peer, _purpose, db) { return legacyVerificationPolicy(createLocalJWKSet(await getJwks(db))); },
};

// The composition root installs the configured trust service before listening.
// The legacy profile is explicit and isolated; PQ adapters must never delegate
// to it after their persisted floor requires PQ verification.
let configured: ApplicationTrust = legacy;
export function installApplicationTrust(value: ApplicationTrust): void {
  if (!value || typeof value.signer !== 'function' || typeof value.clientVerification !== 'function' || typeof value.ownVerification !== 'function')
    throw new Error('invalid_application_trust');
  configured = value;
}
export const applicationTrust = (): ApplicationTrust => configured;
