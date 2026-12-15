import { bootstrapFingerprint } from '../pqc/bootstrap.js';
import { canonicalDigest } from '../pqc/canonical.js';
import { configuredTrustPaths, loadRuntimeTrustConfig, type RuntimeTrustConfig } from '../pqc/runtimeConfig.js';
import type pg from 'pg';
import { directoryAdmission } from '../clientTrust.js';
import type { PqRuntime } from '../pqc/runtime.js';

export interface PqInstall {
  accountOrigin: string;
  binding: string;
  verify: () => Promise<void>;
}

export function freshInstallRequested(env: NodeJS.ProcessEnv): boolean {
  if (env.PQC_FRESH_INSTALL === undefined) return false;
  if (env.PQC_FRESH_INSTALL !== '1' || env.PQC_REQUIRED !== '1' || env.NODE_TLS_REJECT_UNAUTHORIZED === '0')
    throw Error('pq_install_configuration_invalid');
  return true;
}

// Pin this pair only. Additional RPs, signing-key rotations and later maintenance
// operations do not alter the identity that the first administrator confirmed.
export function ssoBinding(pins: RuntimeTrustConfig, issuer: string, accountOrigin: string): string {
  const peer = pins.peers.find(row => row.issuer === 'account');
  if (pins.issuer !== issuer || pins.privateSealing !== 'aes-256-gcm' || !peer || peer.origin !== accountOrigin)
    throw Error('pq_install_binding_invalid');
  return canonicalDigest({domain:'sso-directory-install/v1', storeId:pins.storeId, issuer,
    root:bootstrapFingerprint(pins.ownAnchor), accountOrigin, accountRoot:bootstrapFingerprint(peer.anchor)});
}

export function localSsoBinding(env:NodeJS.ProcessEnv): string {
  const paths = configuredTrustPaths(env);
  if (env.PQC_REQUIRED !== '1' || !paths || !env.ISSUER || !env.ACCOUNT_PORTAL_URL ||
      (env.ACCOUNT_CLIENT_ID ?? 'account') !== 'account') throw Error('pq_install_binding_required');
  return ssoBinding(loadRuntimeTrustConfig(paths.file), env.ISSUER, env.ACCOUNT_PORTAL_URL);
}

type BootAccount = Pick<Awaited<ReturnType<PqRuntime['peerStatus']>>, 'issuer' | 'ready' | 'state' |
  'rolloutState' | 'staticPin' | 'trustGeneration' | 'inbound' | 'outbound' | 'receivedRevision' | 'pendingFloor'>;

/** Only for an existing installation after checking the original Account
 * binding. A rollover with a paused Account must be able to start the listener
 * and retry scheduler. A verified publisher CAS can also survive a crash
 * before its corresponding floor advance. Neither case authorizes signatures
 * or the first-run setup wizard. */
export function canResumeBoundAccount(peer: BootAccount): boolean {
  if (peer.ready) return true;
  const recoverable = peer.rolloutState === 'paused' ||
    (peer.pendingFloor && (peer.rolloutState === 'current' || peer.rolloutState === 'waiting'));
  return recoverable && peer.issuer === 'account' && peer.staticPin && peer.trustGeneration === '1' &&
    peer.state === 'active' && peer.receivedRevision !== '0' &&
    peer.inbound === 'pq_only' && peer.outbound === 'pq_only';
}

/** The setup token alone must never be enough to re-open an installation.
 * Repeat this check under a transaction lock before committing the first admin. */
export async function requireEmptyInstallation(db: Pick<pg.PoolClient, 'query'>): Promise<void> {
  const {rows} = await db.query(`SELECT
    NOT EXISTS (SELECT 1 FROM identities)
    AND NOT EXISTS (SELECT 1 FROM oauth_clients)
    AND NOT EXISTS (SELECT 1 FROM signing_keys)
    AND NOT EXISTS (SELECT 1 FROM settings WHERE key IN ('pq_only_install','pq_install_binding','setup_complete'))
    AS empty`);
  if (rows[0]?.empty !== true) throw Error('pq_install_not_empty');
}

export function createPqInstall(runtime: Pick<PqRuntime, 'peerOrigin' | 'sessionPolicy'> & Parameters<typeof directoryAdmission>[0],
  allowed: () => Promise<boolean>, binding: string): PqInstall {
  const accountOrigin = runtime.peerOrigin('account');
  return {
    accountOrigin, binding,
    async verify() {
      if (!await allowed()) throw Error('pq_install_unavailable');
      // Run only on authenticated Finish, after both challenge listeners are up.
      // A local status report alone cannot prove control of the other signing key.
      if (await directoryAdmission(runtime, 'account', new URL(accountOrigin).host, true))
        throw Error('pq_install_trust_incomplete');
      const session = await runtime.sessionPolicy('account');
      if (session.metadata.policy !== 'pq_only') throw Error('pq_install_trust_incomplete');
      await session.assertCurrent();
      if (!await allowed()) throw Error('pq_install_unavailable');
    },
  };
}
