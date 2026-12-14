import fs from 'node:fs';
import path from 'node:path';
import { bootstrapFingerprint } from '../pqc/bootstrap.js';
import { canonicalDigest } from '../pqc/canonical.js';
import { configuredTrustPaths, loadRuntimeTrustConfig, type RuntimeTrustConfig } from '../pqc/runtimeConfig.js';
import { readStateFile } from '../pqc/stateFile.js';

interface Identity {
  pqFreshInstall?: boolean;
  issuer: string;
  clientId: string;
  publicUrl: string;
  redirectUri: string;
  backchannelProtocol: 1 | 2;
}

export function sealFile(env: NodeJS.ProcessEnv): string {
  const transport = env.MTLS_STATE_FILE ?? path.resolve(process.cwd(), '.mtls.json');
  return path.join(path.dirname(path.resolve(transport)), 'account-directory.binding');
}

/** Keep the local store and both directory identities stable across rotations.
 * An outbound certificate or a new operational kid must not change this digest. */
export function accountBinding(id: Identity, pins: RuntimeTrustConfig): string {
  const peer = pins.peers[0];
  if (id.clientId !== 'account' || pins.issuer !== id.clientId || pins.privateSealing !== 'os-protected'
      || id.backchannelProtocol !== 2 || id.redirectUri !== id.publicUrl + '/auth/callback'
      || new URL(id.publicUrl).origin !== id.publicUrl || !id.publicUrl.startsWith('https://')
      || pins.peers.length !== 1 || peer?.issuer !== id.issuer || peer.origin !== id.issuer)
    throw Error('pq_install_binding_invalid');
  return canonicalDigest({domain:'account-directory-install/v1', storeId:pins.storeId, issuer:pins.issuer,
    origin:id.publicUrl, root:bootstrapFingerprint(pins.ownAnchor), sso:peer.origin, ssoRoot:bootstrapFingerprint(peer.anchor)});
}

export function checkAccountBinding(id: Identity, env: NodeJS.ProcessEnv): void {
  // A retained seal must close the legacy installer even if both PQ flags were lost.
  const file = sealFile(env);
  if (!fs.lstatSync(file, {throwIfNoEntry:false}) && !id.pqFreshInstall) return;
  if (env.PQC_REQUIRED !== '1' || !id.pqFreshInstall ||
      (env.MTLS_STATE_FILE !== undefined && !path.isAbsolute(env.MTLS_STATE_FILE)))
    throw Error('pq_install_binding_required');
  const paths = configuredTrustPaths(env);
  if (!paths) throw Error('pq_install_binding_required');
  const expected = accountBinding(id,loadRuntimeTrustConfig(paths.file));
  const record = readStateFile(file);
  try {
    if (!record.bytes.equals(Buffer.from(expected))) throw Error('pq_install_binding_mismatch');
  } finally { record.bytes.fill(0); }
}
