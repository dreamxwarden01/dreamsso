import type { IncomingMessage, ServerResponse } from 'node:http';
import { createLocalJWKSet } from 'jose';
import { pool } from './db.js';
import { config } from './config.js';
import { getExistingSigningKey, getJwks } from './keys.js';
import { clientKeySet } from './clientKeys.js';
import { createDirectoryTransport } from './directoryTransport.js';
import { outboundIdentity } from './mtls.js';
import { backchannelProtocol, bindDirectoryPolicy } from './backchannel/protocolPolicy.js';
import { s2sFetch } from './s2sFetch.js';
import { installApplicationTrust } from './applicationTrust.js';
import { canonicalDigest } from './pqc/canonical.js';
import { configuredTrustPaths, loadRuntimeTrustConfig } from './pqc/runtimeConfig.js';
import { openPqRuntime, type PqRuntime } from './pqc/runtime.js';
import { createDirectoryHttpHandler } from './pqc/http.js';
import { createRotationScheduler } from './pqc/rotationScheduler.js';
import { createActivationScheduler } from './pqc/activationScheduler.js';
import { killStateWriters, stopStateWriters } from './pqc/stateFile.js';
import type { SignatureContext, SignaturePurpose } from './pqc/types.js';

let runtime: PqRuntime | null = null;
let bootPinsDigest: string | null = null;
let handler: ReturnType<typeof createDirectoryHttpHandler> | null = null;
let initialized = false;
let rotationScheduler: ReturnType<typeof createRotationScheduler> | null = null;
let activation: ReturnType<typeof createActivationScheduler> | undefined;
export function activationGate() { return activation; }
export function schedulePeerActivation(id: string, newRegistration = false): void { activation?.request(id, newRegistration); }
export function currentPqRuntime(): PqRuntime | null { return runtime; }
export function pqConfigurationDeclared(): boolean { return configuredTrustPaths() !== null; }

const channelForPurpose = (purpose: SignaturePurpose): SignatureContext['channel'] => {
  if (purpose === 'key-readiness') return 'readiness';
  if (['event-envelope', 'event-receipt', 'access-state-query', 'access-state-reply'].includes(purpose)) return 'backchannel-v2';
  return 'oidc';
};

/** Required PQ configuration is checked before first-run setup can mint a new
 * legacy identity. Initialization uses local state only; peer HTTP is lazy.
 */
export async function initializePqTrust(wakeEvents: () => void = () => {}): Promise<void> {
  if (initialized) throw new Error('pqc_already_initialized');
  initialized = true;
  const paths = configuredTrustPaths();
  if (!paths) return;
  const pins = loadRuntimeTrustConfig(paths.file);
  if (pins.issuer !== config.issuer || pins.privateSealing !== 'aes-256-gcm'
    || pins.peers.some(peer => backchannelProtocol(peer.issuer) !== 2)
    || !/^[a-f0-9]{64}$/i.test(config.keyEncryptionKey)) throw new Error('pqc_configuration_unavailable');
  const key = Buffer.from(config.keyEncryptionKey, 'hex');
  try {
    runtime = await openPqRuntime({ serviceProfile:'sso', paths, expectedIssuer: config.issuer, origin: new URL(config.issuer).origin,
      build: process.env.PQC_BUILD_ID ?? '', privateSealing: { mode: 'aes-256-gcm', key },
      onPeerActivated: id => activation?.activated(id),
      // A pin and a client live in separate stores. An orphan after a failed
      // SQL commit must not be activated by a request or by a background job.
      async authorizeManagedBusiness(id,origin) {
        const {rows:[client]}=await pool.query(
          'SELECT redirect_uris, events_uri FROM oauth_clients WHERE client_id=$1 AND disabled_at IS NULL AND NOT is_system',[id]);
        if(!client?.redirect_uris?.length ||
          !client.redirect_uris.every((uri:string)=>new URL(uri).origin===origin) ||
          (client.events_uri && new URL(client.events_uri).origin!==origin))
          throw Error('managed_client_inactive');
      },
      registration:origin=>createDirectoryTransport(origin,outboundIdentity), transport: s2sFetch, channelForPurpose });
  } finally { key.fill(0); }
  bootPinsDigest = canonicalDigest(pins);
  const selected = runtime;
  bindDirectoryPolicy(id=>selected.isManagedPeer(id),()=>selected.peerIds().filter(id=>selected.isManagedPeer(id)&&selected.hasPeer(id)));
  installApplicationTrust({
    async signer(peer, purpose) {
      const choice = await selected.signer(peer, purpose);
      if (choice.kind === 'pq') return choice;
      // This branch requires the pinned publisher policy to explicitly permit
      // Ed; a missing or unusable PQ store never selects this fallback.
      const legacy = await getExistingSigningKey();
      await choice.assertCurrent();
      return { algorithm: 'EdDSA', kid: legacy.kid, key: legacy.privateKey, assertCurrent: choice.assertCurrent };
    },
    async clientVerification(client, purpose, context) {
      return selected.verification(client.client_id, purpose, { channel: channelForPurpose(purpose),
        legacyKeys: async (header, flattened) => {
          const keys = clientKeySet(client, context);
          if (!keys) throw new Error('legacy_key_unavailable');
          return keys(header, flattened);
        } });
    },
    async ownVerification(peer, purpose, db) {
      return selected.verification(config.issuer, purpose, { peer, channel: channelForPurpose(purpose),
        legacyKeys: async (header, flattened) => createLocalJWKSet(await getJwks(db))(header, flattened) });
    },
  });
  handler = createDirectoryHttpHandler({ runtime: selected });
  rotationScheduler = createRotationScheduler(selected);
  activation = createActivationScheduler(selected, wakeEvents);
}

/** Recheck the mounted roster and all persisted floors before releasing a held process. */
export async function confirmDirectoryAdmission(): Promise<void> {
  if (!runtime) return;
  const paths = configuredTrustPaths();
  if (!paths || canonicalDigest(loadRuntimeTrustConfig(paths.file)) !== bootPinsDigest)
    throw Error('pqc_restart_required');
  await runtime.initializeLocal();
}

export function startPqSchedulers(): void { rotationScheduler?.start(); activation?.start(); }
export function quiescePqSchedulers(): void { activation?.quiesce(); rotationScheduler?.quiesce(); }

export async function handlePqHttp(request: IncomingMessage, response: ServerResponse): Promise<boolean> {
  return handler ? handler(request, response) : false;
}
export async function closePqTrust(): Promise<void> {
  await Promise.all([activation?.settle(),rotationScheduler?.settle()]);
  await runtime?.close();
  await stopStateWriters();
}
export function forceClosePqTrust(): void { killStateWriters(); }
