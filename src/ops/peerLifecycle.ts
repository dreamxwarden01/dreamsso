import { createHash } from 'node:crypto';
import path from 'node:path';
import { normalizeHostname, normalizeSlug } from '../clientNormalize.js';
import { confirmBootstrapFingerprint } from '../pqc/bootstrap.js';
import { canonicalDigest, canonicalJson } from '../pqc/canonical.js';
import { DurableState } from '../pqc/durableState.js';
import { requirePqc } from '../pqc/errors.js';
import { assertHostTimeReady } from '../pqc/hostTimeReady.js';
import { memberState, type PeerChange } from '../pqc/localPublisher.js';
import { ManagedPeers } from '../pqc/managedPeers.js';
import { operatorPublisher, type OperatorApplication } from '../pqc/operatorCli.js';
import { validateTrustFloor } from '../pqc/policy.js';
import { clearPrepared, PreparedRotationStore } from '../pqc/preparedRotation.js';
import { runtimeStatePaths } from '../pqc/runtime.js';
import { loadRuntimeTrustConfig, type RuntimeTrustConfig } from '../pqc/runtimeConfig.js';
import { counter, digest, members } from '../pqc/schema.js';
import { compareAndSwapStateFile, readStateFile } from '../pqc/stateFile.js';

export interface PeerRequest {
  version: 1; operationId: string; change: PeerChange; peer: string; origin: string; fingerprint: string;
  expectedGeneration: string; expectedDigest: string; businessQuiesced: true;
}
export function parsePeerRequest(input: string): PeerRequest {
  const value: unknown = JSON.parse(input);
  members(value, ['version','operationId','change','peer','origin','fingerprint','expectedGeneration','expectedDigest','businessQuiesced'], 'operator_input_invalid');
  const encoded = canonicalJson(value);
  requirePqc((encoded === input || encoded + '\n' === input) && value.version === 1 && value.businessQuiesced === true &&
    typeof value.operationId === 'string' && /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/.test(value.operationId) &&
    typeof value.change === 'string' && ['add','suspend','resume','remove'].includes(value.change) &&
    typeof value.peer === 'string' && !normalizeSlug(value.peer).error && normalizeSlug(value.peer).value === value.peer &&
    !Object.hasOwn(Object.prototype,value.peer) && typeof value.origin === 'string' && value.origin.startsWith('https://')
    && new URL(value.origin).origin === value.origin && !new URL(value.origin).port
    && !normalizeHostname(new URL(value.origin).hostname).error, 'operator_input_invalid');
  return {version:1,operationId:value.operationId,change:value.change as PeerChange,peer:value.peer,origin:value.origin,
    fingerprint:digest(value.fingerprint),expectedGeneration:counter(value.expectedGeneration,true),
    expectedDigest:digest(value.expectedDigest),businessQuiesced:true};
}

/** Bind a single append to all previously accepted pins, including order and the local root. */
export function peerPlan(pins: RuntimeTrustConfig, request: PeerRequest, prior: string, known: readonly string[], retired: readonly string[] = []) {
  const pin = pins.peers.find(p => p.issuer === request.peer);
  requirePqc(pin && pin.origin === request.origin && confirmBootstrapFingerprint(pin.anchor, request.fingerprint), 'operator_peer_binding');
  const adding = request.change === 'add';
  const before = adding ? {...pins,peers:pins.peers.filter(p => p.issuer !== request.peer)} : pins;
  const previousPinsDigest = canonicalDigest(before), pinsDigest = canonicalDigest(pins);
  const replay = adding && known.includes(request.peer);
  requirePqc((replay ? pinsDigest : previousPinsDigest) === prior &&
    canonicalDigest((replay ? pins : before).peers.map(p=>p.issuer).sort()) === canonicalDigest([...known].sort()), 'operator_pin_change');
  requirePqc(!adding || (pin.anchor.epoch === '1' && pin.anchor.publicKey.kid !== pins.ownAnchor.publicKey.kid &&
    before.peers.every(p=>p.anchor.publicKey.kid !== pin.anchor.publicKey.kid && (p.origin !== pin.origin || retired.includes(p.issuer)))), 'operator_peer_duplicate');
  return {pin, pinsDigest, previousPinsDigest};
}

function initialPinDigest(directory: string) {
  const {bytes} = readStateFile(path.join(directory, 'provision-complete.json'));
  try {
    const data = JSON.parse(bytes.toString('utf8'));
    requirePqc(data.version === 1 && canonicalJson(data) === bytes.toString('utf8'), 'operator_initial_record_invalid');
    return digest(data.pinConfigDigest);
  } finally { bytes.fill(0); }
}

export async function applyPeerChange(app: OperatorApplication, request: PeerRequest) {
  const guard = () => {
    assertHostTimeReady(app.hostTimeReadyFile);
    app.assertQuiesced(request.operationId);
  };
  guard();
  const pins = loadRuntimeTrustConfig(app.paths.file);
  requirePqc(app.service === 'sso' && pins.issuer === app.expectedIssuer && pins.privateSealing === app.sealing.mode &&
    request.origin !== app.origin, 'operator_identity_mismatch');
  const local = operatorPublisher(app,pins).value, view = await local.inspectLocal();
  const {pin,previousPinsDigest,pinsDigest} = peerPlan(pins, request,
    view.membership?.pinsDigest ?? initialPinDigest(app.paths.stateDirectory), Object.keys(view.snapshot.peers),view.membership?.removed);
  // The original static roster is append-only. Validate the proposed file
  // against every authenticated overlay before touching either durable store.
  if(app.sealing.mode==='aes-256-gcm'){
    const registry=new ManagedPeers(app.paths.stateDirectory,pins,app.sealing.key);
    try{registry.scan();}finally{await registry.close();}
  }
  const paths = runtimeStatePaths(app.paths.stateDirectory,pins.issuer);
  const rotation = await new PreparedRotationStore(paths.rotation,{issuer:pins.issuer,storeId:pins.storeId,sealing:app.sealing}).read();
  try { requirePqc(!rotation || rotation.metadata.phase === 'complete','operator_rotation_busy'); }
  finally { clearPrepared(rotation); }
  for (const existing of pins.peers) {
    if (request.change === 'add' && existing === pin && !Object.hasOwn(view.snapshot.peers,pin.issuer)) continue;
    const floor = new DurableState(paths.receiver(existing.issuer),{kind:'receiver-floor',issuer:existing.issuer,storeId:pins.storeId},validateTrustFloor).read();
    requirePqc(floor.value.issuer === existing.issuer && floor.value.anchorEpoch === existing.anchor.epoch,'operator_peer_binding');
  }
  const id = createHash('sha256').update(canonicalJson({domain:'peer-operation/v1',operationId:request.operationId,
    peer:request.peer,change:request.change})).digest().subarray(0,16);
  id[6]=(id[6]!&15)|64; id[8]=(id[8]!&63)|128;
  const hex=id.toString('hex');
  const operationId=[hex.slice(0,8),hex.slice(8,12),hex.slice(12,16),hex.slice(16,20),hex.slice(20)].join('-');
  const check = () => {
    guard();
    requirePqc(canonicalDigest(loadRuntimeTrustConfig(app.paths.file)) === pinsDigest, 'operator_pin_change');
  };
  const change = await local.changePeer({operationId,expectedGeneration:request.expectedGeneration,expectedDigest:request.expectedDigest,
    peer:request.peer,change:request.change,pinsDigest,previousPinsDigest,guard:check,
    async prepare() {
      if (request.change !== 'add') return;
      const value = validateTrustFloor({version:1,issuer:pin.issuer,anchorEpoch:pin.anchor.epoch,revision:'0',
        contentDigest:null,peers:{[pins.issuer]:{policy:'pq_only'}},revokedKids:[]});
      // Same-byte CAS permits exact recovery after a receiver write and before publisher commit.
      const bytes=Buffer.from(canonicalJson({version:1,kind:'receiver-floor',issuer:pin.issuer,storeId:pins.storeId,generation:'0',value}));
      try { await compareAndSwapStateFile(paths.receiver(pin.issuer),null,bytes); } finally { bytes.fill(0); }
    }});
  check();
  const after = await local.inspectLocal();
  requirePqc(after.digest === change.digest && after.membership?.pinsDigest === pinsDigest && after.reconciliation === 'serve',
    'operator_membership_changed');
  return {outcome:change.outcome,peer:pin.issuer,state:memberState(after.membership,pin.issuer),
    generation:after.generation,digest:after.digest,revision:after.snapshot.revision,pinsDigest};
}
