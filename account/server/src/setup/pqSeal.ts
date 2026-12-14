import path from 'node:path';
import { config, isConfigured } from '../config.js';
import { outboundIdentity } from '../mtls.js';
import { canonicalDigest, canonicalJson } from '../pqc/canonical.js';
import { readMigrationAdmission } from '../pqc/migrationAdmission.js';
import { configuredTrustPaths, loadRuntimeTrustConfig } from '../pqc/runtimeConfig.js';
import { compareAndSwapStateFile, readStateFile, stopStateWriters } from '../pqc/stateFile.js';
import { accountBinding, checkAccountBinding, sealFile } from './installBinding.js';

function record(file:string) {
  const {bytes}=readStateFile(file);
  try {
    const text=bytes.toString(), value=JSON.parse(text);
    if (canonicalJson(value)!==text) throw Error();
    return value;
  } finally { bytes.fill(0); }
}

// Run in the stopped, explicitly selected new installation after provision-publish.
// A replay can only confirm the same identity. Never recreate a seal on boot.
async function seal() {
  const env=process.env, paths=configuredTrustPaths(env), operation=env.PQC_MIGRATION_OPERATION ?? '';
  const held=()=>readMigrationAdmission(env.PQC_MIGRATION_FILE ?? '/pq-migration/admission.json',operation).phase==='attest';
  if (process.argv.length!==2 || !config.pqFreshInstall || !isConfigured() || !paths || !held() ||
      (env.MTLS_STATE_FILE !== undefined && !path.isAbsolute(env.MTLS_STATE_FILE))) throw Error();
  outboundIdentity(); // Optional. A broken enabled identity still refuses sealing.
  const pins=loadRuntimeTrustConfig(paths.file);
  const intent=record(path.join(paths.stateDirectory,'operator-initial-request.json'));
  const receipt=record(path.join(paths.stateDirectory,'provision-complete.json'));
  if (intent.version!==1 || intent.service!=='account' || intent.operationId!==operation ||
      intent.request?.pqOnly!==true || intent.request.origin!==config.publicUrl || intent.request.issuer!==config.clientId ||
      intent.request.storeId!==pins.storeId || receipt.version!==1 || receipt.operationId!==operation ||
      receipt.requestDigest!==canonicalDigest(intent.request) || receipt.pinConfigDigest!==canonicalDigest(pins)) throw Error();
  const digest=accountBinding(config,pins);
  if (!held()) throw Error();
  await compareAndSwapStateFile(sealFile(env),null,Buffer.from(digest));
  checkAccountBinding(config,env);
  if (!held()) throw Error();
}
try { await seal(); process.stdout.write('Account directory identity sealed.\n'); }
catch { process.stderr.write('Account directory seal refused. Inspect the installation state.\n'); process.exitCode=1; }
finally { await stopStateWriters(); }
