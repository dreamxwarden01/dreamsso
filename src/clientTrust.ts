import type { PqRuntime } from './pqc/runtime.js';
import { requireFreshVerifiedReadinessProof } from './pqc/readiness.js';

type Directory = Pick<PqRuntime,'peerIds'|'peerStatus'|'rotationStatus'|'performReadiness'|'assertPeerActivation'>;
export async function directorySummary(runtime: Pick<PqRuntime,'peerStatuses'|'rotationStatus'> | null) {
  if (!runtime) return [];
  const rotation = await runtime.rotationStatus();
  const stages = new Map(rotation?.peers.map(row => [row.issuer,row]));
  return (await runtime.peerStatuses()).map(state => {
    const progress = stages.get(state.issuer);
    return { ...state, rotation: progress && rotation ? {phase:rotation.phase, staged:progress.staged,
      active:progress.active, switched:progress.switched} : null };
  });
}

/** An existing static pin is already trusted. Registration checks local
 * membership and hostname. Proofs are needed only for actual communication. */
export async function localDirectoryAdmission(runtime:Pick<Directory,'peerIds'|'peerStatus'>,id:string,hostname:string) {
  if(!runtime.peerIds().includes(id))return 'Add this client to the signing directory first.';
  const peer=await runtime.peerStatus(id);
  if(peer.state!=='active')return 'This directory participant is inactive.';
  return peer.origin==='https://'+hostname?null:'Use the hostname registered in the signing directory.';
}

export async function directoryAdmission(runtime: Directory, id: string, hostname: string, account = false): Promise<string | null> {
  if (!runtime.peerIds().includes(id)) return 'Add this client to the signing directory first.';
  try {
    const before = await runtime.peerStatus(id);
    if (before.state !== 'active') return 'Complete the signing directory setup first.';
    if (before.origin !== 'https://' + hostname) return 'Use the hostname registered in the signing directory.';
    const proof = await runtime.performReadiness(id,'active',{freshDirectory:true});
    requireFreshVerifiedReadinessProof(proof);
    await runtime.assertPeerActivation(id,proof,account ? ['client-assertion','event-receipt','key-control']
      : ['client-assertion','event-envelope','event-receipt','access-state-query']);
    const after = await runtime.peerStatus(id);
    if (after.ready && after.fingerprint === before.fingerprint && after.origin === before.origin &&
      after.publishedRevision === proof.binding.revision && after.receivedRevision === proof.binding.responderRevision &&
      after.signingKids.length === 1 && after.signingKids[0] === proof.binding.kid) return null;
  } catch { /* No protocol diagnostics or tokens in the client form. */ }
  return 'Could not confirm the signing directory. Check the client and try again.';
}
