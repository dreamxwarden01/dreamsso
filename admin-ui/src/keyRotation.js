import { fmtTimestamp } from '../../account/client/src/format.js';

export function pendingRotation(status) {
  if (status?.profile === 'pq' && status.rollout) return status.rollout.complete ? null : status.rollout;
  return status?.profile === 'pq' ? status.rotation?.phase === 'complete' ? null : status.rotation : status?.rotation;
}
export function rotationMessage(status) {
  const operation = pendingRotation(status);
  if (!operation) return '';
  if (status?.profile !== 'pq') return operation.activate_after
    ? `Starts no earlier than ${fmtTimestamp(operation.activate_after)}` : 'Publishing the new key…';
  if (operation.phase === 'stalled') return 'Rotation is paused. Review its saved state before trying again.';
  if (operation.reason === 'capacity_wait') return 'Waiting for the 24-hour verification window to end.';
  if (operation.phase === 'prepared') return 'Preparing to publish the new key…';
  if (operation.phase === 'staged') return 'Checking the new key with connected apps…';
  return 'Confirming availability and switching connected apps to the new key…';
}

const kid = value => typeof value === 'string' && /^[A-Za-z0-9_-]{43}$/.test(value);

export function canRevoke(data, selected) {
  // The directory root and legacy signing keys never participate in this operation.
  return data?.profile === 'pq' && data.emergencyAvailable!==false && !!data.directoryRoot && kid(selected) &&
    data.keys.some(key => key.kid === selected && key.alg === 'ML-DSA-65' && ['active','retiring'].includes(key.status));
}

export function keyLabel(key, rollout) {
  if (key.status === 'active' && rollout?.kid === key.kid) return 'current';
  if (key.status === 'active' && rollout && !rollout.complete) return 'previous';
  if (key.status === 'retiring') return 'verification only';
  if (key.status === 'staged') return 'checking';
  return key.status;
}

export function rolloutSummary(rollout) {
  const groups = {current:[], waiting:[], paused:[], inactive:[]};
  for (const peer of rollout.peers) groups[peer.state].push(peer);
  const retry = groups.waiting.length + groups.paused.length;
  const total = groups.current.length + retry;
  return {...groups, total, retry, count:groups.current.length};
}

export function hasOperation(data, id) {
  return !!id && (data?.rotation?.operationId === id || data?.rollout?.operationId === id);
}

const timestamp = n => Number.isSafeInteger(n) && n > 0 && Number.isFinite(new Date(n).getTime());
const optionalTime = n => n == null || timestamp(n);

export function validSigningStatus(value) {
  if (!Array.isArray(value?.keys) || !value.keys.every(key =>
    typeof key?.kid==='string' && !!key.kid && typeof key.status==='string')) return false;
  if (value.profile !== 'pq') return value.directoryRoot == null && value.rollout == null;
  const {directoryRoot:root,rollout} = value;
  if (!root) return !rollout; // Compatibility with earlier servers.
  if (root.algorithm!=='ML-DSA-87' || typeof root.fingerprint!=='string' || !/^[a-f0-9]{64}$/.test(root.fingerprint) ||
    typeof root.epoch!=='string' || !/^[1-9]\d{0,18}$/.test(root.epoch) ||
    typeof root.issuer!=='string' || !root.issuer || typeof root.jwks_uri!=='string' || !root.jwks_uri) return false;
  if (!rollout) return true;
  return typeof rollout.operationId==='string' && !!rollout.operationId && kid(rollout.kid) &&
    typeof rollout.complete==='boolean' && (rollout.emergencyKid===null || kid(rollout.emergencyKid)) &&
    timestamp(rollout.startedAtWallMs) && timestamp(rollout.deadlineWallMs) &&
    Array.isArray(rollout.peers) && rollout.peers.every(p => typeof p?.issuer==='string' && !!p.issuer &&
      ['waiting','paused','current','inactive'].includes(p.state) &&
      optionalTime(p.lastAttemptWallMs) && optionalTime(p.nextAttemptWallMs));
}

export function acceptedKeyChange(data, operationId){
  return data?.accepted===true && data.refreshRequired===true && data.operationId===operationId;
}
