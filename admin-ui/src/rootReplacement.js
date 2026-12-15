import { currentApproval, hasPrivateMaterial, PRIVATE_MATERIAL } from './directoryRoot.js';

export const canReplaceRoot = (client, peer) => Boolean(client?.disabled_at && !client.is_system &&
  peer?.replaceable === true && peer.state !== 'removed' && peer.issuer === client.client_id);

export function normalizedFingerprint(value) {
  const normalized = value.replace(/\s/g, '').toLowerCase();
  return /^[0-9a-f]{64}$/.test(normalized) ? normalized : '';
}

// Send only the signed public transition, never a private key or an unrelated
// document. Signature validation, audience and expiry belong to the server.
function parseTransition(raw, peer, fingerprint) {
  if (new TextEncoder().encode(raw).length > 32 * 1024) throw new Error('Use a transition proof under 32 KiB.');
  if (hasPrivateMaterial(raw)) throw new Error(PRIVATE_MATERIAL);
  let proof;
  try { proof = JSON.parse(raw); }
  catch { throw new Error('Paste the signed transition proof as JSON.'); }
  const fields = ['version','issuer','origin','audience','expectedFingerprint','newFingerprint',
    'issuedAt','expiresAt','oldSignature','newSignature'];
  if (!proof || typeof proof !== 'object' || Array.isArray(proof) || proof.version !== 1 ||
      Object.keys(proof).length !== fields.length || !fields.every(key => Object.hasOwn(proof, key)) ||
      ![proof.oldSignature,proof.newSignature,proof.audience].every(v => typeof v === 'string' && v.length) ||
      !Number.isSafeInteger(proof.issuedAt) || !Number.isSafeInteger(proof.expiresAt))
    throw new Error('Use the transition proof signed by both directory roots.');
  if (proof.issuer !== peer.issuer || proof.origin !== peer.origin ||
      proof.expectedFingerprint !== peer.fingerprint || proof.newFingerprint !== fingerprint)
    throw new Error('The proof does not match this client and the two directory roots.');
  return proof;
}

export function rootChange(peer, approval, {mode, fingerprint, proof, clientId}) {
  const selected = currentApproval(approval, {client_id:peer.issuer, hostname:new URL(peer.origin).host});
  if (!selected) return {};
  if (selected.fingerprint === peer.fingerprint)
    return {rootError:'This is the current root. Choose a different directory root.'};
  let transition;
  if (mode === 'recovery') {
    if (!fingerprint.trim()) return {};
    if (normalizedFingerprint(fingerprint) !== selected.fingerprint)
      return {fingerprintError:'The fingerprint does not match. Verify the new root with the app operator.'};
  } else if (mode === 'planned') {
    if (!proof.trim()) return {};
    try { transition = parseTransition(proof, peer, selected.fingerprint); }
    catch (error) { return {proofError:error.message}; }
  } else return {};
  if (clientId !== peer.issuer) return {};
  return {body:{mode, expectedFingerprint:peer.fingerprint,
    confirmFingerprint:mode==='recovery' ? normalizedFingerprint(fingerprint) : selected.fingerprint,
    confirmClientId:clientId, directory:selected.directory, ...(transition ? {transition} : {})}};
}
