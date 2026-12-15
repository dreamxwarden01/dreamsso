// Inputs and approval tickets live only in the registration component. The
// browser never fetches arbitrary hosts or stores this source in a form draft.
export const ROOT_PATH = '/pq-directory/v2/jwks';
export const PRIVATE_MATERIAL = 'Only public key material is allowed. The input was cleared.';
const isObject = value => value && typeof value === 'object' && !Array.isArray(value);
const only = (object, names) => Object.keys(object).every(name => names.includes(name));
const privateNames = new Set(['priv','d','p','q','dp','dq','qi','oth','k','seed','privateDer','privateKey','private_key']);

export function hasPrivateMaterial(text) {
  if (typeof text !== 'string' || /PRIVATE\s+KEY/i.test(text)) return true;
  if (/"(?:priv|d|p|q|dp|dq|qi|oth|k|seed|privateDer|privateKey|private_key)"\s*:/.test(text)) return true;
  try {
    JSON.parse(text, (key, value) => {
      if (privateNames.has(key)) throw new TypeError();
      return value;
    });
  } catch (error) { return !(error instanceof SyntaxError); }
  return false;
}

// A replacement from a reprovisioned app may have a fresh wire epoch. The
// server tracks the history of approved roots separately from this value.
function acceptedEpoch(epoch, previousEpoch) {
  return epoch === '1' || (typeof previousEpoch === 'string' && /^[1-9]\d{0,18}$/.test(previousEpoch)
    && epoch === String(BigInt(previousEpoch) + 1n));
}

export function parsePublicRoot(text, id, previousEpoch) {
  if (typeof text !== 'string' || new TextEncoder().encode(text).length > 16 * 1024)
    throw new Error('Use a directory root under 16 KiB.');
  if (hasPrivateMaterial(text)) throw new Error(PRIVATE_MATERIAL);
  let document;
  try { document = JSON.parse(text); }
  catch { throw new Error('Paste a public root JWK or JWKS in JSON format.'); }
  if (!isObject(document)) throw new Error('Expected a public root JWK or JWKS.');
  let key = document;
  if (Object.hasOwn(document, 'keys')) {
    if (!Array.isArray(document.keys) || document.keys.length !== 1 || !only(document, ['keys','issuer','anchor_epoch']))
      throw new Error('Provide exactly one directory root in the JWKS.');
    if (Object.hasOwn(document,'issuer') || Object.hasOwn(document,'anchor_epoch')) {
      if (document.issuer !== id) throw new Error('The key belongs to a different client ID.');
      if (!acceptedEpoch(document.anchor_epoch, previousEpoch)) throw new Error('Check the directory root epoch.');
    }
    key = document.keys[0];
  }
  if (!isObject(key) || key.kty !== 'AKP' || key.alg !== 'ML-DSA-87')
    throw new Error('Use the ML-DSA-87 directory root. A business signing key cannot establish trust.');
  if (!only(key,['kty','alg','pub','kid','use']) || typeof key.pub !== 'string' ||
    !/^[A-Za-z0-9_-]{3456}$/.test(key.pub) || ((Object.hasOwn(key,'kid') || Object.hasOwn(key,'use')) &&
      (key.use !== 'sig' || typeof key.kid !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(key.kid))))
    throw new Error('Check the root key fields and public key encoding.');
  return document;
}

export function rootSource(mode, text, clientId, hostname, previousEpoch) {
  if (mode === 'paste') return {mode, jwks: parsePublicRoot(text, clientId, previousEpoch)};
  if (mode !== 'uri' || typeof text !== 'string') throw new Error('Choose a public key source.');
  const origin = 'https://' + hostname;
  const trimmed = text.trim();
  const path = trimmed.startsWith(origin) ? trimmed.slice(origin.length) : trimmed;
  if (!/^[a-z0-9.-]+$/.test(hostname) || origin.length + path.length > 1000 || !path.startsWith('/') || !path.slice(1).split('/').every(part =>
    /^[A-Za-z0-9._~-]+$/.test(part) && part !== '.' && part !== '..'))
    throw new Error('Use an HTTPS path on this client’s host, without a port, query or fragment.');
  return {mode, jwks_uri: origin + path};
}

// Match bootstrapFingerprint() and publicKeyThumbprint() on the server. Only
// public, fixed-shape objects are serialized here, with keys in canonical order.
async function sha256(text) {
  const bytes = new TextEncoder().encode(text);
  return new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));
}

export async function pastedRoot(text, clientId, hostname, previousEpoch) {
  const directory = rootSource('paste', text, clientId, hostname, previousEpoch);
  const key = directory.jwks.keys?.[0] ?? directory.jwks;
  const {alg, kty, pub} = key;
  const digest = await sha256(JSON.stringify({alg, kty, pub}));
  const kid = btoa(String.fromCharCode(...digest)).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
  if (key.kid && key.kid !== kid) throw new Error('The key ID does not match the public key.');
  const anchor = {algorithm:alg, anchorEpoch:directory.jwks.anchor_epoch ?? '1', issuer:clientId, jwkThumbprint:kid, role:'directory'};
  const bytes = await sha256('owned-pq-directory-bootstrap/v1\0' + JSON.stringify(anchor));
  const fingerprint = Array.from(bytes, byte => byte.toString(16).padStart(2,'0')).join('');
  return { clientId, hostname, directory, fingerprint };
}

export function validReview(review, input, previousEpoch) {
  return !!review && review.issuer === input.client_id && review.origin === 'https://' + input.hostname &&
    acceptedEpoch(review.anchorEpoch, previousEpoch) &&
    typeof review.ticket === 'string' && /^[A-Za-z0-9_-]{43}$/.test(review.ticket) &&
    typeof review.fingerprint === 'string' && /^[a-f0-9]{64}$/.test(review.fingerprint);
}

export function validDirectoryPeer(peer, id) {
  if (!peer || typeof id !== 'string' || !id || peer.issuer !== id ||
      typeof peer.fingerprint !== 'string' || !/^[a-f0-9]{64}$/.test(peer.fingerprint) ||
      typeof peer.ready !== 'boolean' || !['active','suspended','removed'].includes(peer.state)) return false;
  // Existing offline installations may have a custom HTTPS port. New source
  // approval has a separate, stricter origin check.
  try {
    const origin = new URL(peer.origin);
    return origin.protocol === 'https:' && origin.origin === peer.origin;
  } catch { return false; }
}

export function currentApproval(review, form) {
  return review && review.clientId === form?.client_id && review.hostname === form?.hostname ? review : null;
}

export function pendingPeers(clients, directory) {
  const ids = new Set(clients.map(client => client.client_id));
  return (directory ?? []).filter(peer => peer.managed === true && peer.state === 'active' && !ids.has(peer.issuer));
}
