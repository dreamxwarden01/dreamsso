// Admin API errors retain machine codes; views decide how to present them.
import { validSigningStatus, acceptedKeyChange } from './keyRotation.js';
import { validReview, validDirectoryPeer } from './directoryRoot.js';
import { deliverySummary, recoverySummary } from './clientDelivery.js';
import { iconOperation, iconAssetPath } from './clientIcons.js';
let csrf = null;
const authBounceListeners = new Set();
export function beforeAuthBounce(listener) {
  authBounceListeners.add(listener);
  return () => authBounceListeners.delete(listener);
}
function preserveBeforeAuthBounce(context) {
  // Storage failures must never interrupt login/verification.
  for (const listener of authBounceListeners) { try { listener(context); } catch { /* best effort */ } }
}
const isObject = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);

function apiError(code, status = 0, data = null, uncertain = false) {
  const e = new Error(code);
  e.code = code;
  e.status = status;
  e.data = data ?? { error: code };
  e.uncertain = uncertain;
  return e;
}

export function apiErrorMessage(e) {
  const messages = {
    request_timeout: 'The request timed out. Check your connection and try again.',
    network_error: 'The server could not be reached. Check your connection and try again.',
    invalid_response: 'The server returned an unexpected response. Try again shortly.',
    challenge_required: 'A network verification page blocked the request. Reload this page to complete verification.',
    permission_denied: 'Your account does not have permission to manage SSO.',
    csrf_failed: 'The page security token has expired. Reload this page before trying again.',
    unauthenticated: 'Your session has expired. Returning to sign in…',
    step_up_required: 'Identity verification is required. Returning to verification…',
    rotation_capacity: 'The signing ring is full. Wait until a retired key finishes its verification window.',
    revocation_capacity: 'The revocation history is full. Contact the operator before making more changes.',
    rotation_replayed: 'This operation already finished. Refresh the current keys.',
    rotation_busy: 'A signing key change is in progress. Check its status before retrying.',
    directory_upgrade_busy: 'A directory update is in progress. Try again after it finishes.',
    managed_busy: 'A directory change is being saved. Try again shortly.',
    publisher_legacy_transition: 'The earlier coordinated rotation must finish first. Ask the operator to check its progress.',
    directory_root_used: 'This directory root is already registered or retired. Use a new key.',
    directory_suspension_incomplete: 'The client suspension did not finish. Retry disabling the client before replacing its root.',
    key_rotation_unavailable: 'Could not confirm the rotation. Refresh signing keys to check its status.',
    key_revocation_unavailable: 'Could not confirm revocation. Refresh signing keys to check the key.',
    directory_review_expired: 'The confirmation is no longer valid. Fetch the directory root again.',
    directory_root_changed: 'The root changed. The replacement was not accepted. Verify it separately before proceeding.',
    directory_not_ready: 'The signing directory is still being activated. Check again in a moment.',
    directory_unavailable: 'The signing directory is unavailable. Check the client and try again.',
    directory_scope_mismatch: 'The signing directory does not match this application. Review the client ID and hostname.',
    directory_client_changed: 'The registration changed. Reload the client before proceeding.',
    directory_remove_first: 'Retire the directory identity before deleting this registration.',
    client_disabled: 'Enable this application before resynchronizing access.',
    no_events_endpoint: 'Save a notification endpoint before resynchronizing access.',
    role_catalog_unavailable: 'The current access catalog is unavailable. Restore it before resynchronizing access.',
  };
  let message = Object.hasOwn(messages, e?.code) ? messages[e.code] : null;
  if (!message && e?.status === 403) message = 'The server denied this action. Check your access or reload this page.';
  if (!message && e?.status === 429) message = 'Too many requests. Wait a moment before trying again.';
  if (!message && e?.status >= 500) message = 'The server is temporarily unavailable. Try again shortly.';
  if (!message) {
    const code = /^[a-z][a-z0-9_]{0,63}$/i.test(e?.code || '') ? ` (${e.code})` : '';
    message = `The request failed${code}. Review your input and try again.`;
  }
  // A browser deadline cannot cancel a server commit. Never imply it did.
  if (e?.uncertain) {
    const reason = e.code === 'request_timeout' ? 'The request timed out.'
      : e.code === 'network_error' ? 'The connection failed.'
      : e.code === 'invalid_response' ? 'The server returned an unexpected response.'
      : 'The server reported an error.';
    return `${reason} The change may already have been saved. Check the current state before retrying.`;
  }
  return message;
}

async function req(path, opts = {}) {
  const { timeoutMs = 30_000, validate, expectedStatus, relevant, ...requestOptions } = opts;
  const mutating = Boolean(opts.method && opts.method !== 'GET');
  const controller = new AbortController();
  let status = 0;
  let timer;
  let settled = false;
  // Race the entire operation, including JSON parsing. Some transports do not
  // reject immediately on abort; a slow body must not hold the UI indefinitely.
  const deadline = new Promise((_, reject) => {
    timer = setTimeout(() => {
      settled = true;
      reject(apiError('request_timeout', status, null, mutating));
      controller.abort();
    }, timeoutMs);
  });
  const operation = async () => {
    const r = await fetch('/admin/api' + path, {
      credentials: 'same-origin',
      ...requestOptions,
      headers: {
        accept: 'application/json',
        ...(mutating && csrf ? { 'x-csrf-token': csrf } : {}),
        ...(opts.body ? { 'content-type': 'application/json' } : {}),
      },
      signal: controller.signal,
    });
    if (settled) throw apiError('request_timeout', status, null, mutating);
    if (relevant && !relevant()) throw apiError('obsolete_review');
    status = r.status;
    if (status === 401) {
      preserveBeforeAuthBounce({ reason: 'unauthenticated', mutating, path });
      const next = location.pathname.startsWith('/admin') ? location.pathname : '/admin';
      location.href = '/admin/start-login?next=' + encodeURIComponent(next);
      throw apiError('unauthenticated', status);
    }
    const json = /^application\/(?:[\w.-]+\+)?json(?:\s*;|$)/i.test(r.headers.get('content-type') || '');
    let data = null;
    if (status !== 204 && json) {
      try { data = await r.json(); } catch { /* classified below */ }
    }
    if (settled) throw apiError('request_timeout', status, null, mutating);
    if (relevant && !relevant()) throw apiError('obsolete_review');
    if (!r.ok) {
      if (status === 403 && data?.error === 'step_up_required') {
        preserveBeforeAuthBounce({ reason: 'step_up_required', mutating, path });
        location.reload();
        throw apiError('step_up_required', status, data);
      }
      const code = r.headers.get('cf-mitigated') === 'challenge' ? 'challenge_required'
        : typeof data?.error === 'string' ? data.error : 'http_' + status;
      // Server errors after a mutation can follow a committed write too.
      throw apiError(code, status, isObject(data) ? data : null, mutating && status >= 500);
    }
    if ((status !== 204 && (!json || !isObject(data))) ||
        (expectedStatus && !(Array.isArray(expectedStatus) ? expectedStatus.includes(status) : status === expectedStatus)) || (validate && !validate(data, status))) {
      throw apiError('invalid_response', status, null, mutating);
    }
    return data;
  };
  try {
    return await Promise.race([operation(), deadline]);
  } catch (e) {
    if (e?.code && Number.isInteger(e.status)) throw e;
    throw apiError('network_error', status, null, mutating);
  } finally {
    settled = true;
    clearTimeout(timer);
  }
}

export async function getMe() {
  const me = await req('/me', { timeoutMs: 15_000,
    validate: (d) => isObject(d) && typeof d.csrf === 'string' && d.csrf.length > 0 && typeof d.sub === 'string' && d.sub.length > 0 });
  csrf = me.csrf;
  return me;
}
// Branding is optional and does not gate the admin UI.
export const getPublicSettings = () =>
  fetch('/api/settings/public', { headers: { accept: 'application/json' }, signal: AbortSignal.timeout(15_000) })
    .then((r) => r.ok ? r.json() : Promise.reject(apiError('http_' + r.status, r.status)));
export const listClients = () => req('/clients', { timeoutMs: 15_000,
  validate: (d) => isObject(d) && (d.directory === undefined || (Array.isArray(d.directory) && d.directory.every(peer => validDirectoryPeer(peer, peer?.issuer)))) && Array.isArray(d.clients) && d.clients.every((c) =>
    isObject(c) && typeof c.client_id === 'string' && typeof c.name === 'string' &&
    (c.failed_logouts === undefined || (Number.isSafeInteger(c.failed_logouts) && c.failed_logouts >= 0)) &&
    typeof c.hostname === 'string' && Array.isArray(c.redirect_paths) && Array.isArray(c.allowed_scopes)) });
export const reviewClientDirectory = (body, relevant) => req('/clients/directory/review', {
  relevant,
  method: 'POST', body: JSON.stringify(body), expectedStatus: 200, timeoutMs: 30_000,
  validate: d => validReview(d, body),
});
export const reviewReplacement = (peer, uri, relevant) => req('/clients/' + encodeURIComponent(peer.issuer) + '/directory/review', {
  relevant, method:'POST', expectedStatus:200,
  body:JSON.stringify({jwks_uri:uri, expectedFingerprint:peer.fingerprint}),
  validate: d => validReview(d, {client_id:peer.issuer, hostname:new URL(peer.origin).host},peer.anchorEpoch),
});
export const replaceClientRoot = (peer, body, relevant) => req('/clients/' + encodeURIComponent(peer.issuer) + '/directory/replace', {
  relevant, method:'POST', expectedStatus:200, body:JSON.stringify(body),
  validate: d => validDirectoryPeer(d?.peer,peer.issuer) && d.peer.origin===peer.origin &&
    d.peer.fingerprint===body.confirmFingerprint && d.peer.fingerprint!==peer.fingerprint && !d.peer.ready &&
    d.peer.state!=='removed',
}).then(d => d.peer);
export const refreshClientDirectory = (id, relevant) => req('/clients/' + encodeURIComponent(id) + '/directory/refresh', {
  relevant,
  method: 'POST', expectedStatus: 200, timeoutMs: 45_000, validate: d => validDirectoryPeer(d?.peer, id),
}).then(d => d.peer);
export const createClient = (body, { pinned = false } = {}) => req('/clients', { method: 'POST', body: JSON.stringify(body),
  timeoutMs: body.directory || pinned ? 45_000 : 15_000, expectedStatus: [201, 202],
  validate: (d, status) => status === 202
    ? d?.pending === true && d.peer?.managed === true && validDirectoryPeer(d.peer, body.client_id)
    : isObject(d?.client) && typeof d.client.client_id === 'string' && d.client.client_id.length > 0 &&
      (!body.directory || (d.client.client_id === body.client_id && validDirectoryPeer(d.peer, body.client_id))) });
export const updateClient = (id, body) =>
  req('/clients/' + encodeURIComponent(id), { method: 'PATCH', body: JSON.stringify(body) });
export const disableClient = (id) => req(`/clients/${encodeURIComponent(id)}/disable`, { method: 'POST' });
export const enableClient = (id) => req(`/clients/${encodeURIComponent(id)}/enable`, { method: 'POST', timeoutMs: 45_000 });
export const deletePendingDirectory = id => req('/clients/' + encodeURIComponent(id), {
  method: 'DELETE', body: JSON.stringify({pending:true}), expectedStatus: 204,
});
export const deleteClient = (id) => req('/clients/' + encodeURIComponent(id), { method: 'DELETE' });
export const refreshClientIcon = (id, requestId) => req(id
  ? `/clients/${encodeURIComponent(id)}/icon/refresh` : '/client-icons/refresh', {
  method: 'POST', body: JSON.stringify({ request_id: requestId }), timeoutMs: 15_000,
  expectedStatus: [200, 202], validate: d => Boolean(iconOperation(d?.operation)),
}).then(d => d.operation);
export const getClientIconOperation = id => req(`/client-icons/operations/${encodeURIComponent(id)}`, {
  timeoutMs: 15_000, expectedStatus: 200, validate: d => Boolean(iconOperation(d?.operation)),
}).then(d => d.operation);
export const removeClientIcon = (id, requestId) => req(`/clients/${encodeURIComponent(id)}/icon/remove`, {
  method: 'POST', body: JSON.stringify({ request_id: requestId }), timeoutMs: 15_000, expectedStatus: 200,
  validate: d => isObject(d?.client) && d.client.client_id === id && (d.client.icon_asset === null || Boolean(iconAssetPath(d.client.icon_asset))),
}).then(d => d.client);
export const getClientDelivery = (id) => req(`/clients/${encodeURIComponent(id)}/delivery`, {
  timeoutMs: 15_000, expectedStatus: 200, validate: (d) => Boolean(deliverySummary(d.delivery)),
}).then((d) => ({ delivery: deliverySummary(d.delivery) }));
export const recoverClientDelivery = (id, requestId) => req(`/clients/${encodeURIComponent(id)}/delivery/recover`, {
  method: 'POST', body: JSON.stringify({ request_id: requestId }), timeoutMs: 15_000, expectedStatus: 200,
  validate: (d) => Boolean(deliverySummary(d.delivery) && recoverySummary(d.recovery)),
}).then((d) => ({ delivery: deliverySummary(d.delivery), recovery: recoverySummary(d.recovery) }));
export const getKeys = () => req('/keys', {validate:validSigningStatus});
export const rotateKeys = (operationId) => req('/keys/rotate', { method: 'POST', body: JSON.stringify({ operation_id: operationId }),
  validate: (d,status) => d?.accepted!==undefined ? status===202 && acceptedKeyChange(d,operationId) : d?.profile!=='pq' || validSigningStatus(d),
});
export const revokeSigningKey = (operationId, kid, confirm) => req('/keys/revoke', {
  method:'POST', expectedStatus:202, body:JSON.stringify({operation_id:operationId,kid,confirm}),
  validate: d => acceptedKeyChange(d,operationId) || validSigningStatus(d) && d.rollout?.operationId===operationId && d.rollout.emergencyKid===kid &&
    d.keys.every(key => key.kid!==kid),
});
export const getMtls = () => req('/mtls');
export const mtlsCsr = (cn) => req('/mtls/csr', { method: 'POST', body: JSON.stringify({ cn }) });
export const mtlsInstall = (cert) => req('/mtls/cert', { method: 'POST', body: JSON.stringify({ cert }) });
export const mtlsEnforce = (enabled) => req('/mtls/enforce', { method: 'PUT', body: JSON.stringify({ enabled }) });
export const mtlsReset = () => req('/mtls', { method: 'DELETE' });
export const getSettings = () => req('/settings');
export const updateSettings = (body) => req('/settings', { method: 'PUT', body: JSON.stringify(body) });
export const sendTestEmail = (to) => req('/settings/test-email', { method: 'POST', body: JSON.stringify({ to }) });
export const generateGateKey = () => req('/settings/generate-gate-key', { method: 'POST' });
export const rotatePortalClientKey = (operationId) => req('/account-portal/rotate-client-key', { method: 'POST', body: JSON.stringify({ operation_id: operationId }) });
export const getPortalClientKey = () => req('/account-portal/client-key');
