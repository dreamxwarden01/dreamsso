const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const AGE = 24 * 60 * 60 * 1000;
const key = (owner, clientId) => 'sso-admin-icon:v1:' + encodeURIComponent(owner) + ':' + (clientId ? 'client:' + encodeURIComponent(clientId) : 'all');
export function clearIconOperation(storage, owner, clientId, requestId) {
  try {
    const name = key(owner, clientId), raw = storage.getItem(name);
    if (raw && requestId && JSON.parse(raw)?.requestId !== requestId) return false;
    storage.removeItem(name); return true;
  } catch { return false; }
}
// Closing a notification is not consent to forget an unconfirmed operation.
// The notice may even belong to an older result while a newer refresh runs.
export function dismissCompletedIconOperation(storage, owner, clientId, intent) {
  if (!intent?.requestId || intent.operation?.status !== 'complete') return false;
  return clearIconOperation(storage, owner, clientId, intent.requestId);
}
export function canForgetRejectedIconOperation(intent, error, submitting) {
  return error.status === 404 || Boolean(submitting && !intent.operation && !error.uncertain &&
    [400, 401, 403, 409, 422].includes(error.status));
}
export function readIconOperation(storage, owner, clientId, now = Date.now()) {
  if (typeof owner !== 'string' || !owner) return null;
  const name = key(owner, clientId);
  try {
    const raw = storage.getItem(name); if (!raw) return null;
    if (raw.length > 1024) throw Error();
    const data = JSON.parse(raw);
    if (!data || data.owner !== owner || data.clientId !== (clientId || null) || !UUID.test(data.requestId || '')
      || !Number.isSafeInteger(data.createdAt) || now < data.createdAt || now - data.createdAt >= AGE) throw Error();
    return { requestId: data.requestId, clientId: data.clientId, createdAt: data.createdAt, operation: null, dispatched: true };
  } catch { try { storage.removeItem(name); } catch {} return null; }
}
export function retainIconOperation(storage, owner, clientId, requestId, now = Date.now()) {
  if (typeof owner !== 'string' || !owner || !UUID.test(requestId || '')) return false;
  try {
    storage.setItem(key(owner, clientId), JSON.stringify({ owner, clientId: clientId || null, requestId, createdAt: now }));
    return readIconOperation(storage, owner, clientId, now)?.requestId === requestId;
  } catch { return false; }
}
