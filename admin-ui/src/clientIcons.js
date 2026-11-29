const STATES = new Set(['queued', 'running', 'ready', 'failed', 'superseded']);
const record = value => value !== null && typeof value === 'object' && !Array.isArray(value);

export function iconRemovalIntent(current, { newConfirmation = false, uuid = () => crypto.randomUUID() } = {}) {
  return newConfirmation || !current ? uuid() : current;
}

export function iconAssetPath(asset) {
  return typeof asset === 'string' && /^[a-f0-9]{64}\.webp$/.test(asset)
    ? '/admin/api/client-icons/assets/' + asset : null;
}
export function iconInitials(name) {
  const words = String(name || '').trim().split(/\s+/).filter(Boolean);
  if (!words.length) return '?';
  return [words[0], ...(words.length > 1 ? [words.at(-1)] : [])].map(word => Array.from(word)[0]).join('').toUpperCase();
}
export function iconOperation(value) {
  if (!record(value) || typeof value.id !== 'string' || !/^[A-Za-z0-9-]{1,128}$/.test(value.id)
    || !['pending', 'running', 'complete'].includes(value.status) || !Array.isArray(value.results) || value.results.length > 10000) return null;
  const ids = new Set();
  for (const result of value.results) {
    if (!record(result) || typeof result.client_id !== 'string' || !result.client_id || result.client_id.length > 128
      || ids.has(result.client_id) || !STATES.has(result.status)) return null;
    ids.add(result.client_id);
    if (result.error !== null && result.error !== undefined && (!record(result.error) || typeof result.error.code !== 'string'
      || !/^[a-z0-9_]{1,80}$/i.test(result.error.code))) return null;
    if (value.status === 'complete' && ['queued', 'running'].includes(result.status)) return null;
  }
  return value;
}
export function iconSummary(operation) {
  const results = operation?.results || [];
  return { total: results.length, ready: results.filter(r => r.status === 'ready').length,
    failed: results.filter(r => r.status === 'failed').length, superseded: results.filter(r => r.status === 'superseded').length,
    pending: results.filter(r => ['queued', 'running'].includes(r.status)).length };
}

// Waits belong to this view. Unmount cancels observation, not the server job.
export function iconPollWait(ms, signal) {
  if (signal?.aborted) return Promise.resolve(false);
  return new Promise(resolve => {
    let timer;
    const finish = value => { clearTimeout(timer); signal?.removeEventListener('abort', abort); resolve(value); };
    const abort = () => finish(false);
    signal?.addEventListener('abort', abort, { once: true });
    timer = setTimeout(() => finish(true), ms);
  });
}
export async function observeIconRefresh(intent, { submit, read, onProgress, signal, wait = iconPollWait, now = Date.now, maxMs = 60000 }) {
  const until = now() + maxMs;
  const valid = value => iconOperation(value) && value.id === intent.requestId && (!intent.clientId ||
    value.results.length === 1 && value.results[0].client_id === intent.clientId);
  const assertOperation = value => { if (!valid(value)) throw Object.assign(new Error('invalid_response'), { code: 'invalid_response', status: 200, uncertain: true }); };
  let operation = intent.operation || null;
  if (!operation) {
    // Retained or uncertain writes are reconciled by GET only. Returning to
    // this page never starts a fresh fetch from the relying party.
    if (intent.dispatched) operation = await read(intent.requestId);
    else { intent.dispatched = true; operation = await submit(intent.requestId); }
    assertOperation(operation);
    intent.operation = operation;
  }
  assertOperation(operation);
  if (signal?.aborted) return operation;
  onProgress?.(operation);
  while (operation.status !== 'complete' && now() < until) {
    if (!await wait(1000, signal) || signal?.aborted) break;
    const next = await read(operation.id);
    assertOperation(next);
    operation = next; intent.operation = next;
    if (signal?.aborted) break;
    onProgress?.(operation);
  }
  return operation;
}

export function iconFailure(error) {
  if (!error) return { message: 'The icon could not be refreshed. Try again.', technical: '' };
  const code = error.code || error.error?.code;
  const messages = {
    challenge_required: 'Cloudflare requested a browser check. Allow the icon URL to be fetched without a browser challenge, then refresh again.',
    cloudflare_challenge: 'Cloudflare requested a browser check. Allow the icon URL to be fetched without a browser challenge, then refresh again.',
    icon_challenge: 'Cloudflare requested a browser check. Allow the icon URL to be fetched without a browser challenge, then refresh again.',
    http_forbidden: 'The app denied access to its icon. Check that the image is publicly accessible.',
    http_unauthorized: 'The icon requires a sign-in. Use a public image URL.',
    http_not_found: 'The icon URL was not found. Check the App icon URL.',
    no_icon_found: 'No favicon was found. Provide an App icon URL and refresh again.',
    http_rate_limited: 'The app is limiting requests. Wait a moment before refreshing again.',
    dns_failed: 'The icon hostname could not be resolved. Check its address and DNS.',
    tls_error: 'The icon URL certificate could not be verified. Check its certificate and hostname.',
    connection_failed: 'The app could not be reached. Check its address and try again.',
    destination_blocked: 'This icon address is not a public destination. Use a public HTTPS image URL.',
    redirect_blocked: 'The icon redirected to an address that cannot be fetched. Use the final public image URL.',
    redirect_limit: 'The icon URL redirected too many times. Use the final public image URL.',
    url_invalid: 'Use a public HTTPS image URL.',
    response_too_large: 'The icon response is too large. Use a smaller image.',
    fetch_interrupted: 'The icon request was interrupted. Try refreshing again.',
    icon_not_found: 'No icon was found. Check the App icon URL or provide a public image URL.',
    not_found: 'No icon was found. Check the App icon URL or provide a public image URL.',
    timeout: 'The app took too long to respond. Try refreshing again.',
    icon_timeout: 'The app took too long to respond. Try refreshing again.',
    request_timeout: 'The result could not be confirmed. Check status before starting another refresh.',
    network_error: 'The connection failed. Check status before starting another refresh.',
    invalid_response: 'The result could not be confirmed. Check status again.',
    icon_storage_unavailable: 'This tab cannot keep refresh status. Enable session storage and try again.',
    invalid_image: 'The response was not a supported image. Check the App icon URL.',
    image_invalid: 'The file is not a usable image. Point the App icon URL to an image file.',
    image_unsupported: 'The image format is not supported. Use another public image file.',
    image_timeout: 'The image took too long to process. Try a smaller or simpler image.',
    icon_invalid: 'The response was not a supported image. Check the App icon URL.',
    image_too_large: 'The image is too large. Use a smaller icon and refresh again.',
    fetch_failed: 'The app could not be reached. Check its address and try again.',
    permission_denied: 'Your account does not have permission to manage these icons.',
    csrf_failed: 'The page security token expired. Reload the page before trying again.',
    superseded: 'A newer change replaced this refresh. The latest icon setting was kept.',
  };
  // Backend emits bounded, user-safe descriptions. Render as text only; never
  // include response bodies, source URLs, headers or arbitrary exception text.
  const safeMessage = typeof error.message === 'string' && error.message.length <= 400 && code !== error.message
    && /^[a-z0-9_]{1,80}$/i.test(code || '') && !/https?:|<|>/.test(error.message) ? error.message : null;
  const status = error.http_status ?? error.status;
  const message = messages[code] || safeMessage || (status === 404 ? 'The icon or refresh result could not be found.'
    : status === 403 ? 'The app denied access. Check that its icon is publicly accessible.'
      : status === 429 ? 'Too many requests. Wait a moment before refreshing again.'
        : 'The icon could not be refreshed. Try again.');
  const technical = [Number.isInteger(status) && status >= 400 && status <= 599 ? `HTTP ${status}` : '',
    /^[a-z0-9_]{1,80}$/i.test(code || '') ? `Code: ${code}` : ''].filter(Boolean).join(' · ');
  return { message, technical };
}

export function validateAppUrl(raw, kind, hostname) {
  const value = String(raw || '').trim();
  if (!value) return { value, error: null };
  try {
    if (value.length > 2048 || /[\\\u0000-\u0020\u007f]/.test(value)) throw Error();
    const url = new URL(value);
    if (url.protocol !== 'https:' || url.username || url.password || (url.port && url.port !== '443') || !url.hostname) throw Error();
    if (kind === 'launch' && url.hostname !== String(hostname || '').trim().toLowerCase())
      return { value, error: 'Use an HTTPS homepage on the registered hostname.' };
    if (kind === 'icon' && url.hash) return { value, error: 'Use a public HTTPS image URL without a fragment.' };
    return { value, error: null };
  } catch { return { value, error: kind === 'launch' ? 'Use an HTTPS homepage on the registered hostname.' : 'Use a public HTTPS image URL.' }; }
}
