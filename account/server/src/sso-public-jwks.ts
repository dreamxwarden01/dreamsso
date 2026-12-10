import * as jose from 'jose';

const MAX_JWKS_BYTES = 256 * 1024, MAX_KEYS = 512;
const PRIVATE_MEMBERS = ['d', 'p', 'q', 'dp', 'dq', 'qi', 'oth', 'k', 'priv'];
type KeyInputFailure = 'too_large' | 'malformed' | 'private_member' | 'unsupported_key';
const record = (value: unknown): value is Record<string, unknown> => value !== null && typeof value === 'object' && !Array.isArray(value);
export class SsoPublicJwksError extends Error {
  constructor(readonly code: KeyInputFailure) {
    super('Invalid SSO public key set.');
    this.name = 'SsoPublicJwksError';
  }
}
function invalid(code: KeyInputFailure = 'malformed'): never { throw new SsoPublicJwksError(code); }

// Legacy Ed25519 reader only. Every supplied key is checked, including unused
// members. PQ keys require their own authenticated profile before admission.
export function publicSsoJwks(value: unknown): jose.JSONWebKeySet {
  if (!record(value) || !Array.isArray(value.keys) || !value.keys.length) return invalid();
  if (value.keys.length > MAX_KEYS) return invalid('too_large');
  const seen = new Set<string>();
  return { keys: value.keys.map((key: unknown) => {
    if (!record(key)) return invalid();
    if (PRIVATE_MEMBERS.some(name => Object.hasOwn(key, name))) return invalid('private_member');
    if (key.kty !== 'OKP' || key.crv !== 'Ed25519'
      || key.alg !== undefined && key.alg !== 'EdDSA'
      || key.use !== undefined && key.use !== 'sig'
      || key.key_ops !== undefined && (!Array.isArray(key.key_ops) || key.key_ops.length !== 1 || key.key_ops[0] !== 'verify')) return invalid('unsupported_key');
    if (typeof key.x !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(key.x)
      || Buffer.from(key.x, 'base64url').toString('base64url') !== key.x
      || typeof key.kid !== 'string' || !/^[A-Za-z0-9_-]{1,200}$/.test(key.kid) || seen.has(key.kid)) return invalid();
    seen.add(key.kid);
    return { kty: 'OKP', crv: 'Ed25519', x: key.x, kid: key.kid, use: 'sig', alg: 'EdDSA' };
  }) };
}

// This is public native fetch, never s2sFetch: no client certificate or app
// credential is sent. jose remains responsible for timeout/cache/cooldown.
export async function fetchSsoPublicJwks(url: string, init: RequestInit, transport: typeof fetch = fetch): Promise<Response> {
  const response = await transport(url, { ...init, redirect: 'manual' });
  if (response.status !== 200) {
    await response.body?.cancel().catch(() => {});
    return response;
  }
  const reader = response.body?.getReader();
  if (!reader) return invalid();
  const chunks: Uint8Array[] = []; let size = 0;
  try {
    for (;;) {
      let next: ReadableStreamReadResult<Uint8Array>;
      try { next = await reader.read(); }
      catch (error) {
        // Fetch may turn a timeout after response headers into AbortError.
        // Restore the controlling reason so jose still reports JWKSTimeout.
        if (init.signal?.aborted && init.signal.reason !== undefined) throw init.signal.reason;
        throw error;
      }
      if (next.done) break;
      size += next.value.byteLength;
      if (size > MAX_JWKS_BYTES) return invalid('too_large');
      chunks.push(next.value);
    }
    let parsed: unknown;
    try { parsed = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(chunks))); }
    catch { return invalid(); }
    return new Response(JSON.stringify(publicSsoJwks(parsed)), { status: 200, headers: { 'content-type': 'application/json' } });
  } finally { await reader.cancel().catch(() => {}); reader.releaseLock(); }
}

export function createSsoPublicJwks(url: URL): ReturnType<typeof jose.createRemoteJWKSet> {
  // A missing hook would silently select jose's unbounded default transport.
  if (typeof jose.customFetch !== 'symbol') throw Object.assign(new Error('SSO public key loading is unavailable.'), { code: 'sso_jwks_transport_unavailable' });
  return jose.createRemoteJWKSet(url, { [jose.customFetch]: fetchSsoPublicJwks });
}
