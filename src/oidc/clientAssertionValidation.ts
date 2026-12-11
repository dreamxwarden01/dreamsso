import { createHash } from 'node:crypto';
import { decodeJwt, jwtVerify, errors, type JWTVerifyGetKey } from 'jose';
import { checkVerificationPolicy, verifySelected, type VerificationPolicy } from '../signaturePolicy.js';

export const CLIENT_ASSERTION_TTL_SECONDS = 120;
export const CLIENT_ASSERTION_CLOCK_TOLERANCE = 10;
export const CLIENT_ASSERTION_TYPE = 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer';
export interface AssertionClient { client_id: string; disabled_at: string | Date | null }
export interface AssertionOperation { method: string; path: string }
export interface ClientAssertionDependencies<Client extends AssertionClient> {
  issuer(): string;
  loadClient(clientId: string): Promise<Client | null>;
  verification(client: Client, operation: AssertionOperation): VerificationPolicy | null | Promise<VerificationPolicy | null>;
  claimNonce(key: string, ttlSeconds: number): Promise<boolean>;
  now?: () => number;
}
export class ClientAssertionUnavailable extends Error {
  constructor() { super('Client assertion verification unavailable.'); }
}

// jose receives a request-time Date, but key resolution and nonce storage can
// yield. Revalidate at each admission boundary using the current injected clock.
function timeCurrent(issued: number, expires: number, now: number): boolean {
  if (!Number.isFinite(now)) return false;
  const seconds = Math.floor(now / 1000);
  return expires > seconds - CLIENT_ASSERTION_CLOCK_TOLERANCE
    && seconds - issued <= CLIENT_ASSERTION_TTL_SECONDS + CLIENT_ASSERTION_CLOCK_TOLERANCE
    && issued <= seconds + CLIENT_ASSERTION_CLOCK_TOLERANCE;
}

/** One replay namespace covers token and internal authentication. Existing
 * first-party senders use a fresh 60-second assertion per HTTP request.
 * Legacy issuer/token audiences remain compatible, while the signed method
 * and exact path bind each proof to one operation. Deploy bound senders first.
 */
export function createClientAssertionVerifier<Client extends AssertionClient>(deps: ClientAssertionDependencies<Client>) {
  return async (body: Record<string, unknown>, operation: AssertionOperation, expectedClientId?: string): Promise<string | null> => {
    if (!operation || typeof operation.method !== 'string' || typeof operation.path !== 'string'
      || !operation.method || !operation.path.startsWith('/')) return null;
    const token = body.client_assertion;
    if (body.client_assertion_type !== CLIENT_ASSERTION_TYPE || typeof token !== 'string' || token.length === 0 || token.length > 16384) return null;
    let claimed: string;
    try {
      const payload = decodeJwt(token);
      if (typeof payload.iss !== 'string' || !payload.iss || payload.iss.length > 200) return null;
      claimed = payload.iss;
      if (expectedClientId && claimed !== expectedClientId) return null;
    } catch { return null; }
    let client: Client | null, policy: VerificationPolicy | null;
    try {
      client = await deps.loadClient(claimed);
      if (!client || client.disabled_at) return null;
      const selected = await deps.verification(client, operation);
      policy = selected ? checkVerificationPolicy(selected) : null;
    } catch { throw new ClientAssertionUnavailable(); }
    if (!policy) return null;
    const now = deps.now?.() ?? Date.now();
    const seconds = Math.floor(now / 1000);
    let keyUnavailable = false, jti: string, issued: number, expires: number;
    let verifiedHeader: { alg?: string; kid?: string };
    try {
      const resolve: JWTVerifyGetKey = async (header, flattened) => {
        try { return await policy!.keys(header, flattened); }
        catch (error) {
          if (!(error instanceof errors.JWKSNoMatchingKey) && !(error instanceof errors.JWKSMultipleMatchingKeys)) keyUnavailable = true;
          throw error;
        }
      };
      const issuer = deps.issuer();
      const verifyOptions = {
        issuer: client.client_id, subject: client.client_id, audience: [issuer, `${issuer}/token`],
        requiredClaims: ['iss', 'sub', 'aud', 'iat', 'exp', 'jti'],
        maxTokenAge: `${CLIENT_ASSERTION_TTL_SECONDS} seconds`, clockTolerance: CLIENT_ASSERTION_CLOCK_TOLERANCE,
        currentDate: new Date(now),
      };
      const validate: Parameters<typeof verifySelected>[3] = (payload, protectedHeader) => {
        if (!Number.isSafeInteger(payload.iat) || !Number.isSafeInteger(payload.exp)
          || payload.exp! <= payload.iat! || payload.exp! - payload.iat! > CLIENT_ASSERTION_TTL_SECONDS
          || !timeCurrent(payload.iat!, payload.exp!, deps.now?.() ?? Date.now())
          || typeof payload.jti !== 'string' || !payload.jti || Buffer.byteLength(payload.jti) > 256
          || protectedHeader.alg === 'ML-DSA-65' && protectedHeader.typ !== 'client-assertion+jwt'
          || typeof payload.aud !== 'string' || ![issuer, `${issuer}/token`].includes(payload.aud)
          || payload.method !== operation.method || payload.path !== operation.path) throw new Error('invalid_assertion_claims');
      };
      let verified;
      if (policy.verifyArtifact) {
        try {
          verified = await verifySelected(token, policy, {...verifyOptions,typ:'client-assertion+jwt',allowLegacyMissingTyp:true} as Parameters<typeof policy.verifyArtifact>[1], validate);
        } catch (error) {
          const code = error && typeof error === 'object' && 'code' in error ? String(error.code) : '';
          if (!(error instanceof errors.JOSEError) && (error as Error)?.message !== 'invalid_assertion_claims'
            && !['signature_algorithm_denied','artifact_purpose_type_mismatch','signature_header_invalid'].includes(code)) keyUnavailable = true;
          throw error;
        }
      } else {
        verified = await jwtVerify(token, resolve, {...verifyOptions,algorithms:[...policy.algorithms]});
        await validate(verified.payload, verified.protectedHeader);
        keyUnavailable = true;await policy.assertCurrent(verified.protectedHeader);keyUnavailable = false;
      }
      const {payload,protectedHeader}=verified;
      verifiedHeader = protectedHeader;
      jti = payload.jti!;issued = payload.iat!;expires = payload.exp!;
    } catch {
      if (keyUnavailable) throw new ClientAssertionUnavailable();
      return null;
    }
    const verifiedAt = deps.now?.() ?? Date.now();
    if (!timeCurrent(issued, expires, verifiedAt)) return null;
    const digest = createHash('sha256').update(JSON.stringify([client.client_id, jti])).digest('hex');
    const ttl = Math.max(1, Math.ceil(expires + CLIENT_ASSERTION_CLOCK_TOLERANCE - Math.floor(verifiedAt / 1000)));
    let claimedNonce: boolean;
    try { claimedNonce = await deps.claimNonce(`client-assertion:used:${digest}`, ttl); }
    catch { throw new ClientAssertionUnavailable(); }
    if (!claimedNonce || !timeCurrent(issued, expires, deps.now?.() ?? Date.now())) return null;
    try { await policy.assertCurrent(verifiedHeader); } catch { throw new ClientAssertionUnavailable(); }
    if (!timeCurrent(issued, expires, deps.now?.() ?? Date.now())) return null;
    return client.client_id;
  };
}
