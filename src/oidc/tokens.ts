import { SignJWT } from 'jose';
import { applicationTrust } from '../applicationTrust.js';
import { signSelected, type SelectedSigner } from '../signaturePolicy.js';
import { config } from '../config.js';

const ID_TOKEN_TTL = 600; // 10 min
const ACCESS_TOKEN_TTL = 900; // 15 min

export async function mintIdToken(p: {
  sub: string;
  clientId: string;
  nonce?: string;
  acr?: string;
  amr: string[];
  authTime: number;
  sid?: string;
  extra: Record<string, unknown>;
}, signingKey?: SelectedSigner): Promise<string> {
  const signer = signingKey ?? await applicationTrust().signer(p.clientId, 'oidc-id-token');
  const now = Math.floor(Date.now() / 1000);
  const payload: Record<string, unknown> = { amr: p.amr, auth_time: p.authTime, azp: p.clientId, ...p.extra };
  if (p.nonce) payload.nonce = p.nonce;
  if (p.acr) payload.acr = p.acr;
  if (p.sid) payload.sid = p.sid; // OIDC session id — RP records it for logout/session binding
  return signSelected(new SignJWT(payload)
    .setProtectedHeader({ alg: signer.algorithm, kid: signer.kid, typ: 'JWT' })
    .setIssuer(config.issuer)
    .setSubject(p.sub)
    .setAudience(p.clientId)
    .setIssuedAt(now)
    .setExpirationTime(now + ID_TOKEN_TTL)
    , signer);
}

export async function mintAccessToken(p: { sub: string; clientId: string; scope: string; sid: string }, signingKey?: SelectedSigner): Promise<string> {
  const signer = signingKey ?? await applicationTrust().signer(p.clientId, 'oidc-access-token');
  const now = Math.floor(Date.now() / 1000);
  return signSelected(new SignJWT({ scope: p.scope, client_id: p.clientId, sid: p.sid })
    .setProtectedHeader({ alg: signer.algorithm, kid: signer.kid, typ: 'at+jwt' })
    .setIssuer(config.issuer)
    .setSubject(p.sub)
    .setAudience(config.issuer)
    .setIssuedAt(now)
    .setExpirationTime(now + ACCESS_TOKEN_TTL)
    , signer);
}
