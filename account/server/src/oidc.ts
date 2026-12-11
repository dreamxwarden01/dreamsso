// OIDC relying-party plumbing for the account console — the TS/ESM sibling of
// videosite's lib/oidc.js. Same DreamSSO OP, same private_key_jwt (RFC 7523,
// EdDSA) client auth; here jose is a normal import (the BFF is ESM).
import crypto from 'node:crypto';
import {accountApplicationTrust,type AccountApplicationTrust} from './account-trust.js';
import {
  importJWK,
  type JWTPayload,
} from 'jose';
import { config } from './config.js';
import { s2sFetch } from './s2sFetch.js';
import { createSsoPublicJwks } from './sso-public-jwks.js';
import {selectClientSigningKey,getClientKeyStatus,getClientPublicJwks,scheduleClientKeyRotation} from './client-key-store.js';
import {createAccountOidcCrypto} from './oidc-crypto.js';
import {LEGACY_ACCOUNT_ALGORITHMS,legacyNoopAssertCurrent,type AccountSigner} from './signature-policy.js';
export {createAccountOidcCrypto,type AccountOidcCryptoDependencies} from './oidc-crypto.js';

// Each selection reads the durable current identity; only its imported key caches.
let cachedSigner:AccountSigner|undefined;
async function clientKey():Promise<AccountSigner> {
  const selected=await selectClientSigningKey(config.clientKeyFile,config.clientPrivateStoreFile);
  // The separate store already returns a freshly validated imported key. Its
  // kid is metadata, not a cache identity; never substitute a previous key.
  if('key' in selected)return{kid:selected.kid,key:selected.key,algorithm:'EdDSA',assertCurrent:legacyNoopAssertCurrent};
  if(cachedSigner?.kid===selected.kid)return cachedSigner;
  const result:AccountSigner={kid:selected.kid,key:await importJWK(selected.jwk,'EdDSA'),algorithm:'EdDSA',assertCurrent:legacyNoopAssertCurrent};cachedSigner=result;return result;
}
let pqRequired=false;
export function requirePqClientKeyManagement():void{pqRequired=true;}
export const rotateClientKey=()=>{if(pqRequired)throw Error('pq_rotation_requires_operator');return scheduleClientKeyRotation(config.clientKeyFile,config.clientPrivateStoreFile);};
export const clientKeyStatus=()=>getClientKeyStatus(config.clientKeyFile,config.clientPrivateStoreFile);
export const publicClientJwks=()=>getClientPublicJwks(config.clientKeyFile,config.clientPrivateStoreFile);

let _jwks: ReturnType<typeof createSsoPublicJwks> | undefined;
function jwks() {
  return (_jwks ??= createSsoPublicJwks(new URL(config.internal + '/jwks')));
}
// Legacy remains a named source. Required PQ startup installs one complete
// trusted adapter before requests; failures never fall back to this source.
export const legacyAccountTrust:AccountApplicationTrust={signer:clientKey,verification:async()=>({keys:jwks(),algorithms:LEGACY_ACCOUNT_ALGORITHMS,assertCurrent:legacyNoopAssertCurrent})};
export const accountVerification=(purpose:import('./signature-policy.js').AccountVerificationPurpose)=>accountApplicationTrust(legacyAccountTrust).verification(purpose);
export const accountKeyControlSigner=()=>accountApplicationTrust(legacyAccountTrust).signer('key-control');
const cryptoClient=createAccountOidcCrypto({context:()=>({issuer:config.issuer,clientId:config.clientId}),
  selectSigner:purpose=>accountApplicationTrust(legacyAccountTrust).signer(purpose),verification:accountVerification});

export interface Flow {
  verifier: string;
  challenge: string;
  state: string;
  nonce: string;
}

// PKCE + state + nonce for one authorization request. The caller stashes
// verifier/state/nonce in the short-lived flow cookie and checks them on callback.
export function beginFlow(): Flow {
  const verifier = crypto.randomBytes(32).toString('base64url');
  const challenge = crypto.createHash('sha256').update(verifier).digest('base64url');
  const state = crypto.randomBytes(16).toString('base64url');
  const nonce = crypto.randomBytes(16).toString('base64url');
  return { verifier, challenge, state, nonce };
}

export function authorizeUrl(p: {
  challenge: string;
  state: string;
  nonce: string;
  extra?: Record<string, string>;
}): string {
  const u = new URL(config.issuer + '/authorize');
  u.search = new URLSearchParams({
    response_type: 'code',
    client_id: config.clientId,
    redirect_uri: config.redirectUri,
    scope: 'openid profile email',
    state: p.state,
    nonce: p.nonce,
    code_challenge: p.challenge,
    code_challenge_method: 'S256',
    ...(p.extra ?? {}), // step-up (Phase 2) will pass prompt / max_age / acr_values here
  }).toString();
  return u.toString();
}

// Client assertion for the SSO's internal (non-token) endpoints — the same
// private_key_jwt material as /token, carried in the JSON body. The SSO
// verifies it against this client's registered key and pins iss/sub to the
// account portal's client_id.
export async function s2sAssertion(path: string): Promise<string> {
  return cryptoClient.s2sAssertion(path);
}

export interface TokenResponse {
  id_token: string;
  access_token: string;
  token_type: string;
  expires_in: number;
  scope?: string;
}

// Authorization-code -> tokens, authenticating with private_key_jwt.
export async function exchangeCode(code: string, verifier: string): Promise<TokenResponse> {
  const assertion = await s2sAssertion('/token');

  const r = await s2sFetch(config.internal + '/token', {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      grant_type: 'authorization_code',
      code,
      redirect_uri: config.redirectUri,
      code_verifier: verifier,
      client_assertion_type: 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
      client_assertion: assertion,
    }),
  });
  const tok = (await r.json().catch(() => ({}))) as TokenResponse & { error?: string };
  if (!r.ok) {
    const e = new Error('token_endpoint_error') as Error & { detail?: unknown };
    e.detail = tok;
    throw e;
  }
  return tok;
}

// Verify the id_token signature + iss/aud, and bind the nonce.
export async function verifyIdToken(idToken: string, expectedNonce: string): Promise<JWTPayload> {
  return cryptoClient.verifyIdToken(idToken,expectedNonce);
}
export const verifyIdTokenWithEvidence=(idToken:string,expectedNonce:string)=>cryptoClient.verifyIdTokenWithEvidence(idToken,expectedNonce);

export async function userinfo(accessToken: string): Promise<Record<string, unknown> | null> {
  const r = await s2sFetch(config.internal + '/userinfo', {
    headers: { authorization: 'Bearer ' + accessToken },
  });
  return r.ok ? ((await r.json()) as Record<string, unknown>) : null;
}

// The owned DreamSSO issuer resolves logout from its browser session cookie.
// It does not consume id_token_hint; do not put complete tokens into URLs.
export function endSessionUrl(): string {
  const u = new URL(config.issuer + '/logout');
  u.search = new URLSearchParams({
    post_logout_redirect_uri: config.postLogoutRedirect,
    client_id: config.clientId,
  }).toString();
  return u.toString();
}

// Called only after an authenticated event request and completed store effects.
export async function signEventReceipt(request:import('./backchannel-v2.js').EventBinding,result:'completed'|'rejected',code?:import('./backchannel-v2.js').RejectCode):Promise<string>{
 return cryptoClient.signEventReceipt(request,result,code);
}
