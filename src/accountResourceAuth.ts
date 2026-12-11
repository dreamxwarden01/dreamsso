import type { Request, Response, NextFunction } from 'express';
import type pg from 'pg';
import { jwtVerify, decodeJwt, errors, type JWTVerifyGetKey } from 'jose';
import { checkVerificationPolicy, verifySelected, type VerificationPolicy } from './signaturePolicy.js';
import type { AccessTokenState, BearerIdentity } from './oidc/accessTokenState.js';

const UUID = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i;
export class AccessTokenUnavailable extends Error {
  constructor() { super('Access token verification unavailable.'); }
}

export interface ResourceAuth {
  sub: string;
  scopes: string[];
  clientId?: string;
  sid?: string;
  denied?: string;
}
export interface AuthedRequest extends Request { auth?: ResourceAuth }

/** Account resources are separate from the ordinary RP /userinfo capability. */
export function accountResourceError(auth: ResourceAuth, scope: string, accountClientId: string): string | null {
  if (auth.denied) return auth.denied;
  if (auth.clientId !== accountClientId) return 'client_not_allowed';
  if (scope && !auth.scopes.includes(scope)) return 'insufficient_scope';
  return null;
}

export interface AccountResourceDependencies {
  issuer(): string;
  accountClientId(): string;
  verification(peer: string, db?: pg.PoolClient): Promise<VerificationPolicy>;
  readState(auth: BearerIdentity, db?: pg.PoolClient): Promise<AccessTokenState>;
}

/** Injectable key storage keeps verification testable without runtime services. */
export function createAccountResourceAuth(deps: AccountResourceDependencies) {
  async function verifyAccessToken(req: Request, db?: pg.PoolClient, expectedClientId?: string): Promise<ResourceAuth | null> {
    const match = /^Bearer (.+)$/.exec(req.headers.authorization ?? '');
    if (!match) return null;
    if (Buffer.byteLength(match[1]) > 32768) return null;
    let claimedPeer: string;
    try {
      const untrusted = decodeJwt(match[1]);
      if (typeof untrusted.client_id !== 'string' || !untrusted.client_id || untrusted.client_id.length > 200) return null;
      claimedPeer = untrusted.client_id;
    } catch { return null; }
    // Account resource routes choose Account's policy from trusted routing,
    // rather than allowing an untrusted client_id to select a weaker peer.
    let policy: VerificationPolicy;
    try { policy = checkVerificationPolicy(await deps.verification(expectedClientId ?? claimedPeer, db)); }
    catch { throw new AccessTokenUnavailable(); }
    let unavailable = false;
    const keys: JWTVerifyGetKey = async (header, flattened) => {
      try { return await policy.keys(header, flattened); }
      catch (error) {
        if (!(error instanceof errors.JWKSNoMatchingKey) && !(error instanceof errors.JWKSMultipleMatchingKeys)) unavailable = true;
        throw error;
      }
    };
    let auth: ResourceAuth & BearerIdentity;
    try {
      const options={issuer:deps.issuer(),audience:deps.issuer(),typ:'at+jwt',
        requiredClaims:['sub','client_id','sid','iat','exp'],maxTokenAge:'900 seconds'};
      const validate:Parameters<typeof verifySelected>[3]=(payload)=>{
        const seconds=Math.floor(Date.now()/1000);
        if(typeof payload.sub!=='string'||!UUID.test(payload.sub)||typeof payload.sid!=='string'||!UUID.test(payload.sid)
          ||typeof payload.client_id!=='string'||!payload.client_id||payload.client_id.length>200
          ||!Number.isSafeInteger(payload.iat)||!Number.isSafeInteger(payload.exp)
          ||payload.exp!<=payload.iat!||payload.exp!-payload.iat!>900||payload.exp!<=seconds
          ||payload.iat!>seconds||seconds-payload.iat!>900)throw Error('invalid_access_claims');
      };
      let verified;
      if(policy.verifyArtifact){
        try{verified=await verifySelected(match[1],policy,options,validate);}
        catch(error){if(!(error instanceof errors.JOSEError)&&(error as Error)?.message!=='invalid_access_claims')unavailable=true;throw error;}
      }else{
        verified=await jwtVerify(match[1],keys,{...options,algorithms:[...policy.algorithms]});
        validate(verified.payload,verified.protectedHeader);
        unavailable=true;await policy.assertCurrent(verified.protectedHeader);unavailable=false;
        validate(verified.payload,verified.protectedHeader);
      }
      const {payload}=verified;
      auth = { sub: payload.sub as string, clientId: payload.client_id as string, sid: payload.sid as string,
        scopes: String(payload.scope ?? '').split(' ').filter(Boolean) };
    } catch { if (unavailable) throw new AccessTokenUnavailable();return null; }
    let state: AccessTokenState;
    try { state = await deps.readState(auth, db); }
    catch { throw new AccessTokenUnavailable(); }
    if (state === 'session_gone') return null;
    if (state !== 'active') auth.denied = 'access_denied';
    return auth;
  }

  function requireScope(scope: string) {
    return async (req: AuthedRequest, res: Response, next: NextFunction): Promise<void> => {
      let auth: ResourceAuth | null;
      try { auth = await verifyAccessToken(req, undefined, deps.accountClientId()); }
      catch { res.status(503).json({ error: 'authentication_unavailable' });return; }
      if (!auth) {
        res.status(401).set('WWW-Authenticate', 'Bearer error="invalid_token"').json({ error: 'invalid_token' });
        return;
      }
      const error = accountResourceError(auth, scope, deps.accountClientId());
      if (error) {
        res.status(403).json(error === 'insufficient_scope'
          ? { error, error_description: `${scope} scope required` } : { error });
        return;
      }
      req.auth = auth;
      next();
    };
  }
  return { verifyAccessToken, requireScope };
}
