import {PRIVATE_JWK_MEMBERS,publicSigningJwk} from './publicJwkPolicy.js';

export const MAX_LEGACY_JWKS_KEYS=512,MAX_LEGACY_JWKS_BYTES=256*1024;
export type PublishedKeyIssueCode='private_member'|'invalid_public_key'|'invalid_use'|'no_published_signing_keys'
  |'noncanonical_public_key'|'duplicate_published_kid'|'published_key_count'|'published_key_bytes';
export interface PublishedKeyIssue {code:PublishedKeyIssueCode;kid?:unknown}
const object=(value:unknown):value is Record<string,unknown>=>!!value&&typeof value==='object'&&!Array.isArray(value);

/** Audit-only compatibility check for the legacy wire set, not a new live
 * acceptance policy. Conformance tests exercise the real RP reader separately.
 */
export function auditLegacyPublishedSet(keys:unknown[]):PublishedKeyIssue[] {
  const issues:PublishedKeyIssue[]=[],seen=new Set<string>();
  if(!keys.length)issues.push({code:'no_published_signing_keys'});
  if(keys.length>MAX_LEGACY_JWKS_KEYS)issues.push({code:'published_key_count'});
  if(Buffer.byteLength(JSON.stringify({keys}))>MAX_LEGACY_JWKS_BYTES)issues.push({code:'published_key_bytes'});
  for(const key of keys){
    let pub;
    try{
      pub=publicSigningJwk(key as Record<string,unknown>);
      if(object(key)&&key.key_ops!==undefined&&(!Array.isArray(key.key_ops)||key.key_ops.length!==1||key.key_ops[0]!=='verify'))throw Error();
    }catch{
      const code=object(key)&&PRIVATE_JWK_MEMBERS.some(name=>name in key)?'private_member'
        :object(key)&&key.use!==undefined&&key.use!=='sig'?'invalid_use':'invalid_public_key';
      issues.push({code,kid:object(key)?key.kid:undefined});continue;
    }
    if(Buffer.from(pub.x!,'base64url').toString('base64url')!==pub.x)issues.push({code:'noncanonical_public_key',kid:pub.kid});
    if(seen.has(pub.kid!))issues.push({code:'duplicate_published_kid',kid:pub.kid});
    seen.add(pub.kid!);
  }
  return issues;
}

export function publicKeyAuditContext(value:unknown) {
  const checked_at=new Date().toISOString();
  if(value===undefined||value==='')return{checked_at,target_label:null,error_code:'audit_target_label_required' as const};
  if(typeof value!=='string'||!/^[A-Za-z0-9][A-Za-z0-9_.:-]{0,79}$/.test(value))
    return{checked_at,target_label:null,error_code:'invalid_audit_target_label' as const};
  return{checked_at,target_label:value};
}
