import {PRIVATE_JWK_MEMBERS,publicKeySet,publicSigningJwk} from './publicJwkPolicy.js';
import {auditLegacyPublishedSet,publicKeyAuditContext,type PublishedKeyIssueCode} from './publicKeyPreflightPolicy.js';

interface ReadClient {
  query(text:string):Promise<{rows:Record<string,unknown>[]}>;
  release(destroy?:boolean):void;
}
export interface PreflightPool {connect():Promise<ReadClient>;end():Promise<void>}
type Source='client_inline'|'client_snapshot'|'signing_keys';
type IssueCode=PublishedKeyIssueCode|'invalid_key_set'|'invalid_algorithm'|'kid_mismatch';
interface Issue {source:Source;code:IssueCode;client_id?:string;kid?:string}
export interface PublicKeyPreflightResult {
  checked_at:string;
  target_label:string|null;
  status:'pass'|'blocked'|'unavailable';
  counts:{clients:number;inline_sets:number;snapshot_sets:number;clients_without_stored_keys:number;
    remote_endpoints_not_fetched:number;non_ed25519_client_keys:number;published_signing_keys:number;issues:number};
  issues:Issue[];
  error_code?:'database_unavailable'|'transaction_cleanup_failed'|'pool_close_failed'|'audit_target_label_required'|'invalid_audit_target_label';
}
const safeId=(value:unknown)=>typeof value==='string'&&/^[A-Za-z0-9_.:-]{1,200}$/.test(value)?value:undefined;
const object=(value:unknown):value is Record<string,unknown>=>!!value&&typeof value==='object'&&!Array.isArray(value);
const privateMember=(value:unknown)=>object(value)&&PRIVATE_JWK_MEMBERS.some(name=>name in value);

// Explicit column allowlists: no private-key ciphertext, credentials, token,
// endpoint URL or unrelated profile data is read. This matches getJwks' window.
export const CLIENT_PUBLIC_KEYS_QUERY=`SELECT client_id, (jwks_uri IS NOT NULL AND jwks_uri <> '') AS has_remote_jwks, jwks
  FROM oauth_clients ORDER BY client_id`;
export const PUBLISHED_PUBLIC_KEYS_QUERY=`SELECT kid, alg, public_jwk FROM signing_keys
  WHERE status IN ('current','next')
    OR (status = 'retired' AND retired_at > now() - interval '24 hours')
  ORDER BY created_at DESC`;

/** Own the pool for this one-shot read. Never log inputs or caught exceptions. */
export async function auditPublicKeyBoundaries(pool:PreflightPool,targetLabel:unknown):Promise<PublicKeyPreflightResult> {
  const context=publicKeyAuditContext(targetLabel);
  const result:PublicKeyPreflightResult={...context,status:'unavailable',counts:{clients:0,inline_sets:0,snapshot_sets:0,
    clients_without_stored_keys:0,remote_endpoints_not_fetched:0,non_ed25519_client_keys:0,published_signing_keys:0,issues:0},issues:[]};
  let db:ReadClient|undefined,transactionAttempted=false,destroy=false;
  const issue=(source:Source,code:IssueCode,client?:unknown,key?:unknown)=>{
    result.issues.push({source,code,...(safeId(client)?{client_id:safeId(client)}:{}),...(safeId(key)?{kid:safeId(key)}:{})});
  };
  try{
    if(context.error_code)return result;
    db=await pool.connect();transactionAttempted=true;
    await db.query('BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY');
    await db.query("SET LOCAL statement_timeout='10s'");
    await db.query("SET LOCAL lock_timeout='2s'");
    await db.query("SET LOCAL idle_in_transaction_session_timeout='15s'");
    const clients=await db.query(CLIENT_PUBLIC_KEYS_QUERY);
    result.counts.clients=clients.rows.length;
    for(const row of clients.rows){
      if(row.has_remote_jwks===true)result.counts.remote_endpoints_not_fetched++;
      if(row.jwks===null){result.counts.clients_without_stored_keys++;continue;}
      const source=row.has_remote_jwks===true?'client_snapshot':'client_inline';
      if(source==='client_snapshot')result.counts.snapshot_sets++;else result.counts.inline_sets++;
      if(object(row.jwks)&&Array.isArray(row.jwks.keys))result.counts.non_ed25519_client_keys+=row.jwks.keys.filter(key=>
        object(key)&&!(key.kty==='OKP'&&key.crv==='Ed25519')).length;
      try{publicKeySet(row.jwks);}catch{
        if(!object(row.jwks)||!Array.isArray(row.jwks.keys))issue(source,'invalid_key_set',row.client_id);
        else for(const key of row.jwks.keys){
          try{publicKeySet({keys:[key]});}catch{issue(source,privateMember(key)?'private_member':'invalid_public_key',row.client_id,object(key)?key.kid:undefined);}
        }
      }
    }
    const signing=await db.query(PUBLISHED_PUBLIC_KEYS_QUERY);result.counts.published_signing_keys=signing.rows.length;
    const projected:Record<string,unknown>[]=[];
    for(const row of signing.rows){
      if(row.alg!=='EdDSA')issue('signing_keys','invalid_algorithm',undefined,row.kid);
      if(object(row.public_jwk)&&row.public_jwk.kid!==row.kid)issue('signing_keys','kid_mismatch',undefined,row.kid);
      try{projected.push({...publicSigningJwk(row.public_jwk as Record<string,unknown>)});}catch{
        const code=privateMember(row.public_jwk)?'private_member':object(row.public_jwk)&&row.public_jwk.use!==undefined&&row.public_jwk.use!=='sig'?'invalid_use':'invalid_public_key';
        issue('signing_keys',code,undefined,row.kid);
      }
    }
    // A failed row is already blocking; assess the complete wire projection only
    // when it can actually be produced by getJwks without dropping any row.
    if(projected.length===signing.rows.length)for(const finding of auditLegacyPublishedSet(projected))
      issue('signing_keys',finding.code,undefined,finding.kid);
    result.status=result.issues.length?'blocked':'pass';
  }catch{result.status='unavailable';result.error_code='database_unavailable';}
  finally{
    if(db){
      if(transactionAttempted)try{await db.query('ROLLBACK');}catch{destroy=true;result.status='unavailable';result.error_code='transaction_cleanup_failed';}
      try{db.release(destroy);}catch{result.status='unavailable';result.error_code='transaction_cleanup_failed';}
    }
    try{await pool.end();}catch{result.status='unavailable';result.error_code='pool_close_failed';}
  }
  result.counts.issues=result.issues.length;return result;
}
