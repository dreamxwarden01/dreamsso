import type pg from 'pg';
import {normalizeRoleCatalog,catalogDigest} from '../backchannel/rolesSync.js';
import {inspectProof,AttestationError,need,hash,revision,uuid,type Proof} from './attestation.js';
const ROLE_LOCK=1145624915;
export interface CatalogComparison {clientId:string;catalogEpoch:string;catalogRevision:string;catalogDigest:string;authorityEpoch:string;authorityRevision:string;proofDigest:string;roleCount:number}
/** This shared lock is compatible with ordinary access-state SELECTs and shared
 * readers; it excludes the normal role-writer exclusive advisory lock. No role
 * writer wrapper, invitation cleanup, inbox or outbox operation is invoked. */
export async function withCatalogAttestation<T>(pool:pg.Pool,operationId:string,clientIds:readonly string[],work:(view:{compare(proof:Proof):Promise<CatalogComparison>;seal():Promise<{count:number;digest:string}>})=>Promise<T>,emptyScope?:'account-only'):Promise<{count:number;digest:string}>{
 need(uuid(operationId)&&(clientIds.length>0||emptyScope==='account-only')&&clientIds.length<=8&&new Set(clientIds).size===clientIds.length
  &&clientIds.every(id=>typeof id==='string'&&id.length>0&&id.length<=200),'invalid_request');
 let db:pg.PoolClient;try{db=await pool.connect();}catch{throw new AttestationError('storage_unavailable');}
 let active=true,reusable=true,failed=false;const done=new Map<string,CatalogComparison>(),accepted:Proof[]=[];
 try{
  await db.query('BEGIN');await db.query("SET LOCAL lock_timeout='3s'");await db.query("SET LOCAL statement_timeout='10s'");
  await db.query('SELECT pg_advisory_xact_lock_shared($1)',[ROLE_LOCK]);
  await db.query('LOCK TABLE oauth_clients,app_roles,app_role_catalogs,app_role_sync_state,identities,user_org_roles,user_app_role_overrides,org_role_app_defaults IN SHARE MODE');
  const seal=async()=>{need(active&&!failed&&done.size===clientIds.length,'scope_mismatch');for(const proof of accepted)await inspectProof(proof,'catalog',operationId);need(active,'storage_unavailable');return{count:done.size,digest:hash([...done.values()].sort((a,b)=>a.clientId<b.clientId?-1:a.clientId>b.clientId?1:0))};};
  await work({seal,async compare(proof){try{
   need(active,'storage_unavailable');const data=await inspectProof(proof,'catalog',operationId),clientId=String(data.issuer);need(active,'storage_unavailable');
   need(clientIds.includes(clientId)&&!done.has(clientId),'scope_mismatch');
   const catalog=normalizeRoleCatalog(data.payload);need(catalog.catalog_epoch&&catalog.catalog_revision,'missing_lineage');
   const {rows:[state]}=await db.query(`SELECT c.name,c.disabled_at,c.is_system,s.catalog_mode,s.catalog_epoch,s.catalog_revision::text,s.catalog_digest,
      s.authority_epoch,s.authority_revision::text,cat.default_role_id,cat.client_id AS catalog_client_id FROM oauth_clients c
      LEFT JOIN app_role_sync_state s USING(client_id) LEFT JOIN app_role_catalogs cat USING(client_id) WHERE c.client_id=$1`,[clientId]);
   need(state&&state.catalog_client_id===clientId&&!state.disabled_at&&!state.is_system&&state.catalog_mode==='revisioned'&&uuid(state.catalog_epoch)&&uuid(state.authority_epoch),'missing_lineage');
   revision(state.catalog_revision);revision(state.authority_revision);need(state.catalog_epoch===catalog.catalog_epoch,'authority_conflict');
   need(BigInt(state.catalog_revision)<=BigInt(catalog.catalog_revision!),'source_behind');need(state.catalog_revision===catalog.catalog_revision,'catalog_mismatch');
   const {rows:roles}=await db.query('SELECT role_id,name,level,is_system FROM app_roles WHERE client_id=$1 ORDER BY role_id',[clientId]);
   const mirror=normalizeRoleCatalog({roles,default_role:state.default_role_id,site_name:catalog.site_name===null?null:state.name});
   const digest=catalogDigest(catalog).toString('hex');need(Buffer.isBuffer(state.catalog_digest)&&state.catalog_digest.toString('hex')===digest&&catalogDigest(mirror).toString('hex')===digest,'catalog_mismatch');
   await inspectProof(proof,'catalog',operationId);need(active,'storage_unavailable');
   const result={clientId,catalogEpoch:state.catalog_epoch,catalogRevision:state.catalog_revision,catalogDigest:digest,
    authorityEpoch:state.authority_epoch,authorityRevision:state.authority_revision,proofDigest:proof.digest,roleCount:roles.length};done.set(clientId,result);accepted.push(proof);return result;
  }catch(error){failed=true;if(error instanceof AttestationError)throw error;throw new AttestationError('storage_unavailable');}}});
  const sealed=await seal();
  const commit=await db.query('COMMIT');need(commit.command==='COMMIT','storage_unavailable');return sealed;
 }catch(error){active=false;try{await db.query('ROLLBACK');}catch{db.release(true);reusable=false;}if(error instanceof AttestationError)throw error;throw new AttestationError('storage_unavailable');}
 finally{active=false;if(reusable)db.release();}
}
