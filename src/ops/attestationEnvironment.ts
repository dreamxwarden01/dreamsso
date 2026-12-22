import pg from 'pg';
import {operatorIdentity} from './operatorIdentity.js';
import {guardKekStartup} from './kekAdmission.js';
import {ManagedPeers,type ManagedPeer} from '../pqc/managedPeers.js';
import {createDirectoryTransport} from '../directoryTransport.js';
import {catalogScope} from './peerScope.js';
import {createProofs,need} from './attestation.js';
import {withCatalogAttestation} from './catalogAttestation.js';
import {operatorRuntime,operatorTransport} from './attestationRuntime.js';
import {configuredTrustPaths,loadRuntimeTrustConfig} from '../pqc/runtimeConfig.js';
import * as codec from '../backchannel/protocolV2.js';
import type {EnvironmentFactory} from './attestationCli.js';
// An overlaid static identity already belongs to the configured roster.
// Never count it twice or let a managed record stand in for a missing pin.
type DirectoryRecords={
 ids():string[];
 read(id:string):{value:Pick<ManagedPeer,'staticPin'|'suspendedBy'|'retiredBy'|'signingKid'|'acceptance'>};
};
export function attestationClients(configured:string|undefined,managed:DirectoryRecords){
 const ids=configured?.split(',').map(id=>id.trim())??[];
 const pins=new Set(ids);
 for(const id of managed.ids()){
   const row=managed.read(id).value;
   if(!row.staticPin&&!row.retiredBy&&!row.suspendedBy&&(row.signingKid!==null||row.acceptance!==null)
     &&!pins.has(id))ids.push(id);
 }
 return ids.join(',');
}

/** Dedicated operator composition: no normal startup, migration or role writer. */
export const createSsoAttestationEnvironment:EnvironmentFactory=async init=>{
 const e=process.env,p=init.participant;need(e.DATABASE_URL&&e.ISSUER&&/^[a-fA-F0-9]{64}$/.test(e.KEY_ENCRYPTION_KEY??''),'invalid_request');
 need(p.databaseTarget?.schema==='public','scope_mismatch');
 const account=e.ACCOUNT_CLIENT_ID??'account';

 const pool=new pg.Pool({connectionString:e.DATABASE_URL,max:2,connectionTimeoutMillis:5000,statement_timeout:10000});pool.on('error',()=>{});
 let transport:ReturnType<typeof operatorTransport>|undefined,pq:Awaited<ReturnType<typeof operatorRuntime>>|undefined;const key=Buffer.from(e.KEY_ENCRYPTION_KEY!,'hex');
 let identity:ReturnType<typeof operatorIdentity>|undefined,release:(()=>Promise<void>)|undefined;
 const close=async()=>{let failed=false;for(const fn of [()=>pq?.close(),()=>transport?.close(),()=>pool.end(),()=>release?.()])try{await fn();}catch{failed=true;}identity?.dispose();key.fill(0);if(failed)throw Error('operator_cleanup_failed');};
 try{
  const paths=configuredTrustPaths(e);need(paths,'policy_unavailable');
  release=await guardKekStartup({databaseUrl:e.DATABASE_URL!,issuer:e.ISSUER!,key,paths,env:e});
  const db=await pool.connect();let settings:Record<string,string>;
  try{await db.query('BEGIN READ ONLY');const identity=(await db.query('SELECT current_database() AS database,current_schema() AS schema')).rows[0];need(identity.database===p.databaseTarget.database&&identity.schema==='public','scope_mismatch');
   const rows=(await db.query("SELECT key,value FROM settings WHERE key IN ('mtls_enforce','mtls_cert','mtls_private_key')")).rows;settings=Object.fromEntries(rows.map(r=>[r.key,r.value]));await db.query('ROLLBACK');
  }finally{db.release();}
  let clients:string;
  {
   const pin=loadRuntimeTrustConfig(paths!.file);
   const managed=new ManagedPeers(paths!.stateDirectory,pin,key);
   try{
    clients=attestationClients(e.SSO_BACKCHANNEL_V2_CLIENTS,managed);
   }finally{await managed.close();}
   identity=operatorIdentity(settings,key,pin.peers.map(peer=>peer.origin));
   transport=operatorTransport(identity.origins,identity.mtls?identity.cert:null,identity.mtls?identity.key:null);
  }
  catalogScope(p.peerIssuers,clients,account,()=>true);
  pq=await operatorRuntime('sso',init,key,transport.request,{issuer:e.ISSUER!,origin:new URL(e.ISSUER!).origin},e,
   origin=>createDirectoryTransport(origin,async()=>identity?.mtls?{cert:identity.cert,key:identity.key.toString('utf8')}:null));
  const ids=catalogScope(p.peerIssuers,clients,account,id=>pq!.activePeerIds.includes(id));
  need(ids.length>0 || pq.activePeerIds.includes(account),'scope_mismatch');
  const proofs=createProofs({operationId:init.operationId,startedAt:init.startedAt,ssoIssuer:e.ISSUER!,runtime:pq.runtime,codec});
  return{identity:p,proofs,assertLive:pq.assertLive,scope:work=>withCatalogAttestation(pool,init.operationId,ids,work,ids.length===0?'account-only':undefined),access:async()=>{throw Error('operator_invalid_command');},close};
 }catch(error){await close().catch(()=>{});throw error;}
};
