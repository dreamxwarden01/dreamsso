import pg from 'pg';
import {createDecipheriv} from 'node:crypto';
import {ManagedPeers} from '../pqc/managedPeers.js';
import {createDirectoryTransport} from '../directoryTransport.js';
import {catalogScope} from './peerScope.js';
import {createProofs,need} from './attestation.js';
import {withCatalogAttestation} from './catalogAttestation.js';
import {operatorRuntime,operatorTransport} from './attestationRuntime.js';
import {configuredTrustPaths,loadRuntimeTrustConfig} from '../pqc/runtimeConfig.js';
import * as codec from '../backchannel/protocolV2.js';
import type {EnvironmentFactory} from './attestationCli.js';
/** Dedicated operator composition: no normal startup, migration or role writer. */
export const createSsoAttestationEnvironment:EnvironmentFactory=async init=>{
 const e=process.env,p=init.participant;need(e.DATABASE_URL&&e.ISSUER&&/^[a-fA-F0-9]{64}$/.test(e.KEY_ENCRYPTION_KEY??''),'invalid_request');
 need(p.databaseTarget?.schema==='public','scope_mismatch');
 const account=e.ACCOUNT_CLIENT_ID??'account';

 const pool=new pg.Pool({connectionString:e.DATABASE_URL,max:2,connectionTimeoutMillis:5000,statement_timeout:10000});pool.on('error',()=>{});
 let transport:ReturnType<typeof operatorTransport>|undefined,pq:Awaited<ReturnType<typeof operatorRuntime>>|undefined;const key=Buffer.from(e.KEY_ENCRYPTION_KEY!,'hex');
 let registrationKey:Buffer|undefined;
 const close=async()=>{let failed=false;for(const fn of [()=>pq?.close(),()=>transport?.close(),()=>pool.end()])try{await fn();}catch{failed=true;}registrationKey?.fill(0);key.fill(0);if(failed)throw Error('operator_cleanup_failed');};
 try{
  const db=await pool.connect();let settings:Record<string,string>;
  try{await db.query('BEGIN READ ONLY');const identity=(await db.query('SELECT current_database() AS database,current_schema() AS schema')).rows[0];need(identity.database===p.databaseTarget.database&&identity.schema==='public','scope_mismatch');
   const rows=(await db.query("SELECT key,value FROM settings WHERE key IN ('mtls_enforce','mtls_cert','mtls_private_key')")).rows;settings=Object.fromEntries(rows.map(r=>[r.key,r.value]));await db.query('ROLLBACK');
  }finally{db.release();}
  need(settings.mtls_enforce==='true'&&settings.mtls_cert&&settings.mtls_private_key?.startsWith('enc:v1:'),'policy_unavailable');
  const sealed=Buffer.from(settings.mtls_private_key!.slice(7),'base64');need(sealed.length>28&&sealed.length<16384,'policy_unavailable');
  const dec=createDecipheriv('aes-256-gcm',key,sealed.subarray(0,12));dec.setAuthTag(sealed.subarray(12,28));const secret=Buffer.concat([dec.update(sealed.subarray(28)),dec.final()]);
  let managedIds:string[]=[];
  try{
   const paths=configuredTrustPaths(e);need(paths,'policy_unavailable');
   const pin=loadRuntimeTrustConfig(paths!.file);
   const managed=new ManagedPeers(paths!.stateDirectory,pin,key);
   try{
    managedIds=managed.ids().filter(id=>managed.read(id).value.signingKid!==null);
   }finally{await managed.close();}
   transport=operatorTransport(pin.peers.map(peer=>peer.origin),settings.mtls_cert!,secret);
   registrationKey=Buffer.from(secret);
  }finally{secret.fill(0);}
  const clients=[e.SSO_BACKCHANNEL_V2_CLIENTS,...managedIds].join(',');
  catalogScope(p.peerIssuers,clients,account,()=>true);
  pq=await operatorRuntime('sso',init,key,transport.request,{issuer:e.ISSUER!,origin:new URL(e.ISSUER!).origin},e,
   origin=>createDirectoryTransport(origin,async()=>({cert:settings.mtls_cert!,key:registrationKey!.toString('utf8')})));
  const ids=catalogScope(p.peerIssuers,clients,account,id=>pq!.runtime.hasPeer(id));
  need(ids.length>0 || pq.runtime.hasPeer(account),'scope_mismatch');
  const proofs=createProofs({operationId:init.operationId,startedAt:init.startedAt,ssoIssuer:e.ISSUER!,runtime:pq.runtime,codec});
  return{identity:p,proofs,assertLive:pq.assertLive,scope:work=>withCatalogAttestation(pool,init.operationId,ids,work,ids.length===0?'account-only':undefined),access:async()=>{throw Error('operator_invalid_command');},close};
 }catch(error){await close().catch(()=>{});throw error;}
};
