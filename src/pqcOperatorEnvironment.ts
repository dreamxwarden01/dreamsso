import {createDirectoryTransport} from './directoryTransport.js';
import pg from 'pg';
import {operatorIdentity} from './ops/operatorIdentity.js';
import {createOperatorApplication,existingOperatorEnv,existingOperatorKek,operatorOrigin} from './pqc/operatorApplication.js';
import {lazyOperatorTransport} from './pqc/operatorTransport.js';
import {loadRuntimeTrustConfig} from './pqc/runtimeConfig.js';
import {requirePqc} from './pqc/errors.js';
import type {OperatorApplication} from './pqc/operatorCli.js';
/** Offline construction: SQL and TLS credentials are loaded only at first
 * directory request, with a dedicated read-only transaction and no app imports. */
export async function createOperatorEnvironment():Promise<OperatorApplication>{
 const env=existingOperatorEnv(['PQC_FRESH_INSTALL','ISSUER','KEY_ENCRYPTION_KEY','DATABASE_URL','SSO_BACKCHANNEL_V2_CLIENTS'],process.env,true);
 requirePqc(env.PQC_FRESH_INSTALL===undefined||env.PQC_FRESH_INSTALL==='1'&&env.PQC_REQUIRED==='1','operator_configuration_unavailable');
 const key=existingOperatorKek(env.KEY_ENCRYPTION_KEY);delete env.KEY_ENCRYPTION_KEY;
 let app:OperatorApplication|undefined;
 const loadIdentity=async()=>{
  requirePqc(app&&app.sealing.mode==='aes-256-gcm'&&env.DATABASE_URL,'operator_configuration_unavailable');
  const pin=loadRuntimeTrustConfig(app.paths.file),allowed=(env.SSO_BACKCHANNEL_V2_CLIENTS??'').split(',').map(x=>x.trim()).filter(Boolean);
  requirePqc(pin.peers.every(peer=>allowed.includes(peer.issuer)),'operator_protocol_required');
  const pool=new pg.Pool({connectionString:env.DATABASE_URL,max:1,connectionTimeoutMillis:5000,statement_timeout:5000,query_timeout:7000});pool.on('error',()=>{});
  let values:Record<string,string>={};
  try{const db=await pool.connect();try{await db.query('BEGIN READ ONLY');
   const target=(await db.query('SELECT current_database() AS database,current_schema() AS schema')).rows[0],expected=decodeURIComponent(new URL(env.DATABASE_URL).pathname.slice(1));
   requirePqc(expected&&target.database===expected&&target.schema==='public','operator_database_target');
   const rows=(await db.query("SELECT key,value FROM settings WHERE key IN ('mtls_enforce','mtls_cert','mtls_private_key')")).rows;
   values=Object.fromEntries(rows.map(row=>[row.key,row.value]));
  }finally{await db.query('ROLLBACK').catch(()=>{});db.release(true);}}finally{await pool.end();}
  return operatorIdentity(values,app.sealing.key,pin.peers.map(peer=>peer.origin));
 };
 const transport=lazyOperatorTransport(loadIdentity);
 const registration=(origin:string)=>createDirectoryTransport(origin,async()=>{
   const id=await loadIdentity();
   try{return id.mtls?{cert:id.cert,key:id.key.toString('utf8')}:null;}finally{id.dispose();}
 });
 try{
  requirePqc(env.ISSUER&&env.SSO_BACKCHANNEL_V2_CLIENTS?.trim(),'operator_protocol_required');
  app=createOperatorApplication({requirePqOnly:env.PQC_FRESH_INSTALL==='1',service:'sso',registration,env,origin:operatorOrigin(env.ISSUER),expectedIssuer:env.ISSUER,sealing:{mode:'aes-256-gcm',key},transport:transport.request,close:()=>transport.close()});return app;
 }catch(error){await transport.close();throw error;}finally{key.fill(0);}
}
