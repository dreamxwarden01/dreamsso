import test from 'node:test';import assert from 'node:assert/strict';import {randomUUID,createHash} from 'node:crypto';import {readFile} from 'node:fs/promises';import {once} from 'node:events';import type {AddressInfo} from 'node:net';import pg from 'pg';import express from 'express';
import {generateKeyPair,exportJWK,createLocalJWKSet} from 'jose';import * as codec from '../src/backchannel/protocolV2.js';
import {createProofs,AttestationError,type Proof} from '../src/ops/attestation.js';import {withCatalogAttestation} from '../src/ops/catalogAttestation.js';
import {normalizeRoleCatalog,catalogDigest} from '../src/backchannel/rolesSync.js';import {readAccessStateSnapshot} from '../src/backchannel/accessStateStore.js';import {createAccessStateV2Router,accessV2Body} from '../src/backchannel/accessStateV2.js';
const issue='https://sso.example.invalid',clientId='fixture-rp',code=(c:string)=>(e:unknown)=>e instanceof AttestationError&&e.code===c;
async function databaseHash(pool:pg.Pool,schema:string){const tables=(await pool.query("SELECT table_name FROM information_schema.tables WHERE table_schema=$1 AND table_type='BASE TABLE' ORDER BY table_name",[schema])).rows;const result:Record<string,string>={};for(const row of tables){assert.match(row.table_name,/^[a-z0-9_]+$/);const values=(await pool.query('SELECT to_jsonb(t) AS value FROM "'+row.table_name+'" t')).rows.map(r=>JSON.stringify(r.value)).sort();result[row.table_name]=createHash('sha256').update(JSON.stringify(values)).digest('hex');}return result;}
test('SSO operator comparison leaves every business table unchanged and shared locks do not block access-state HTTP',async t=>{
 const url=process.env.DREAMSSO_ROLE_SYNC_TEST_DATABASE_URL;if(!url||new URL(url).hostname!=='127.0.0.1')throw Error('Use disposable SQL runner.');
 const schema='attest_'+randomUUID().replaceAll('-',''),admin=new pg.Pool({connectionString:url}),pool=new pg.Pool({connectionString:url,max:8,options:'-c search_path='+schema+',public'});
 const operationId=randomUUID(),epoch=randomUUID(),authorityEpoch=randomUUID(),sub=randomUUID(),rp=await generateKeyPair('ML-DSA-65'),sso=await generateKeyPair('ML-DSA-65');
 const rpKeys=createLocalJWKSet({keys:[{...await exportJWK(rp.publicKey),kid:'rp'}]}),ssoKeys=createLocalJWKSet({keys:[{...await exportJWK(sso.publicKey),kid:'sso'}]});
 const runtime=(own:string)=>({issuer:own,async signer(){return{kind:'pq',algorithm:'ML-DSA-65',kid:own===issue?'sso':'rp',key:own===issue?sso.privateKey:rp.privateKey,permission:{mode:'pq_only'},assertCurrent(){}};},async verification(peer:string){return{algorithms:['ML-DSA-65'],keys:peer===issue?ssoKeys:rpKeys,assertCurrent(){},async metadataFor(h:any){return{algorithm:'ML-DSA-65',kid:h.kid,issuer:peer,revision:'1',policy:'pq_only'};}};}});
 const startedAt=Date.now(),source=createProofs({operationId,startedAt,ssoIssuer:issue,runtime:runtime(clientId),codec}),receiver=createProofs({operationId,startedAt,ssoIssuer:issue,runtime:runtime(issue),codec});
 const catalog={site_name:'Synthetic catalog',roles:[{role_id:2,name:'Member',level:10,is_system:true}],default_role:2,catalog_epoch:epoch,catalog_revision:'1'};
 const proof=async(payload:Record<string,unknown>=catalog)=>{const id=randomUUID();return receiver.verifyCatalog(await source.signCatalog(payload,id),clientId,id);};
 const app=express();app.use(codec.ACCESS_V2_PATH,accessV2Body);app.use(createAccessStateV2Router({issuer:()=>issue,protocol:()=>2,
  loadClient:async id=>(await pool.query('SELECT client_id,disabled_at FROM oauth_clients WHERE client_id=$1',[id])).rows[0]??null,
  verification:async()=>({keys:rpKeys,algorithms:['ML-DSA-65'],assertCurrent(){}}),readStates:async(id,ids)=>(await readAccessStateSnapshot(pool,id,ids)).states,
  readSnapshot:(id,ids)=>readAccessStateSnapshot(pool,id,ids),signReply:(request,snapshot)=>codec.signAccessReplyV2(request,snapshot,{issuer:issue,algorithm:'ML-DSA-65',kid:'sso',key:sso.privateKey})}));
 const server=app.listen(0,'127.0.0.1');await once(server,'listening');const origin='http://127.0.0.1:'+(server.address() as AddressInfo).port;
 try{
  await admin.query('CREATE EXTENSION IF NOT EXISTS citext WITH SCHEMA public');await admin.query('CREATE EXTENSION IF NOT EXISTS pgcrypto WITH SCHEMA public');await admin.query('CREATE SCHEMA '+schema);
  await pool.query((await readFile(new URL('../db/schema.sql',import.meta.url),'utf8')).replace(/^CREATE EXTENSION[^\n]*$/gm,''));
  await pool.query("INSERT INTO identities(sub,username,display_name) VALUES($1,'phase-d-user','Synthetic')",[sub]);
  await pool.query("INSERT INTO oauth_clients(client_id,name,redirect_uris) VALUES($1,$2,'{}')",[clientId,catalog.site_name]);
  await pool.query("INSERT INTO app_roles(client_id,role_id,name,level,is_system) VALUES($1,2,'Member',10,true)",[clientId]);
  await pool.query('INSERT INTO app_role_catalogs(client_id,default_role_id) VALUES($1,2)',[clientId]);
  await pool.query("INSERT INTO app_role_sync_state(client_id,catalog_mode,catalog_epoch,catalog_revision,catalog_digest,authority_epoch,authority_revision) VALUES($1,'revisioned',$2,1,$3,$4,9)",[clientId,epoch,catalogDigest(normalizeRoleCatalog(catalog)),authorityEpoch]);
  await pool.query("INSERT INTO invitation_codes(code,created_by_label,expires_at) VALUES('PHASED000001','Synthetic',now()+interval '1 day')");
  await pool.query("INSERT INTO event_outbox(id,kind,target_client_id,payload,status) VALUES($1,'roles.sync_request',$2,'{}','delivered')",[randomUUID(),clientId]);
  await t.test('same catalog is a no-op; ordinary signed access query completes while the shared role lock blocks writers',async()=>{
   const before=await databaseHash(pool,schema),accepted=await proof();
   const result=await withCatalogAttestation(pool,operationId,[clientId],async view=>{
    const comparison=await view.compare(accepted);assert.equal(comparison.roleCount,1);
    const held=await view.seal();assert.equal(held.count,1);assert.deepEqual(await view.seal(),held);
    const writer=await pool.connect();try{await writer.query('BEGIN');assert.equal((await writer.query('SELECT pg_try_advisory_xact_lock(1145624915) AS obtained')).rows[0].obtained,false);await writer.query('ROLLBACK');}finally{writer.release();}
    const query=await source.signQuery([sub]);const response=await fetch(origin+codec.ACCESS_V2_PATH,{method:'POST',headers:{'content-type':'application/jwt'},body:query,signal:AbortSignal.timeout(2000)});
    assert.equal(response.status,200);assert.equal((await source.verifyAccess(await response.text(),query,[sub])).count,1);return {privateSubject:sub};
   });assert.equal(result.count,1);assert.equal(JSON.stringify(result).includes(sub),false);assert.deepEqual(await databaseHash(pool,schema),before);
   assert.equal((await pool.query("SELECT invalidated_at FROM invitation_codes WHERE code='PHASED000001'")).rows[0].invalidated_at,null);
  });
  await t.test('bad proof and caught failures never produce a successful aggregate receipt',async()=>{
   const before=await databaseHash(pool,schema),valid=await proof();
   await assert.rejects(withCatalogAttestation(pool,operationId,[clientId],async view=>{await assert.rejects(view.compare(JSON.parse(JSON.stringify(valid)) as Proof),code('invalid_proof'));await view.compare(valid);}),code('scope_mismatch'));
   assert.deepEqual(await databaseHash(pool,schema),before);
  });
  await t.test('content differences, foreign lineage and locally higher counters stay unchanged and block release',async()=>{
   for(const [payload,wanted] of [[{...catalog,roles:[{role_id:2,name:'Other',level:10,is_system:true}]},'catalog_mismatch'],[{...catalog,catalog_epoch:randomUUID()},'authority_conflict']] as const){
    const before=await databaseHash(pool,schema),signed=await proof(payload);await assert.rejects(withCatalogAttestation(pool,operationId,[clientId],view=>view.compare(signed)),code(wanted));assert.deepEqual(await databaseHash(pool,schema),before);
   }
   await pool.query('UPDATE app_role_sync_state SET catalog_revision=2 WHERE client_id=$1',[clientId]);const before=await databaseHash(pool,schema),signed=await proof();
   await assert.rejects(withCatalogAttestation(pool,operationId,[clientId],view=>view.compare(signed)),code('source_behind'));assert.deepEqual(await databaseHash(pool,schema),before);
   await pool.query('UPDATE app_role_sync_state SET catalog_revision=1 WHERE client_id=$1',[clientId]);
  });
  await t.test('missing mirror rows are never recreated',async()=>{
   await pool.query('DELETE FROM app_role_catalogs WHERE client_id=$1',[clientId]);const before=await databaseHash(pool,schema),signed=await proof();
   await assert.rejects(withCatalogAttestation(pool,operationId,[clientId],view=>view.compare(signed)),code('missing_lineage'));assert.deepEqual(await databaseHash(pool,schema),before);
  });
 }finally{server.closeAllConnections();await new Promise<void>(resolve=>server.close(()=>resolve()));await pool.end();await admin.end();}
});
