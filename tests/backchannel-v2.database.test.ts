import { legacyVerificationPolicy } from '../src/signaturePolicy.js';
import test from 'node:test';
import assert from 'node:assert/strict';
import {randomUUID} from 'node:crypto';
import {readFile} from 'node:fs/promises';
import {once} from 'node:events';
import type {AddressInfo} from 'node:net';
import pg from 'pg';
import express from 'express';
import {generateKeyPair,exportJWK,createLocalJWKSet,SignJWT} from 'jose';
import {createEventReceiver} from '../src/backchannel/eventReceiver.js';
import {eventForm,EVENT_PATH} from '../src/backchannel/eventForm.js';
import {processIncomingEvents} from '../src/backchannel/rolesSync.js';
import {bindEventWireV2} from '../src/backchannel/eventWireV2.js';
import {createAccessStateV2Router,accessV2Body} from '../src/backchannel/accessStateV2.js';
import {readAccessStateSnapshot,readAccessStates} from '../src/backchannel/accessStateStore.js';
import {PostgresOutboxStore,insertEvents,deliverDestination,type DeliveryDependencies} from '../src/events/outboxStore.js';
import {signEventsV2,verifyEventsV2,signReceiptV2,verifyReceiptV2,receiptTokenFromResponse,
 signAccessQueryV2,signAccessReplyV2,verifyAccessReplyV2,ACCESS_V2_PATH,ProtocolV2Error,type WireEvent} from '../src/backchannel/protocolV2.js';

const issuer='https://sso.example.invalid';
const catalog=(revision:string,epoch:string,defaultRole:number|null=2)=>({site_name:'Synthetic RP',default_role:defaultRole,
 roles:[{role_id:1,name:'Administrator',level:1,is_system:true},{role_id:2,name:'Member',level:10,is_system:true}],catalog_epoch:epoch,catalog_revision:revision});
const deferred=()=>{let resolve!:()=>void;const promise=new Promise<void>(r=>{resolve=r;});return{promise,resolve};};

test('real PostgreSQL v2 receipts, immutable wire identity, outbox settlement and signed access snapshots',async t=>{
 const databaseUrl=process.env.DREAMSSO_ROLE_SYNC_TEST_DATABASE_URL,redisUrl=process.env.DREAMSSO_AUTH_TEST_REDIS_URL;
 if(!databaseUrl||!redisUrl)throw Error('Use the isolated backchannel-v2 database runner.');
 const dbAddress=new URL(databaseUrl),redisAddress=new URL(redisUrl);
 if(dbAddress.hostname!=='127.0.0.1'||dbAddress.pathname!=='/dreamsso_role_sync_test'||redisAddress.hostname!=='127.0.0.1'||redisAddress.pathname!=='/15')throw Error('Generated loopback fixtures are required.');
 process.env.DOTENV_CONFIG_PATH='/dev/null';process.env.DATABASE_URL=databaseUrl;process.env.REDIS_URL=redisUrl;
 const {withRoleTransaction,ensureRoleSyncState,publishRoleChanges}=await import('../src/rbac/roleChanges.js');
 const {clientKeySet}=await import('../src/clientKeys.js');
 const {setClientEnabled,reconcileChangedEndpoint,recoverClientDelivery,readClientDelivery}=await import('../src/events/clientDelivery.js');
 const {pool:unusedPool}=await import('../src/db.js');const{redis}=await import('../src/redis.js');
 const schema='backchannel_v2_'+randomUUID().replaceAll('-',''),admin=new pg.Pool({connectionString:databaseUrl,max:2});
 const pool=new pg.Pool({connectionString:databaseUrl,max:10,options:`-c search_path=${schema},public`,application_name:schema});
 const sso=await generateKeyPair('EdDSA'),rp=await generateKeyPair('EdDSA'),untrusted=await generateKeyPair('EdDSA');
 const ssoJwk={...await exportJWK(sso.publicKey),kid:'sso-fixture'},rpJwk={...await exportJWK(rp.publicKey),kid:'rp-fixture'};
 const ssoKeys=createLocalJWKSet({keys:[ssoJwk]}),rpKeys=createLocalJWKSet({keys:[rpJwk]});
 const ssoSigner={algorithm:'EdDSA',issuer,kid:ssoJwk.kid,key:sso.privateKey};
 let clock=Date.now(),fault:'none'|'hold'|'rollback'|'lost'|'discard'='none',entered=deferred(),release=deferred(),wakes=0;
 const protocols=new Map<string,1|2>();let queryFailure:'none'|'sql'|'expired'|'disabled'='none';
 const faultPool=(mode:typeof fault,observation?:{pid?:number;released?:unknown})=>{
  let armed=true;return new Proxy(pool,{get(target,name){
   if(name==='connect')return async()=>{const connection=await target.connect();if(observation)observation.pid=Reflect.get(connection,'processID') as number;return new Proxy(connection,{get(db,key){
    if(key==='release')return(value?:boolean|Error)=>{if(observation)observation.released=value;return db.release(value);};
    if(key==='query')return async(...args:unknown[])=>{
     if(args[0]==='ROLLBACK'&&mode==='discard')throw Error('Synthetic rollback dispatch failure.');
     if(args[0]==='COMMIT'&&armed){armed=false;
      if(mode==='discard')throw Error('Synthetic commit dispatch failure.');
      if(mode==='hold'){entered.resolve();await release.promise;}
      if(mode==='rollback'){try{await db.query('SELECT 1/0');}catch{}return db.query('COMMIT');}
      if(mode==='lost'){await db.query('COMMIT');throw Error('Synthetic commit reply lost.');}
     }
     return(db.query as(...values:unknown[])=>unknown)(...args);
    };
    const value=Reflect.get(db,key);return typeof value==='function'?value.bind(db):value;
   }});};
   const value=Reflect.get(target,name);return typeof value==='function'?value.bind(target):value;
  }});
 };
 const loadClient=async(id:string)=>{const{rows}=await pool.query('SELECT client_id,jwks,jwks_uri,disabled_at FROM oauth_clients WHERE client_id=$1',[id]);return rows[0]??null;};
 const app=express();app.use(EVENT_PATH,eventForm);app.use(ACCESS_V2_PATH,accessV2Body);
 app.use(createEventReceiver({issuer:()=>issuer,protocol:id=>protocols.get(id)??2,loadClient,verification:(client,context)=>{const keys=clientKeySet(client,context);return keys?legacyVerificationPolicy(keys):null;},now:()=>clock,
  process:(client,time,events,version)=>{const chosen=fault;fault='none';return withRoleTransaction(async(db:pg.PoolClient)=>{
   if(version===2)await bindEventWireV2(db,client,events);
   await processIncomingEvents(db,client,time,events,{ensureRoleSyncState,publishRoleChanges},()=>clock);
  },chosen==='none'?pool:faultPool(chosen),version===2);},
  signReceipt:(binding,result,code)=>signReceiptV2(binding,ssoSigner,result,code,clock),afterCommit:()=>{wakes++;}}));
 app.use(createAccessStateV2Router({issuer:()=>issuer,protocol:id=>protocols.get(id)??2,loadClient,verification:(client,context)=>{const keys=clientKeySet(client,context);return keys?legacyVerificationPolicy(keys):null;},now:()=>new Date(clock),
  readStates:(client,ids)=>readAccessStates(pool,client,ids),readSnapshot:async(client,ids)=>{
   if(queryFailure==='sql')await pool.query('SELECT 1/0');
   if(queryFailure==='disabled')await pool.query('UPDATE oauth_clients SET disabled_at=now() WHERE client_id=$1',[client]);
   const snapshot=await readAccessStateSnapshot(pool,client,ids);if(queryFailure==='expired')clock+=131000;return snapshot;
  },signReply:(binding,snapshot)=>signAccessReplyV2(binding,snapshot,ssoSigner,clock)}));
 const server=app.listen(0,'127.0.0.1');await once(server,'listening');const origin='http://127.0.0.1:'+(server.address() as AddressInfo).port;
 const rpApp=express();rpApp.use(express.urlencoded({extended:false,limit:'270kb',parameterLimit:1}));
 let rpMode:'204'|'forged'|'lost'|'valid'|'poison'='valid';const remoteSeen=new Map<string,number>(),received:WireEvent[][]=[];
 rpApp.post('/events/:client',async(req,res)=>{
  try{
   const client=String(req.params.client),binding=await verifyEventsV2(String(req.body.event_token),ssoKeys,{algorithms:['EdDSA'],issuer,audience:client,now:clock});received.push(binding.events);
   if(rpMode==='204'){res.status(204).end();return;}
   const rejected=rpMode==='poison'&&binding.events.some(e=>e.payload.poison===true);
   if(!rejected)for(const e of binding.events)if(!remoteSeen.has(e.id))remoteSeen.set(e.id,1);
   const receipt=await signReceiptV2(binding,{algorithm:'EdDSA',issuer:client,kid:rpJwk.kid,key:rpMode==='forged'?untrusted.privateKey:rp.privateKey},rejected?'rejected':'completed',rejected?'invalid_event':undefined,clock);
   if(rpMode==='lost'){res.destroy();return;}res.json({receipt_token:receipt});
  }catch{res.status(503).json({error:'fixture_unavailable'});}
 });
 const rpServer=rpApp.listen(0,'127.0.0.1');await once(rpServer,'listening');const rpOrigin='http://127.0.0.1:'+(rpServer.address() as AddressInfo).port;
 const client=async(name:string)=>{await pool.query("INSERT INTO oauth_clients(client_id,name,redirect_uris,events_uri,jwks) VALUES($1,$1,'{}',$2,$3)",[name,rpOrigin+'/events/'+name,{keys:[rpJwk]}]);return name;};
 const event=(payload:Record<string,unknown>,id=randomUUID()):WireEvent=>({id,type:'roles.sync',payload});
 const requestToken=(id:string,events:WireEvent[])=>signEventsV2(events,{algorithm:'EdDSA',issuer:id,kid:rpJwk.kid,key:rp.privateKey},issuer,clock);
 const send=async(id:string,events:WireEvent[])=>{const token=await requestToken(id,events),response=await fetch(origin+EVENT_PATH,{method:'POST',body:new URLSearchParams({event_token:token})});return{token,response};};
 const receipt=async(id:string,token:string,response:Response)=>verifyReceiptV2(await receiptTokenFromResponse(response),token,ssoKeys,{algorithms:['EdDSA'],issuer,audience:id,now:clock});
 const rows=async(table:string,id:string)=>(await pool.query(`SELECT * FROM ${table} WHERE ${table==='processed_events'||table==='processed_events_v2_wire'?'source':'client_id'}=$1`,[id])).rows;
 const store=new PostgresOutboxStore(pool);
 const delivery:DeliveryDependencies={store,protocol:()=>2,random:()=>0,
  sign:(destination,events)=>signEventsV2(events,ssoSigner,destination,clock),
  send:async(uri,token,destination)=>{
   const response=await fetch(uri,{method:'POST',redirect:'manual',body:new URLSearchParams({event_token:token}),signal:AbortSignal.timeout(2000)});
   const ack=await receiptTokenFromResponse(response),registered=await loadClient(destination);assert.ok(registered);
   const keys=clientKeySet(registered,{operation:'events'});assert.ok(keys);
   return verifyReceiptV2(ack,token,keys,{algorithms:['EdDSA'],issuer:destination,audience:issuer,now:clock});
  }};
 const enqueue=async(id:string,events:WireEvent[])=>{const db=await pool.connect();try{await db.query('BEGIN');await insertEvents(db,id,events);await db.query('COMMIT');}catch(e){await db.query('ROLLBACK');throw e;}finally{db.release();}};
 const due=async(id:string)=>{await pool.query("UPDATE event_outbox SET next_attempt_at=now()-interval '1 second' WHERE target_client_id=$1 AND status='pending'",[id]);await pool.query("UPDATE event_destinations SET next_attempt_at=now()-interval '1 second' WHERE client_id=$1",[id]);};
 const outbox=async(id:string)=>(await pool.query('SELECT id,payload,status,attempts,last_error_code FROM event_outbox WHERE target_client_id=$1 ORDER BY sequence',[id])).rows;
 try{
  await redis.ping();await admin.query('CREATE EXTENSION IF NOT EXISTS citext WITH SCHEMA public');await admin.query('CREATE EXTENSION IF NOT EXISTS pgcrypto WITH SCHEMA public');await admin.query('CREATE SCHEMA '+schema);
  await pool.query((await readFile(new URL('../db/schema.sql',import.meta.url),'utf8')).replace(/^CREATE EXTENSION[^\n]*$/gm,''));
  for(const file of ['001-role-event-consistency.sql','003-account-status-authority.sql','004-event-delivery-recovery.sql','010-backchannel-v2-wire.sql'])await pool.query(await readFile(new URL('../db/migrations/'+file,import.meta.url),'utf8'));
  const seed=randomUUID();await pool.query("INSERT INTO identities(sub,username,display_name) VALUES($1,'fixture-seed','Synthetic seed')",[seed]);

  await t.test('signed completed receipt waits for actual PostgreSQL COMMIT',async()=>{
   const id=await client('commit'),epoch=randomUUID(),e=event(catalog('1',epoch));fault='hold';entered=deferred();release=deferred();
   let settled=false;const pending=send(id,[e]).then(value=>{settled=true;return value;});await entered.promise;
   assert.equal((await rows('processed_events',id)).length,0);assert.equal((await rows('app_role_catalogs',id)).length,0);assert.equal(settled,false);
   release.resolve();const {token,response}=await pending;assert.equal(response.status,200);assert.equal((await receipt(id,token,response)).result,'completed');
   assert.equal((await rows('processed_events',id)).length,1);assert.equal((await rows('processed_events_v2_wire',id)).length,1);assert.equal((await rows('app_role_sync_state',id))[0].catalog_revision,'1');
  });
  await t.test('COMMIT returning ROLLBACK cannot create a receipt or leave domain/wire effects',async()=>{
   const id=await client('rollback'),e=event(catalog('1',randomUUID())),before=wakes;fault='rollback';const first=await send(id,[e]);assert.equal(first.response.status,503);assert.equal(Object.hasOwn(await first.response.json() as object,'receipt_token'),false);
   assert.equal(wakes,before);assert.equal((await rows('processed_events',id)).length,0);assert.equal((await rows('processed_events_v2_wire',id)).length,0);assert.equal((await rows('app_role_catalogs',id)).length,0);
   const retry=await send(id,[e]);assert.equal((await receipt(id,retry.token,retry.response)).result,'completed');
  });
  await t.test('unknown committed reply yields no ACK; fresh same-event delivery is idempotently acknowledged',async()=>{
   const id=await client('lost'),e=event(catalog('1',randomUUID()));fault='lost';const first=await send(id,[e]);assert.equal(first.response.status,503);
   const prior=(await rows('processed_events',id))[0],stateBefore=(await rows('app_role_sync_state',id))[0],outBefore=await outbox(id);assert.ok(prior);
   const retry=await send(id,[e]);assert.notEqual(retry.token,first.token);const ack=await receiptTokenFromResponse(retry.response);
   assert.equal((await verifyReceiptV2(ack,retry.token,ssoKeys,{algorithms:['EdDSA'],issuer,audience:id,now:clock})).result,'completed');await assert.rejects(verifyReceiptV2(ack,first.token,ssoKeys,{algorithms:['EdDSA'],issuer,audience:id,now:clock}));
   assert.ok((await rows('processed_events',id))[0].payload_digest.equals(prior.payload_digest));assert.equal((await rows('app_role_sync_state',id))[0].authority_revision,stateBefore.authority_revision);assert.equal((await outbox(id)).length,outBefore.length);
  });
  await t.test('v1 normalized domain receipt survives v2 upgrade; exact v2 ignored fields become immutable',async()=>{
   const id=await client('upgrade'),payload={...catalog('1',randomUUID()),ignored:'legacy'},e=event(payload);protocols.set(id,1);
   const token=await new SignJWT({events:[e]}).setProtectedHeader({alg:'EdDSA',typ:'events+jwt',kid:rpJwk.kid}).setIssuer(id).setAudience(issuer).setIssuedAt(Math.floor(clock/1000)).setExpirationTime(Math.floor(clock/1000)+120).setJti(randomUUID()).sign(rp.privateKey);
   assert.equal((await fetch(origin+EVENT_PATH,{method:'POST',body:new URLSearchParams({event_token:token})})).status,204);const before=(await rows('processed_events',id))[0].payload_digest;assert.equal((await rows('processed_events_v2_wire',id)).length,0);
   protocols.set(id,2);const upgraded={...e,payload:{...payload,ignored:'first-v2'}};const first=await send(id,[upgraded]);assert.equal((await receipt(id,first.token,first.response)).result,'completed');assert.ok((await rows('processed_events',id))[0].payload_digest.equals(before));
   const changed=await send(id,[{...upgraded,payload:{...upgraded.payload,ignored:'changed'}}]);assert.equal((await receipt(id,changed.token,changed.response)).errorCode,'event_conflict');assert.ok((await rows('processed_events',id))[0].payload_digest.equals(before));
  });
  await t.test('immutable ID conflict rolls back fresh neighboring wire bindings and catalog effects',async()=>{
   const id=await client('identity-conflict'),epoch=randomUUID(),e=event(catalog('1',epoch));let response=await send(id,[e]);await receipt(id,response.token,response.response);
   const neighbor=event(catalog('2',epoch,1));response=await send(id,[neighbor,{...e,payload:{...e.payload,ignored:true}}]);assert.equal((await receipt(id,response.token,response.response)).errorCode,'event_conflict');
   assert.equal((await pool.query('SELECT 1 FROM processed_events_v2_wire WHERE source=$1 AND id=$2',[id,neighbor.id])).rowCount,0);assert.equal((await pool.query('SELECT 1 FROM processed_events WHERE source=$1 AND id=$2',[id,neighbor.id])).rowCount,0);assert.equal((await rows('app_role_sync_state',id))[0].catalog_revision,'1');
  });
  await t.test('catalog epoch/order conflicts are unsigned retryable failures while valid stale reports complete',async()=>{
   const id=await client('state-conflict'),epoch=randomUUID(),first=await send(id,[event(catalog('2',epoch))]);await receipt(id,first.token,first.response);
   for(const payload of [catalog('2',epoch,1),catalog('3',randomUUID()),{roles:catalog('1',epoch).roles,default_role:2}]){
    const e=event(payload),result=await send(id,[e]);assert.equal(result.response.status,503);assert.equal(Object.hasOwn(await result.response.json() as object,'receipt_token'),false);assert.equal((await pool.query('SELECT 1 FROM processed_events_v2_wire WHERE source=$1 AND id=$2',[id,e.id])).rowCount,0);
   }
   const stale=await send(id,[event(catalog('1',epoch,1))]);assert.equal((await receipt(id,stale.token,stale.response)).result,'completed');assert.equal((await rows('app_role_catalogs',id))[0].default_role_id,2);
  });
  await t.test('v2 wire identity survives the existing seven-day legacy inbox cleanup',async()=>{
   const id=await client('retention'),e=event({...catalog('1',randomUUID()),extra:'bound'});const first=await send(id,[e]);await receipt(id,first.token,first.response);
   await pool.query("UPDATE processed_events SET processed_at=now()-interval '8 days' WHERE source=$1",[id]);await pool.query("DELETE FROM processed_events WHERE (source,id) IN (SELECT source,id FROM processed_events WHERE processed_at<now()-interval '7 days' LIMIT 1000)");
   assert.equal((await rows('processed_events',id)).length,0);assert.equal((await rows('processed_events_v2_wire',id)).length,1);
   const changed=await send(id,[{...e,payload:{...e.payload,extra:'changed'}}]);assert.equal((await receipt(id,changed.token,changed.response)).errorCode,'event_conflict');
   const replay=await send(id,[e]);assert.equal((await receipt(id,replay.token,replay.response)).result,'completed');assert.equal((await rows('processed_events',id)).length,1);
  });
  await t.test('real outbox retains 204, forged ACK and lost reply until a valid bound retry settles',async()=>{
   const id=await client('outbox-retry'),e:WireEvent={id:randomUUID(),type:'logout',payload:{sub:seed,sid:randomUUID()}};await enqueue(id,[e]);
   for(const mode of ['204','forged','lost'] as const){rpMode=mode;await due(id);assert.equal(await deliverDestination(delivery,id),false);assert.equal((await outbox(id))[0].status,'pending');}
   rpMode='valid';await due(id);assert.equal(await deliverDestination(delivery,id),true);const saved=(await outbox(id))[0];assert.equal(saved.status,'delivered');assert.equal(saved.id,e.id);assert.deepEqual(saved.payload,e.payload);assert.equal(remoteSeen.get(e.id),1);
  });
  await t.test('signed batch NACK isolates without charging or delaying a healthy neighbor already at attempt49',async()=>{
   const id=await client('outbox-split'),events=[false,true,false].map(poison=>({id:randomUUID(),type:'test.event',payload:{poison}}));await enqueue(id,events);rpMode='poison';const before=received.length;
   await pool.query('UPDATE event_outbox SET attempts=49 WHERE id=$1',[events[2].id]);await pool.query('UPDATE event_destinations SET failures=12 WHERE client_id=$1',[id]);
   assert.equal(await deliverDestination(delivery,id),false);
   const split=(await pool.query('SELECT status,attempts,next_attempt_at<=clock_timestamp() AS due FROM event_outbox WHERE target_client_id=$1 ORDER BY sequence',[id])).rows;
   assert.deepEqual(split.map(e=>e.status),['pending','pending','pending']);assert.deepEqual(split.map(e=>e.attempts),[1,1,49]);assert.ok(split.every(e=>e.due));
   const destination=(await pool.query('SELECT failures,next_attempt_at<=clock_timestamp() AS due FROM event_destinations WHERE client_id=$1',[id])).rows[0];assert.equal(destination.failures,12);assert.equal(destination.due,true);
   // No fixture clock/SQL rescheduling here: isolation must be immediately due.
   assert.equal(await deliverDestination(delivery,id),true);assert.equal(await deliverDestination(delivery,id),false);assert.equal(await deliverDestination(delivery,id),true);
   const saved=await outbox(id);assert.deepEqual(saved.map(e=>e.status),['delivered','dead','delivered']);assert.equal(saved[1].last_error_code,'peer_rejected_invalid_event');assert.equal(saved[2].attempts,49);assert.deepEqual(saved.map(e=>e.id),events.map(e=>e.id));assert.deepEqual(received.slice(before).map(e=>e.length),[3,1,1,1]);assert.equal((await store.destinations()).includes(id),false);
  });
  await t.test('local permanent batch encoding failure isolates without sending or exhausting an attempt49 neighbor',async()=>{
   const id=await client('encoding-split'),events=[{id:randomUUID(),type:'test.event',payload:{value:1}},{id:randomUUID(),type:'test.event',payload:{value:Number.MAX_SAFE_INTEGER+1}},{id:randomUUID(),type:'test.event',payload:{value:2}}];await enqueue(id,events);rpMode='valid';
   await pool.query('UPDATE event_outbox SET attempts=49 WHERE id=$1',[events[2].id]);const before=received.length;
   const strict={...delivery,permanentEncodingFailure:(error:unknown)=>error instanceof ProtocolV2Error&&['payload_bounds','invalid_json','invalid_events','invalid_token'].includes(error.code)};
   assert.equal(await deliverDestination(strict,id),false);assert.equal(received.length,before);assert.deepEqual((await outbox(id)).map(e=>[e.status,e.attempts]),[['pending',1],['pending',1],['pending',49]]);
   assert.equal(await deliverDestination(strict,id),true);assert.equal(await deliverDestination(strict,id),false);assert.equal(await deliverDestination(strict,id),true);
   const result=await outbox(id);assert.deepEqual(result.map(e=>e.status),['delivered','dead','delivered']);assert.equal(result[1].last_error_code,'event_encoding_invalid');assert.equal(result[2].attempts,49);
  });
  await t.test('outbox claim and settlement require actual COMMIT and recover unknown committed outcomes safely',async()=>{
   const id=await client('store-commit'),e={id:randomUUID(),type:'test.event',payload:{}};await enqueue(id,[e]);
   await assert.rejects(new PostgresOutboxStore(faultPool('rollback')).claim(id));assert.equal((await rows('event_destinations',id))[0].lease_token,null);
   await assert.rejects(new PostgresOutboxStore(faultPool('lost')).claim(id));assert.ok((await rows('event_destinations',id))[0].lease_token);assert.equal(await store.claim(id),null);
   await pool.query("UPDATE event_destinations SET lease_until=clock_timestamp()-interval '1 second' WHERE client_id=$1",[id]);const claim=await store.claim(id);assert.ok(claim);
   await assert.rejects(new PostgresOutboxStore(faultPool('rollback')).settle(claim,[e.id],{kind:'delivered'}));assert.equal((await outbox(id))[0].status,'pending');
   await assert.rejects(new PostgresOutboxStore(faultPool('lost')).settle(claim,[e.id],{kind:'delivered'}));assert.equal((await outbox(id))[0].status,'delivered');assert.equal((await rows('event_destinations',id))[0].lease_token,null);assert.equal(await store.claim(id),null);
  });
  await t.test('failed rollback discards the actual PostgreSQL connection and cannot leak an open outbox transaction',async()=>{
   for(const operation of ['claim','settle'] as const){
    const id=await client('discard-'+operation),e={id:randomUUID(),type:'test.event',payload:{}};await enqueue(id,[e]);
    const claim=operation==='settle'?await store.claim(id):null,observation:{pid?:number;released?:unknown}={};const broken=new PostgresOutboxStore(faultPool('discard',observation));
    await assert.rejects(operation==='claim'?broken.claim(id):broken.settle(claim!,[e.id],{kind:'delivered'}));assert.equal(observation.released,true);assert.ok(Number.isInteger(observation.pid));
    let closed=false;for(let i=0;i<80;i++){if(!(await admin.query('SELECT 1 FROM pg_stat_activity WHERE pid=$1',[observation.pid])).rowCount){closed=true;break;}await new Promise(resolve=>setTimeout(resolve,10));}assert.ok(closed);
    assert.equal((await outbox(id))[0].status,'pending');const recovered=claim??await store.claim(id);assert.ok(recovered);assert.equal(await store.settle(recovered,[e.id],{kind:'delivered'}),true);
   }
  });
  await t.test('automatic client enable and endpoint reconciliation preserve a signed logout rejection until explicit recovery',async()=>{
   for(const [index,reason]of ['peer_rejected_invalid_event','event_encoding_invalid'].entries()){
   const id=await client('recovery-policy-'+index),e={id:randomUUID(),type:'logout',payload:{sub:seed,sid:randomUUID()}};await enqueue(id,[e]);const claim=await store.claim(id);assert.ok(claim);await store.settle(claim,[e.id],{kind:'dead',code:reason});
   await withRoleTransaction(db=>setClientEnabled(db,id,false),pool,true);await withRoleTransaction(db=>setClientEnabled(db,id,true),pool,true);
   let row=(await outbox(id)).find(row=>row.id===e.id);assert.equal(row?.status,'dead');assert.equal(row?.last_error_code,reason);
   await withRoleTransaction(async db=>{await db.query('UPDATE oauth_clients SET events_uri=$2 WHERE client_id=$1',[id,rpOrigin+'/events/'+id+'?updated=1']);await reconcileChangedEndpoint(db,id);},pool,true);
   row=(await outbox(id)).find(row=>row.id===e.id);assert.equal(row?.status,'dead');assert.equal(row?.last_error_code,reason);
   assert.deepEqual((await readClientDelivery(pool,id)).logout_failures,{total:1,manual:1,invalid:0});
   const result=await withRoleTransaction(db=>recoverClientDelivery(db,id,seed,randomUUID()),pool,true);assert.equal(result.logout_requeued,1);
   assert.deepEqual((await readClientDelivery(pool,id)).logout_failures,{total:0,manual:0,invalid:0});
   row=(await outbox(id)).find(row=>row.id===e.id);assert.equal(row?.status,'pending');assert.equal(row?.last_error_code,null);assert.deepEqual(row?.payload,e.payload);
   }
  });
  await t.test('signed POST snapshot uses real PostgreSQL role/status resolution and full request ordering',async()=>{
   const id=await client('query'),epoch=randomUUID();const registered=await send(id,[event(catalog('1',epoch))]);await receipt(id,registered.token,registered.response);
   const active=randomUUID(),denied=randomUUID(),disabled=randomUUID(),locked=randomUUID(),deleted=randomUUID();
   for(const [index,sub]of [active,denied,disabled,locked,deleted].entries())await pool.query('INSERT INTO identities(sub,username,display_name) VALUES($1,$2::text,$2::text)',[sub,'query-user-'+index]);
   await pool.query('INSERT INTO user_app_role_overrides(user_sub,client_id,app_role_id) VALUES($1,$2,NULL)',[denied,id]);await pool.query("UPDATE identities SET status='disabled' WHERE sub=$1",[disabled]);await pool.query("UPDATE identities SET status='locked' WHERE sub=$1",[locked]);await pool.query('UPDATE identities SET deleted_at=now() WHERE sub=$1',[deleted]);
   const subjects=[denied,disabled,randomUUID(),active,locked,deleted,...Array.from({length:94},()=>randomUUID())];
   const token=await signAccessQueryV2(subjects,{algorithm:'EdDSA',issuer:id,kid:rpJwk.kid,key:rp.privateKey},issuer,clock),response=await fetch(origin+ACCESS_V2_PATH,{method:'POST',headers:{'content-type':'application/jwt'},body:token});assert.equal(response.status,200);assert.equal(response.headers.get('X-DreamSSO-Authority-Epoch'),null);
   const snapshot=await verifyAccessReplyV2(await response.text(),token,ssoKeys,{algorithms:['EdDSA'],issuer,audience:id,now:clock});const states=snapshot.subjects as Array<{sub:string;account:{status:string};rp:{role_source:string};allowed:boolean}>;
   assert.deepEqual(states.map(s=>s.sub),subjects);assert.deepEqual(states.slice(0,6).map(s=>s.account.status),['active','disabled','not_found','active','locked','deleted']);assert.deepEqual(states.slice(0,6).map(s=>s.allowed),[false,false,false,true,false,false]);assert.equal(states[0].rp.role_source,'override');
   const authority=(await rows('app_role_sync_state',id))[0];assert.deepEqual(snapshot.authority,{epoch:authority.authority_epoch,revision:authority.authority_revision});
   for(const mode of ['sql','disabled','expired'] as const){
    const savedClock=clock;queryFailure=mode;const query=await signAccessQueryV2([active],{algorithm:'EdDSA',issuer:id,kid:rpJwk.kid,key:rp.privateKey},issuer,clock);const failure=await fetch(origin+ACCESS_V2_PATH,{method:'POST',headers:{'content-type':'application/jwt'},body:query});assert.equal(failure.status,503);assert.match(failure.headers.get('content-type')!,/application\/json/);queryFailure='none';clock=savedClock;await pool.query('UPDATE oauth_clients SET disabled_at=NULL WHERE client_id=$1',[id]);
   }
  });
 }finally{
  release.resolve();server.closeAllConnections();rpServer.closeAllConnections();await Promise.all([new Promise<void>(resolve=>server.close(()=>resolve())),new Promise<void>(resolve=>rpServer.close(()=>resolve()))]);
  await pool.end();await unusedPool.end();await redis.quit();await admin.query('DROP SCHEMA IF EXISTS '+schema+' CASCADE');await admin.end();
 }
});
