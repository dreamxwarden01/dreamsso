import test from 'node:test';import assert from 'node:assert/strict';import {randomUUID} from 'node:crypto';
import {PostgresOutboxStore,type DestinationClaim} from '../src/events/outboxStore.js';
const id=randomUUID();
function fixture(mode:'rollback_tag'|'lost_and_rollback_failed'){
 let released:unknown='not-released';
 const db={async query(sql:string){
  if(sql==='COMMIT'){if(mode==='rollback_tag')return{command:'ROLLBACK',rows:[]};throw Error('synthetic_lost_commit');}
  if(sql==='ROLLBACK'&&mode==='lost_and_rollback_failed')throw Error('synthetic_rollback_failed');
  if(sql.includes('RETURNING failures'))return{rows:[{failures:0}]};
  if(sql.includes('SELECT events_uri'))return{rows:[{events_uri:'https://rp.invalid/events',disabled_at:null}]};
  if(sql.includes('kind AS type'))return{rows:[{id,type:'logout',payload:{},attempts:0,due:true}]};
  if(sql.includes('SELECT client_id FROM event_destinations'))return{rows:[{client_id:'rp'}]};
  return{rows:[],command:sql==='ROLLBACK'?'ROLLBACK':undefined};
 },release(value:unknown){released=value;}};
 const store=new PostgresOutboxStore({connect:async()=>db} as any);
 return{store,get released(){return released;}};
}
for(const operation of ['claim','settle'] as const)for(const mode of ['rollback_tag','lost_and_rollback_failed'] as const){
 test(`${operation} requires a real COMMIT and discards a failed rollback connection: ${mode}`,async()=>{
  const f=fixture(mode),claim:DestinationClaim={clientId:'rp',token:randomUUID(),uri:'https://rp.invalid/events',disabled:false,failures:0,events:[]};
  await assert.rejects(operation==='claim'?f.store.claim('rp'):f.store.settle(claim,[id],{kind:'delivered'}));
  assert.equal(f.released,mode==='lost_and_rollback_failed'?true:undefined);
 });
}
