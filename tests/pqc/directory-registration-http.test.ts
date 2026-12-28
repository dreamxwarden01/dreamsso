import test from 'node:test';
import assert from 'node:assert/strict';
import {compileFunction} from 'node:vm';
import {readFileSync} from 'node:fs';
import crypto from 'node:crypto';
import path from 'node:path';
import express from 'express';
import ts from 'typescript';
import {material} from './fixtures.js';
import * as enrollment from '../../src/directoryEnrollment.js';
import * as normalize from '../../src/clientNormalize.js';
import * as display from '../../src/appDisplay.js';
import {bootstrapFingerprint} from '../../src/pqc/bootstrap.js';
import {operationId} from '../../src/pqc/preparedRotation.js';
import {signTransition} from '../../src/pqc/rootTransition.js';
import * as replacement from '../../src/rootReplacement.js';
import {forgetLogoutRecipient} from '../../src/oidc/sessionRevocation.js';

const file=new URL('../../src/routes/admin.ts',import.meta.url);
const source=ts.transpileModule(readFileSync(file,'utf8'),{compilerOptions:{
  target:ts.ScriptTarget.ES2022,module:ts.ModuleKind.CommonJS,esModuleInterop:true,
}}).outputText;
const compile=compileFunction(source,['exports','require','process']);
const id='synthetic',origin='https://app.example.invalid',actor='aa133970-529f-4588-8b59-08e66c7afecf';
const draft={client_id:id,name:'Synthetic',hostname:'app.example.invalid',redirect_paths:['/login/callback'],
  events_path:'/events',allowed_scopes:['openid'],entry_policy:'opt_in',is_first_party:true};
const clients='/admin/api/clients',reviewPath=clients+'/directory/review',detail=clients+'/'+id;
const csrf='test-csrf', issuer='https://login.example.invalid';
const replacePreview=detail+'/directory/review', replacePath=detail+'/directory/replace';
const keysPath='/admin/api/keys', rotatePath=keysPath+'/rotate', revokePath=keysPath+'/revoke';
type HttpReply={status:number;body:any};

async function fixture(legacy=false){
  const original=await material(), key=original.directoryPublic;
  const oldPin={issuer:id,origin,anchor:{issuer:id,epoch:'1',publicKey:key}};
  const keyId=original.operationalPublic.kid;
  const directoryRoot={issuer,fingerprint:bootstrapFingerprint({...oldPin.anchor,issuer}),epoch:'1',
    jwks_uri:issuer+'/pq-directory/v2/jwks',algorithm:'ML-DSA-87'};
  const serviceKeys={profile:'pq',issuer,directoryRoot,emergencyAvailable:true,rollout:null as any,
    keys:[{kid:keyId,alg:'ML-DSA-65',status:'active'}]};
  const input={...draft,directory:{mode:'paste',jwks:key}};
  const state={authorized:true,fresh:true,validSession:true,invalidateAfterProof:false,ready:false,reads:0,
    confirmed:0,registrationCleanups:0,removals:0,holds:0,suspensions:0,resumed:0,duringProof:()=>{},
    fetched:{keys:[key]} as unknown,pin:oldPin,replacements:0,rotations:0,
    records:[] as string[],audit:[] as Array<{target:string,action:string,detail:any}>,
    beforeSwitch:()=>{},beforeRotation:()=>{},beforePrepare:()=>{},legacyBusy:false,rotationError:null as string|null,failStatus:false,sessionIds:['synthetic-1','synthetic-2'],
    scheduled:[] as string[],failInsert:false,failEnable:false,loseReply:false,locked:false,client:null as any,peer:null as any};
  const held=new Map<string,string>([['admin:csrf:session',csrf]]);
  const redis={async get(key:string){return held.get(key)??null;},
   async set(key:string,value:string){held.set(key,value);return 'OK';},
   async eval(script:string,_n:number,key:string,old:string,value:string){
    if(script.includes('INCR'))return 1;
    if(held.get(key)!==old)return 0;
    held.set(key,value);return 1;
   }};
  const runtime={
    peerIds(){return state.peer?[id]:[];},hasPeer(){return !!state.peer&&state.peer.state!=='removed';},
    peerOrigin(){return origin;},isManagedPeer(){return !!state.peer;},
    async enrollPeer(pin:any,subject:string,guard:()=>Promise<void>){
     state.duringProof();await guard();
     assert.equal(subject,actor);assert.equal(pin.origin,origin);state.confirmed++;
     state.peer={issuer:id,origin,ready:state.ready,state:'active',fingerprint:bootstrapFingerprint(pin.anchor),
       managed:true,replaceable:true,anchorEpoch:pin.anchor.epoch,trustGeneration:'1'};
     return {ready:state.ready};
    },
    async peerStatus(){return state.peer;},
    peerPin(chosen:string){assert.equal(chosen,id);return state.pin;},
    async withDisableGuard(_id:string,work:()=>Promise<void>){
      if(state.legacyBusy)throw Object.assign(Error(),{code:'publisher_legacy_transition'});
      return work();
    },
    async withRootReplacement(pin:typeof oldPin,expected:string,subject:string,work:any){
      return work(async()=>{assert.ok(state.locked);state.beforePrepare();},
        (guard:()=>Promise<void>)=>this.replacePeerRoot(pin,expected,subject,guard));
    },
    async replacePeerRoot(pin:typeof oldPin,expected:string,subject:string,guard:()=>Promise<void>){
      assert.ok(state.locked);assert.equal(subject,actor);assert.equal(state.peer.state,'suspended');
      assert.equal(expected,state.peer.fingerprint);assert.equal(pin.origin,origin);assert.equal(pin.issuer,id);
      state.beforeSwitch();await guard();
      state.replacements++;state.records.push('replace');state.pin=pin;
      state.peer={...state.peer,fingerprint:bootstrapFingerprint(pin.anchor),anchorEpoch:pin.anchor.epoch,
        trustGeneration:String(BigInt(state.peer.trustGeneration)+1n),ready:false};
      return state.peer;
    },
    async adminKeyStatus(op?:string){
      if(op&&state.failStatus)throw Error('lagging read');
      if(op)assert.equal(op,serviceKeys.rollout.operationId);
      return {...serviceKeys,emergencyAvailable:!state.legacyBusy};
    },
    async startRotation(op:string,emergencyKid:string|null,guard:()=>Promise<void>){
      state.beforeRotation();await guard();
      if(state.rotationError)throw Object.assign(Error(),{code:state.rotationError});
      if(serviceKeys.rollout?.operationId===op&&serviceKeys.rollout.emergencyKid===emergencyKid)return;
      if(emergencyKid && emergencyKid!==keyId)throw Object.assign(Error(),{code:'publisher_rollout_key_unknown'});
      state.rotations++;state.records.push('rotation');
      const kid=(await material()).operationalPublic.kid;
      serviceKeys.rollout={operationId:op,kid,emergencyKid,complete:false,startedAtWallMs:1000,
        deadlineWallMs:86401000,peers:[{issuer:id,state:'waiting',lastAttemptWallMs:null,nextAttemptWallMs:null}]};
      if(emergencyKid)serviceKeys.keys=serviceKeys.keys.filter(k=>k.kid!==emergencyKid);
      serviceKeys.keys.push({kid,alg:'ML-DSA-65',status:'active'});
    },
    async refreshPeer(chosen:string,guard:()=>Promise<void>){
     assert.equal(chosen,id);assert.equal(state.peer.state,'active');
     state.reads++;state.duringProof();await guard();state.peer.ready=state.ready;return {ready:state.ready};
    },
    async resumePeer(chosen:string,guard:()=>Promise<void>){
      assert.equal(chosen,id);assert.ok(state.client.disabled_at);
      state.duringProof();await guard();state.resumed++;state.peer.state='active';state.peer.ready=false;
      return {ready:state.ready};
    },
    async holdPeer(chosen:string){
      assert.equal(chosen,id);assert.equal(state.client,null);assert.ok(state.locked);
      state.holds++;state.peer.ready=false;
    },
    async suspendPeer(chosen:string,subject:string){
      assert.equal(chosen,id);assert.equal(subject,actor);assert.ok(state.client.disabled_at);assert.ok(state.locked);
      state.suspensions++;state.peer.state='suspended';state.peer.ready=false;
    },
    async retirePeer(chosen:string,subject:string){
     assert.equal(chosen,id);assert.equal(subject,actor);state.removals++;state.peer.state='removed';state.peer.ready=false;
    }
  };
  const db={async query(sql:string,args:unknown[]){
    if(sql.startsWith('SELECT') && sql.includes('FROM oauth_clients'))return {rows:state.client?[state.client]:[]};
    if(sql.startsWith('INSERT INTO oauth_clients')){
      assert.equal(state.client,null);
      if(state.failInsert)throw Error('synthetic insert failure');
      const [client_id,name,is_first_party,entry_policy,redirect_uris,events_uri,jwks_uri,jwks,allowed_scopes,launch_uri,description,app_icon_url]=args;
      state.client={client_id,name,is_first_party,entry_policy,redirect_uris,events_uri,jwks_uri,jwks,allowed_scopes,
        launch_uri,description,app_icon_url,is_system:false,disabled_at:null};
      return {rows:[state.client]};
    }
    if(sql.startsWith('INSERT INTO org_audit_log')){
      assert.equal(args[0],actor);
      const action=sql.match(/'(client\.[a-z_]+)'/)?.[1]??String(args[2]);
      const detail=JSON.parse(String(args[3]??args[2]));
      if(sql.includes('WHERE NOT EXISTS')&&state.audit.some(x=>x.action===action&&x.target===args[1]&&x.detail.operationId===args[4]))return {rowCount:0,rows:[]};
      assert.ok(!JSON.stringify(detail).includes(key.pub));
      state.records.push(action);state.audit.push({target:String(args[1]),action,detail});
      return {rowCount:1,rows:[]};
    }
    // Use the real session invalidation and outbox writer against this in-memory transaction.
    if(sql.startsWith('SELECT sid,user_sub FROM sessions')){
      assert.ok(state.locked);assert.deepEqual(args,[id]);assert.match(sql,/ANY\(clients\).*FOR UPDATE/);
      state.records.push('lock-sessions');
      return {rows:state.sessionIds.map(sid=>({sid,user_sub:actor}))};
    }
    if(sql.startsWith('INSERT INTO rp_retired_sessions')){
      assert.ok(state.locked);assert.deepEqual(args[0],state.sessionIds);assert.equal(args[1],id);
      return {rowCount:state.sessionIds.length,rows:[]};
    }
    if(sql.startsWith('UPDATE refresh_tokens SET revoked_at')){
      assert.ok(state.locked);assert.deepEqual(args,[id]);assert.match(sql,/WHERE client_id=\$1/);
      state.records.push('revoke-refresh');return {rowCount:2,rows:[]};
    }
    if(sql.includes('event_destinations')){
      assert.ok(state.locked);assert.deepEqual(args,[id]);return {rows:[{client_id:id}]};
    }
    if(sql.startsWith('INSERT INTO event_outbox')){
      assert.ok(state.locked);assert.equal(args[1],'logout');assert.equal(args[2],id);
      const payload=JSON.parse(String(args[3]));assert.equal(payload.sub,actor);
      state.records.push('logout-'+payload.sid);return {rows:[{id:args[0]}]};
    }
    if(sql.startsWith('WITH participants AS MATERIALIZED')){
      assert.ok(state.locked);assert.deepEqual(args,[id]);assert.ok(state.client);
      assert.match(sql,/ORDER BY sid FOR UPDATE/);
      if(!state.client.disabled_at){
        state.registrationCleanups++;
        return {rowCount:0,rows:[]};
      }
      assert.equal(state.peer.state,'removed');
      state.records.push('forget-recipient');
      return {rowCount:state.sessionIds.length,rows:[]};
    }
    if(sql.startsWith('UPDATE sessions SET clients=array_remove')){
      assert.ok(state.locked);assert.deepEqual(args,[id]);state.records.push('detach-client');
      return {rowCount:state.sessionIds.length,rows:[]};
    }
    if(sql.startsWith('DELETE FROM oauth_clients')){
      assert.ok(state.client.disabled_at);assert.equal(state.peer.state,'removed');
      state.client=null;return {rowCount:1};
    }
    throw Error('Unexpected directory SQL');
  }};
  const bindings:Record<string,any>={
    'node:path':path,'node:crypto':crypto,express,
    '../config.js':{config:{issuer:'https://login.example.invalid',webauthnRpId:'example.invalid',accountClientId:'account'}},
    '../redis.js':{redis},'../db.js':{pool:db},
    '../oidc/sessions.js':{loadSession:async()=>state.validSession?{sid:'session',userSub:actor,stepupMethod:'passkey'}:null,
      isStepupFresh:async()=>state.fresh},
    '../oidc/stepupPolicy.js':{acceptedStepupMethods:async()=>({accepted:['passkey']}),
      stepupSatisfies:(_methods:any,_method:any,fresh:boolean)=>fresh},
    '../rbac/index.js':{hasPerm:async()=>state.authorized},'../settings.js':{getSetting:async()=> 'false'},
    '../clientKeys.js':{publicKeySet:()=>({})},
    '../pqcBootstrap.js':{currentPqRuntime:()=>legacy?null:runtime,schedulePeerActivation:(key:string)=>{
      assert.equal(state.locked,false);
      assert.equal(state.client?.client_id,key);
      assert.ok(!state.client.disabled_at);
      state.scheduled.push(key);
    }},
    '../oidc/sessionRevocation.js':{forgetLogoutRecipient},
    '../rootReplacement.js':replacement,'../pqc/preparedRotation.js':{operationId},
    '../directoryEnrollment.js':{...enrollment,async resolvePin(parsed:any){
      state.reads++;if(state.invalidateAfterProof)state.authorized=false;
      return enrollment.resolvePin(parsed,async()=>null,async()=>state.fetched);
    }},'../clientNormalize.js':normalize,'../appDisplay.js':display,
    '../events.js':{kickDrain(){}},
    '../events/clientDelivery.js':{ClientDeliveryError:class extends Error{constructor(readonly status:number,readonly code:string){super(code);}},
      setClientEnabled:async(_db:any,_id:any,on:boolean)=>{
        if(on&&state.failEnable)throw Error('synthetic enable failure');
        state.client.disabled_at=on?null:'2026-01-01T00:00:00.000Z';
      }},
    '../rbac/roleChanges.js':{withRoleTransaction:async(work:any)=>{
      state.locked=true;
      try{
        const result=await work(db);
        if(state.loseReply){state.loseReply=false;throw Error('synthetic lost commit reply');}
        return result;
      }finally{state.locked=false;}
    }},
  };
  const server:any={};
  // Use the actual router, auth guards, input normalization, approval and retry
  // control flow. No real database, key store, network or administrator session.
  compile(server,(name:string)=>bindings[name]??{}, {env:{},cwd:()=>'/fixture'});
  const request=(method:string,url:string,body?:unknown,csrfValue=csrf)=>new Promise<HttpReply>((resolve,reject)=>{
    const headers={'x-csrf-token':csrfValue};
    const req={method,url,originalUrl:url,body,headers};
    const res={statusCode:200,setHeader(){},status(value:number){this.statusCode=value;return this;},
      json(value:any){resolve({status:this.statusCode,body:structuredClone(value)});return this;},
      end(){resolve({status:this.statusCode,body:null});return this;}};
    server.adminRouter.handle(req,res,(err:unknown)=>reject(err??Error('No matching route')));
  });
  const preview={client_id:id,hostname:draft.hostname,directory:{mode:'uri',jwks_uri:origin+'/pq-directory/v2/jwks'}};
  return {input,preview,state,request,held,keyId,directoryRoot,async changeFixture({disable=true,managed=true}={}){
    assert.equal((await request('POST',clients,input)).status,201);
    state.peer.managed=managed;state.peer.staticPin=!managed;
    if(disable)assert.equal((await request('POST',detail+'/disable')).status,204);
    state.records=[];state.audit=[];
    const replacement=await material();
    const anchor={issuer:id,epoch:'2',publicKey:replacement.directoryPublic};
    const expectedFingerprint=bootstrapFingerprint(oldPin.anchor),confirmFingerprint=bootstrapFingerprint(anchor);
    const transition=await signTransition(oldPin.anchor,anchor,origin,issuer,original.directory.privateKey,replacement.directory.privateKey);
    const jwks={issuer:id,anchor_epoch:'2',keys:[anchor.publicKey]};
    state.fetched=jwks;
    const review={expectedFingerprint,jwks_uri:preview.directory.jwks_uri};
    const recovery={mode:'recovery',expectedFingerprint,confirmFingerprint,confirmClientId:id,directory:{mode:'paste',jwks}};
    return {review,recovery,transition,planned:(ticket:string)=>({...recovery,mode:'planned',transition,
      directory:{mode:'uri',jwks_uri:review.jwks_uri,ticket}})};
  },async reviewed(){
    const reply=await request('POST',reviewPath,preview);
    assert.equal(reply.status,200);
    return {...draft,directory:{...preview.directory,ticket:reply.body.ticket}};
  }};
}

test('directory verification always requires a live admin, CSRF and recent strong proof even with the optional door off',async()=>{
 const {preview:input,state,request,held}=await fixture();
 state.validSession=false;assert.equal((await request('POST',reviewPath,input)).status,401);
 state.validSession=true;state.authorized=false;assert.equal((await request('POST',reviewPath,input)).status,403);
 state.authorized=true;assert.equal((await request('POST',reviewPath,input,'wrong')).body.error,'csrf_failed');
 state.fresh=false;assert.equal((await request('POST',reviewPath,input)).body.error,'step_up_required');
 assert.equal(held.get('admin:directory:stepup:session'),'1');assert.equal(state.reads,0);
 state.fresh=true;state.invalidateAfterProof=true;
 assert.equal((await request('POST',reviewPath,input)).status,403);
 assert.equal([...held.keys()].filter(k=>k.includes(':review:')).length,0);
 assert.equal(state.confirmed,0);
});

test('legacy registration clears stale recipients before committing',async()=>{
 const {state,request}=await fixture(true);
 const result=await request('POST',clients,{...draft,jwks:{keys:[{kid:'fixture'}]}});
 assert.equal(result.status,201);
 assert.equal(state.registrationCleanups,1);
 assert.equal(state.locked,false);
});

test('URL preview only needs the identity and does not re-fetch or challenge the RP at save',async()=>{
 const f=await fixture(),{state,request}=f;
 const command={...await f.reviewed(),name:'Changed after preview'};
 assert.equal(state.confirmed,0);assert.equal(state.reads,1);
 assert.equal((await request('POST',clients,{...command,directory:{...command.directory,jwks_uri:origin+'/different'}})).status,422);
 const done=await request('POST',clients,command);
 assert.equal(done.status,201);assert.equal(done.body.peer.ready,false);
 assert.equal(done.body.client.client_id,id);assert.equal(done.body.client.name,command.name);
 assert.equal(done.body.client.jwks_uri,null);assert.equal(done.body.client.jwks,null);
 assert.equal((await request('POST',clients,command)).status,201);
 assert.equal(state.confirmed,1);assert.equal(state.reads,1);
 assert.equal(state.registrationCleanups,1);
 assert.equal((await request('POST',reviewPath,f.preview)).status,409);
 state.ready=true;
 assert.equal((await request('POST',detail+'/directory/refresh')).body.peer.ready,true);
 assert.equal(state.reads,2);
});

test('offline Paste validates locally and is idempotent without a review, URL fetch or readiness check',async()=>{
 const {request,state,input}=await fixture();
 assert.equal((await request('POST',reviewPath,input)).status,422);
 const bad={...input,directory:{...input.directory,jwks:{...input.directory.jwks,d:'bad'}}};
 assert.equal((await request('POST',clients,bad)).status,422);
 assert.equal((await request('POST',clients,{...input,directory:{...input.directory,ticket:'bad'}})).status,422);
 assert.equal(state.confirmed,0);
 const result=await request('POST',clients,input);
 assert.equal(result.status,201);assert.equal(result.body.peer.ready,false);
 assert.deepEqual(state.scheduled,[id]);
 assert.equal((await request('POST',clients,input)).status,201);
 assert.equal((await request('POST',clients,{...input,directory:{...input.directory,jwks:(await material()).directoryPublic}})).status,409);
 assert.equal(state.confirmed,1);assert.equal(state.reads,0);
});
test('dynamic retirement requires explicit pending intent or a disabled client and rejects stale cross-tab deletes',async()=>{
 const f=await fixture(),{state,request}=f;
 const command=await f.reviewed();state.ready=true;
 assert.equal((await request('POST',clients,command)).status,201);
 assert.equal((await request('POST',detail+'/disable')).status,204);
 assert.equal(state.peer.state,'suspended');assert.equal(state.peer.ready,false);
 assert.equal((await request('POST',detail+'/directory/refresh')).status,409);
 assert.equal((await request('DELETE',detail,{pending:true})).status,409);
 assert.equal(state.removals,0);
 assert.ok(!state.records.includes('forget-recipient'));
 assert.equal((await request('POST',detail+'/enable')).status,204);
 assert.equal(state.client.disabled_at,null);assert.equal(state.resumed,1);assert.equal(state.peer.state,'active');
 assert.deepEqual(state.scheduled,[id,id]);
 await request('POST',detail+'/disable');
 assert.equal((await request('DELETE',detail)).status,204);
 assert.equal(state.removals,1);assert.equal(state.client,null);
 assert.equal(state.records.filter(r=>r==='forget-recipient').length,1);
 assert.equal((await request('POST',clients,command)).status,409);
 const g=await fixture();g.state.failInsert=true;
 await g.request('POST',clients,await g.reviewed());
 assert.equal((await g.request('DELETE',detail,{pending:true})).status,204);
 assert.equal(g.state.removals,1);
 assert.ok(!g.state.records.includes('forget-recipient'));
});

test('loss of current authorization or review during proof denies persistence',async()=>{
 for(const condition of ['ticket','csrf','subject','fresh','session']){
  const f=await fixture(),command=await f.reviewed();
  f.state.duringProof=()=>{
   if(condition==='ticket')for(const key of f.held.keys())if(key.includes(':review:'))f.held.delete(key);
   if(condition==='csrf')f.held.delete('admin:csrf:session');
   if(condition==='subject')f.state.authorized=false;
   if(condition==='session')f.state.validSession=false;
   if(condition==='fresh')f.state.fresh=false;
  };
  const reply=await f.request('POST',clients,command);
  assert.equal(reply.status,condition==='session'?401:condition==='ticket'?422:403);
  assert.equal(f.state.confirmed,0);assert.equal(f.state.client,null);assert.equal(f.state.peer,null);
 }
});

test('failed OAuth registration holds issuance on the pinned pending record, but a lost commit reply cannot suspend a registered app',async()=>{
 const f=await fixture(),{state,request}=f;
 state.ready=true;state.failInsert=true;
 const command=await f.reviewed();
 assert.ok((await request('POST',clients,command)).status>=400);
 assert.equal(state.holds,1);assert.equal(state.peer.ready,false);assert.equal(state.client,null);
 assert.equal(state.registrationCleanups,0);
 assert.deepEqual(state.scheduled,[]);
 state.failInsert=false;state.loseReply=true;
 assert.ok((await request('POST',clients,draft)).status>=400);
 assert.equal(state.holds,1);assert.equal(state.peer.ready,false);assert.equal(state.client.client_id,id);
 assert.deepEqual(state.scheduled,[id]);
 assert.equal((await request('POST',clients,command)).status,201);
});

test('failed proof or SQL enable re-suspends the disabled client and an uncertain successful commit keeps live access',async()=>{
 const f=await fixture(),{state,request}=f;
 state.ready=true;
 await request('POST',clients,await f.reviewed());
 state.loseReply=true;
 assert.ok((await request('POST',detail+'/disable')).status>=400);
 assert.equal(state.peer.state,'suspended');
 state.duringProof=()=>{state.authorized=false;};
 assert.equal((await request('POST',detail+'/enable')).status,403);
 assert.equal(state.peer.state,'suspended');assert.ok(state.client.disabled_at);
 state.authorized=true;state.duringProof=()=>{};state.failEnable=true;
 assert.ok((await request('POST',detail+'/enable')).status>=400);
 assert.equal(state.peer.state,'suspended');assert.equal(state.peer.ready,false);assert.ok(state.client.disabled_at);
 state.failEnable=false;state.loseReply=true;
 assert.ok((await request('POST',detail+'/enable')).status>=400);
 assert.equal(state.peer.state,'active');assert.equal(state.peer.ready,false);assert.equal(state.client.disabled_at,null);
});

test('disabled static registration can Fetch, verify both real signatures and replace without losing the client ID',async()=>{
 const {state,request,changeFixture}=await fixture();
 const {review,planned,transition,recovery}=await changeFixture({managed:false});
 const client=structuredClone(state.client);
 const response=await request('POST',replacePreview,review);
 assert.equal(response.status,200);
 const {ticket}=response.body;
 assert.equal(response.body.fingerprint,recovery.confirmFingerprint);
 assert.equal(response.body.anchorEpoch,'2');
 assert.equal(state.reads,1);
 const command=planned(ticket);
 // The approval covers the root originally fetched even if that endpoint goes offline.
 state.fetched=null;
 const result=await request('POST',replacePath,command);
 assert.equal(result.status,200);
 assert.equal(result.body.peer.issuer,id);assert.equal(result.body.peer.staticPin,true);
 assert.equal(result.body.peer.fingerprint,recovery.confirmFingerprint);
 assert.equal(result.body.peer.trustGeneration,'2');assert.equal(result.body.peer.ready,false);
 assert.equal(result.body.peer.state,'suspended');assert.deepEqual(state.client,client);
 assert.equal(state.replacements,1);assert.equal(state.reads,1);
 assert.deepEqual(state.records,['lock-sessions','revoke-refresh','logout-synthetic-1','logout-synthetic-2',
   'detach-client','client.root_replacement_requested','replace','client.root_replaced']);
 assert.deepEqual(state.audit.map(record=>record.target),[id,id]);
 assert.equal(state.audit[0].detail.logoutCount,2);assert.equal(state.audit[1].detail.generation,'2');
 for(const entry of state.audit){
   assert.equal(entry.detail.mode,'planned');
   assert.equal(entry.detail.previous,review.expectedFingerprint);assert.equal(entry.detail.next,recovery.confirmFingerprint);
 }
 for(const value of [ticket,transition.oldSignature,transition.newSignature,recovery.directory.jwks.keys[0].pub])
   assert.ok(!JSON.stringify(state.audit).includes(value));
 assert.equal((await request('POST',replacePath,command)).status,409);
 assert.equal(state.replacements,1);
});

test('offline recovery requires exact new fingerprint, IDs and disabled registration, and does not need a transition',async()=>{
 const {state,request,changeFixture}=await fixture();
 const {recovery,transition}=await changeFixture();
 const initial=state.peer.fingerprint;
 for(const patch of [{confirmClientId:id+'-else'},{confirmFingerprint:initial},{transition},{mode:'planned'},
     {confirmFingerprint:undefined},{mode:'unexpected'}]) {
   const rejected=await request('POST',replacePath,{...recovery,...patch});
   assert.equal(rejected.status,422);
   assert.equal(rejected.body.error,'directory_confirmation_invalid');
 }
 assert.deepEqual(state.records,[]);assert.equal(state.peer.fingerprint,initial);
 state.sessionIds=[];
 const reply=await request('POST',replacePath,recovery);
 assert.equal(reply.status,200);
 assert.equal(reply.body.peer.fingerprint,recovery.confirmFingerprint);
 assert.ok(state.client.disabled_at);assert.equal(state.reads,0);
 assert.equal(state.audit[0].detail.mode,'recovery');assert.equal(state.audit[0].detail.logoutCount,0);
 assert.deepEqual(state.records,['lock-sessions','revoke-refresh','client.root_replacement_requested','replace','client.root_replaced']);
 assert.equal((await request('POST',detail+'/enable')).status,204);
 assert.equal(state.peer.ready,false);assert.equal(state.peer.state,'active');assert.equal(state.reads,0);
});

test('replacement preview and commit both reject enabled, system, ineligible, wrong-host and changed-root clients before I/O',async()=>{
 for(const condition of ['enabled','system','ineligible','hostname','oldFingerprint']){
   const {state,request,changeFixture}=await fixture();
   const {review,recovery}=await changeFixture({disable:condition!=='enabled'});
   if(condition==='system')state.client.is_system=true;
   if(condition==='ineligible')state.peer.replaceable=false;
   if(condition==='hostname')state.client.redirect_uris=['https://elsewhere.invalid/callback'];
   if(condition==='oldFingerprint')state.peer.fingerprint='0'.repeat(64);
   assert.equal((await request('POST',replacePreview,review)).status,409,condition);
   assert.equal((await request('POST',replacePath,recovery)).status,409,condition);
   assert.equal(state.reads,0);assert.deepEqual(state.records,[]);
 }
});

test('a real planned transition rejects invalid signatures, wrong audience and old-generation URL tickets',async()=>{
 const {state,request,changeFixture}=await fixture();
 const {review,planned,transition}=await changeFixture();
 const preview=await request('POST',replacePreview,review);
 assert.equal(preview.status,200);
 const command=planned(preview.body.ticket);
 for(const patch of [{oldSignature:transition.newSignature},{newSignature:transition.oldSignature},
     {audience:'https://different.invalid'},{expiresAt:1}]){
   const denied=await request('POST',replacePath,{...command,transition:{...transition,...patch}});
   assert.equal(denied.status,422);
   assert.equal(denied.body.error,'directory_confirmation_invalid');
 }
 state.peer.trustGeneration='2';
 const stale=await request('POST',replacePath,command);
 assert.equal(stale.status,422);assert.equal(stale.body.error,'directory_review_expired');
 assert.deepEqual(state.records,[]);assert.equal(state.replacements,0);
});

test('a replacement cannot use the original registration preview or a previously claimed approval',async()=>{
 const f=await fixture();
 const {state,request,held,reviewed,changeFixture}=f;
 const first=await reviewed();
 const {planned,review}=await changeFixture();
 assert.equal((await request('POST',replacePath,planned(first.directory.ticket))).body.error,'directory_review_expired');
 const second=await request('POST',replacePreview,review);
 const command=planned(second.body.ticket);
 // The first transaction may already be durable when the session changes.
 state.beforeSwitch=()=>{held.delete('admin:csrf:session');};
 assert.equal((await request('POST',replacePath,command)).body.error,'csrf_failed');
 assert.equal(state.audit.length,1);assert.equal(state.audit[0].action,'client.root_replacement_requested');
 assert.equal(state.peer.fingerprint,review.expectedFingerprint);assert.ok(state.client.disabled_at);
 held.set('admin:csrf:session',csrf);state.beforeSwitch=()=>{};
 assert.equal((await request('POST',replacePath,command)).body.error,'directory_review_expired');
 assert.equal(state.audit.length,1);assert.equal(state.replacements,0);
});

test('all trust-changing routes require a live authorized admin, CSRF and fresh step-up before side effects',async()=>{
 const {state,request,changeFixture,keyId}=await fixture();
 const {review,recovery}=await changeFixture();
 const rotate={operation_id:crypto.randomUUID()};
 const attempts=[[replacePreview,review],[replacePath,recovery],[rotatePath,rotate],
   [revokePath,{...rotate,kid:keyId,confirm:keyId}]] as const;
 for(const [url,body] of attempts){
   state.validSession=false;assert.equal((await request('POST',url,body)).status,401);
   state.validSession=true;state.authorized=false;assert.equal((await request('POST',url,body)).status,403);
   state.authorized=true;assert.equal((await request('POST',url,body,'wrong')).body.error,'csrf_failed');
   state.fresh=false;assert.equal((await request('POST',url,body)).body.error,'step_up_required');
   state.fresh=true;
 }
 state.authorized=false;assert.equal((await request('GET',keysPath)).status,403);
 state.authorized=true;state.invalidateAfterProof=true;
 assert.equal((await request('POST',replacePreview,review)).status,403);
 assert.equal(state.reads,1);assert.deepEqual(state.records,[]);
 assert.equal(state.replacements,0);assert.equal(state.rotations,0);
});

test('admin signing-key status shows the SSO root and returns current per-peer state after rotation and revocation',async()=>{
 const {state,request,keyId,directoryRoot}=await fixture();
 const start=await request('GET',keysPath);
 assert.equal(start.status,200);assert.deepEqual(start.body.directoryRoot,directoryRoot);
 assert.equal(start.body.rollout,null);
 const rotate={operation_id:crypto.randomUUID()};
 const ordinary=await request('POST',rotatePath,rotate);
 assert.equal(ordinary.status,202);assert.deepEqual(ordinary.body.directoryRoot,directoryRoot);
 assert.equal(ordinary.body.rollout.operationId,rotate.operation_id);
 assert.equal(ordinary.body.rollout.emergencyKid,null);
 assert.equal(ordinary.body.rollout.peers[0].issuer,id);
 assert.equal(ordinary.body.rollout.peers[0].state,'waiting');
 const revoke={operation_id:crypto.randomUUID(),kid:keyId,confirm:keyId};
 const result=await request('POST',revokePath,revoke);
 assert.equal(result.status,202);
 assert.equal(result.body.rollout.operationId,revoke.operation_id);assert.equal(result.body.rollout.emergencyKid,keyId);
 assert.ok(result.body.keys.every((k:{kid:string})=>k.kid!==keyId));
 assert.deepEqual((await request('GET',keysPath)).body,result.body);
 assert.deepEqual(state.records,['rotation','signing.revocation_requested','rotation','signing.revoked']);
 for(const entry of state.audit){
   assert.equal(entry.target,keyId);
   assert.deepEqual(entry.detail,{operationId:revoke.operation_id,kid:keyId});
 }
});

test('rotation rejects invalid operation IDs, mismatched confirmation and loss of privileges before publication',async()=>{
 const {state,request,keyId}=await fixture();
 const revoke={operation_id:crypto.randomUUID(),kid:keyId,confirm:keyId};
 for(const url of [rotatePath,revokePath])
   assert.equal((await request('POST',url,{...revoke,operation_id:'bad'})).status,400);
 for(const patch of [{confirm:'different'},{kid:'short',confirm:'short'},{confirm:undefined}]){
   const denied=await request('POST',revokePath,{...revoke,...patch});
   assert.equal(denied.status,422);assert.equal(denied.body.error,'revocation_confirmation_required');
 }
 assert.deepEqual(state.records,[]);
 state.beforeRotation=()=>{state.authorized=false;};
 assert.equal((await request('POST',rotatePath,{operation_id:crypto.randomUUID()})).body.error,'permission_denied');
 state.authorized=true;
 assert.equal((await request('POST',revokePath,revoke)).body.error,'permission_denied');
 assert.deepEqual(state.records,['signing.revocation_requested']);assert.equal(state.rotations,0);
 state.beforeRotation=()=>{};state.authorized=true;
 const unknown=(await material()).operationalPublic.kid;
 const denied=await request('POST',revokePath,{...revoke,kid:unknown,confirm:unknown});
 assert.equal(denied.status,409);assert.equal(denied.body.error,'key_status_changed');
 assert.equal(state.rotations,0);assert.equal(state.records.includes('signing.revoked'),false);
});

test('preflight refusals keep the ticket, sessions and outbox intact',async()=>{
  for(const code of ['managed_reserved_identity','managed_suspend_required','publisher_legacy_transition']){
    const {state,request,changeFixture}=await fixture();
    const {review,planned}=await changeFixture();
    const ticket=(await request('POST',replacePreview,review)).body.ticket;
    const command=planned(ticket);
    state.beforePrepare=()=>{throw Object.assign(Error(),{code});};
    assert.equal((await request('POST',replacePath,command)).status,409);
    assert.deepEqual(state.records,[]);assert.equal(state.replacements,0);
    state.beforePrepare=()=>{};
    assert.equal((await request('POST',replacePath,command)).status,200);
  }
});

test('previous driver prevents partial suspension or emergency audit',async()=>{
 const {state,request,changeFixture,keyId}=await fixture();
 await changeFixture({managed:false,disable:false});
 state.legacyBusy=true;
 for(const reply of [await request('POST',detail+'/disable'),await request('POST',revokePath,
   {operation_id:crypto.randomUUID(),kid:keyId,confirm:keyId})]){
   assert.equal(reply.status,409);assert.equal(reply.body.error,'publisher_legacy_transition');
 }
 assert.equal(state.client.disabled_at,null);assert.equal(state.suspensions,0);assert.deepEqual(state.records,[]);
});
test('replay, capacity and uncertain post-commit status remain distinct',async()=>{
 const {state,request,keyId}=await fixture();
 for(const [source,code] of [['publisher_rollout_capacity_wait','rotation_capacity'],['publisher_revocation_capacity','revocation_capacity'],
  ['rotation_busy','rotation_busy'],['rotation_operation_completed','rotation_replayed']]){
   state.rotationError=source;
   const r=await request('POST',rotatePath,{operation_id:crypto.randomUUID()});
   assert.equal(r.status,409);assert.equal(r.body.error,code);
 }
 state.rotationError=null;state.failStatus=true;
 const revoke={operation_id:crypto.randomUUID(),kid:keyId,confirm:keyId};
 const result=await request('POST',revokePath,revoke);
 assert.equal(result.status,202);assert.equal(result.body.refreshRequired,true);
 state.failStatus=false;
 assert.equal((await request('POST',revokePath,revoke)).status,202);
 assert.equal(state.rotations,1);assert.deepEqual(state.records,['signing.revocation_requested','rotation','signing.revoked']);
});
