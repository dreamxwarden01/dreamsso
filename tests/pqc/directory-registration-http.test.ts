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

const file=new URL('../../src/routes/admin.ts',import.meta.url);
const source=ts.transpileModule(readFileSync(file,'utf8'),{compilerOptions:{
  target:ts.ScriptTarget.ES2022,module:ts.ModuleKind.CommonJS,esModuleInterop:true,
}}).outputText;
const compile=compileFunction(source,['exports','require','process']);
const id='synthetic',origin='https://app.example.invalid',actor='aa133970-529f-4588-8b59-08e66c7afecf';
const draft={client_id:id,name:'Synthetic',hostname:'app.example.invalid',redirect_paths:['/login/callback'],
  events_path:'/events',allowed_scopes:['openid'],entry_policy:'opt_in',is_first_party:true};
const clients='/admin/api/clients',reviewPath=clients+'/directory/review',detail=clients+'/'+id;
const csrf='test-csrf';
type HttpReply={status:number;body:any};

async function fixture(){
  const key=(await material()).directoryPublic;
  const input={...draft,directory:{mode:'paste',jwks:key}};
  const state={authorized:true,fresh:true,validSession:true,invalidateAfterProof:false,ready:false,reads:0,
    confirmed:0,removals:0,holds:0,suspensions:0,resumed:0,duringProof:()=>{},
    failInsert:false,failEnable:false,loseReply:false,locked:false,client:null as any,peer:null as any};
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
     state.peer={issuer:id,origin,ready:state.ready,state:'active',fingerprint:bootstrapFingerprint(pin.anchor),managed:true};
     return {ready:state.ready};
    },
    async peerStatus(){return state.peer;},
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
      assert.equal(args[0],actor);assert.equal(args[1],id);assert.ok(!String(args[2]).includes(key.pub));return {rowCount:1};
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
    '../pqcBootstrap.js':{currentPqRuntime:()=>runtime},
    '../directoryEnrollment.js':{...enrollment,async resolvePin(parsed:any){
      state.reads++;if(state.invalidateAfterProof)state.authorized=false;
      return enrollment.resolvePin(parsed,async()=>null,async()=>({keys:[key]}));
    }},'../clientNormalize.js':normalize,'../appDisplay.js':display,
    '../events.js':{kickDrain(){}},
    '../events/clientDelivery.js':{ClientDeliveryError:class extends Error{constructor(readonly status:number,readonly code:string){super(code);}},
      setClientEnabled:async(_db:any,_id:any,on:boolean)=>{
        if(on&&state.failEnable)throw Error('synthetic enable failure');
        state.client.disabled_at=on?null:'disabled';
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
  return {input,preview,state,request,held,async reviewed(){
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
 assert.equal((await request('POST',detail+'/enable')).status,204);
 assert.equal(state.client.disabled_at,null);assert.equal(state.resumed,1);assert.equal(state.peer.state,'active');
 await request('POST',detail+'/disable');
 assert.equal((await request('DELETE',detail)).status,204);
 assert.equal(state.removals,1);assert.equal(state.client,null);
 assert.equal((await request('POST',clients,command)).status,409);
 const g=await fixture();g.state.failInsert=true;
 await g.request('POST',clients,await g.reviewed());
 assert.equal((await g.request('DELETE',detail,{pending:true})).status,204);
 assert.equal(g.state.removals,1);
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
 state.failInsert=false;state.loseReply=true;
 assert.ok((await request('POST',clients,draft)).status>=400);
 assert.equal(state.holds,1);assert.equal(state.peer.ready,false);assert.equal(state.client.client_id,id);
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
