import * as accountTrust from '../account/server/src/account-trust.js';
import test,{before,after,beforeEach} from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import vm from 'node:vm';
import ts from 'typescript';
import {Redis} from 'ioredis';
import * as jose from 'jose';
import * as protocol from '../account/server/src/backchannel-v2.js';
import * as signaturePolicy from '../account/server/src/signature-policy.js';
import * as sessionSignaturePolicy from '../account/server/src/session-signature-policy.js';
import {createLoginFlowStore} from '../account/server/src/login-flow-store.js';
import {processLogoutV2,checkLogoutV2Readiness,logoutV2Jobs,LogoutV2Error,ACCOUNT_V2_NOOP_TYPES} from '../account/server/src/logout-v2.js';

if(process.env.DREAMSSO_ACCOUNT_V2_TEST_ONLY!=='owned')throw Error('Run through the owned Account v2 fixture runner.');
const urls:Record<string,string>={},admins:Record<string,Redis>={};
for(const kind of ['AOF','NOAOF','EVICT']){
  const url=process.env['ACCOUNT_V2_'+kind+'_URL'],runId=process.env['ACCOUNT_V2_'+kind+'_RUN_ID'];
  if(!url||!/^redis:\/\/127\.0\.0\.1:\d+\/15$/.test(url)||!runId||!/^[a-f0-9]{40}$/.test(runId))throw Error('Missing owned fixture identity.');
  urls[kind]=url;admins[kind]=new Redis(url,{lazyConnect:true,enableOfflineQueue:false,maxRetriesPerRequest:0,retryStrategy:()=>null});
}
before(async()=>{for(const kind of Object.keys(admins)){await admins[kind].connect();const info=await admins[kind].info('server');
  assert.equal(/^run_id:([^\r\n]+)\r?$/m.exec(info)?.[1],process.env['ACCOUNT_V2_'+kind+'_RUN_ID']);assert.match(info,/redis_version:7\.4\./);}});
beforeEach(async()=>{for(const admin of Object.values(admins))await admin.flushdb();});
after(()=>{for(const admin of Object.values(admins))admin.disconnect();});
const issuer='https://sso.synthetic.invalid',clientId='account';
const makeEvent=()=>({id:crypto.randomUUID(),type:'logout',payload:{sub:crypto.randomUUID(),sid:crypto.randomUUID()}});
const options={lazyConnect:true,enableOfflineQueue:false,maxRetriesPerRequest:0,retryStrategy:()=>null,connectTimeout:2000,commandTimeout:2500};
const code=(expected:string)=>(error:unknown)=>error instanceof LogoutV2Error&&error.code===expected;
function gate(){let resolve!:()=>void;return{promise:new Promise<void>(yes=>{resolve=yes;}),open:()=>resolve()};}
async function seed(event:ReturnType<typeof makeEvent>,admin=admins.AOF,patch:Record<string,unknown>={}){
  const local=crypto.randomUUID();await admin.set('acct:sess:'+local,JSON.stringify({sub:event.payload.sub,ssoSid:event.payload.sid,...patch}));
  await admin.sadd('acct:ssosid:'+event.payload.sid,local);return local;
}
async function effects(event:ReturnType<typeof makeEvent>,local:string,admin=admins.AOF){
  return{session:await admin.exists('acct:sess:'+local),index:await admin.exists('acct:ssosid:'+event.payload.sid),
    fence:await admin.get('acct:ssorevoked:'+event.payload.sid),receipt:await admin.get(logoutV2Jobs([event],issuer).keys[0])};
}
function load(relative:string,dependencies:Record<string,any>){
  const source=fs.readFileSync(new URL('../account/server/src/'+relative,import.meta.url),'utf8');
  const compiled=ts.transpileModule(source,{compilerOptions:{target:ts.ScriptTarget.ES2022,module:ts.ModuleKind.CommonJS,esModuleInterop:true}}).outputText;
  const exported:Record<string,any>={};vm.runInNewContext(compiled,{exports:exported,URL,URLSearchParams,Buffer,Date,AbortSignal,console:{log(){},error(){}},
    require(name:string){assert.ok(Object.hasOwn(dependencies,name),name);return dependencies[name];}});return exported;
}
interface Faults {
  beforePostWait?:()=>Promise<void>;afterEval?:()=>void;
  failWait?:'pre'|'post';disconnectAfterEval?:boolean;lostEvalReply?:boolean;changeClientId?:boolean;
  changeReadinessClientId?:boolean;
}
function connector(url:string,faults:Faults={}){
  const stats={connections:0,evals:0,waits:0,disconnected:0};
  const connect=()=>{
    stats.connections++;const client=new Redis(url,options),call=client.call.bind(client),evalScript=client.eval.bind(client),disconnect=client.disconnect.bind(client);
    let waits=0,ids=0;
    client.call=(async(command:string,...args:any[])=>{
      if(command==='WAITAOF'){
        waits++;stats.waits++;if(waits===2)await faults.beforePostWait?.();
        if(faults.failWait===(waits===1?'pre':'post'))return[0,0];
      }
      const result=await (call as any)(command,...args);
      if(command==='CLIENT'&&args[0]==='ID'){
        ids++;if(ids===3&&faults.changeClientId||ids===2&&faults.changeReadinessClientId)return Number(result)+1;
      }
      return result;
    }) as typeof client.call;
    client.eval=(async(...args:any[])=>{
      stats.evals++;const result=await(evalScript as any)(...args);faults.afterEval?.();
      if(faults.disconnectAfterEval)client.disconnect();
      if(faults.lostEvalReply)throw Error('synthetic_lost_eval_reply');return result;
    }) as typeof client.eval;
    client.disconnect=(...args:Parameters<Redis['disconnect']>)=>{stats.disconnected++;return disconnect(...args);};
    return client;
  };
  return{connect,stats};
}
async function receiver(settings:{faults?:Faults;url?:string;receiptNow?:()=>number;process?:typeof processLogoutV2}={}){
  const sso=await jose.generateKeyPair('EdDSA'),rp=await jose.generateKeyPair('EdDSA');
  const ssoJwk={...await jose.exportJWK(sso.publicKey),kid:'sso-test'},rpJwk={...await jose.exportJWK(rp.publicKey),kid:'account-test'};
  const ssoKeys=jose.createLocalJWKSet({keys:[ssoJwk]}),rpKeys=jose.createLocalJWKSet({keys:[rpJwk]});
  const config={issuer,clientId,internal:issuer,redisUrl:settings.url??urls.AOF,backchannelProtocol:2,clientKeyFile:'unused'};
  const wire={...protocol,signReceiptV2:(request:protocol.EventBinding,signer:protocol.Signer,result:'completed'|'rejected',error?:protocol.RejectCode)=>
    protocol.signReceiptV2(request,signer,result,error,settings.receiptNow?.()??Date.now())};
  const oidcCrypto=load('oidc-crypto.ts',{'node:crypto':crypto,jose,'./signature-policy.js':signaturePolicy,'./backchannel-v2.js':wire});
  const oidc=load('oidc.ts',{'node:crypto':crypto,jose,'./config.js':{config},'./s2sFetch.js':{},'./sso-public-jwks.js':{createSsoPublicJwks:()=>ssoKeys},
    './account-trust.js':accountTrust,'./oidc-crypto.js':oidcCrypto,'./signature-policy.js':signaturePolicy,
    './client-key-store.js':{selectClientSigningKey:async()=>({kid:rpJwk.kid,key:rp.privateKey})},'./backchannel-v2.js':wire});
  const connection=connector(config.redisUrl,settings.faults),state={processed:0,signed:0,completedSigned:0,durable:false};let handler!:Function;
  load('routes/backchannel.ts',{express:{Router:()=>({post(_path:string,fn:Function){handler=fn;}})},jose,'../config.js':{config},
    '../signature-policy.js':signaturePolicy,
    '../redis.js':{redis:{get(){throw Error('v1_effect_used');}}},'../session.js':{revokeBySsoSid(){throw Error('v1_effect_used');}},
    '../sso-public-jwks.js':{createSsoPublicJwks:()=>ssoKeys},'../backchannel-v2.js':protocol,
    '../logout-v2.js':{LogoutV2Error,ACCOUNT_V2_NOOP_TYPES,processLogoutV2:async(events:protocol.WireEvent[],from:string,exp:number,url:string)=>{
      state.processed++;state.durable=false;await(settings.process??processLogoutV2)(events,from,exp,url,connection.connect);state.durable=true;
    }},'../oidc.js':{accountVerification:oidc.accountVerification,signEventReceipt:async(request:protocol.EventBinding,result:'completed'|'rejected',error?:protocol.RejectCode)=>{
      state.signed++;if(result==='completed'){assert.equal(state.durable,true);state.completedSigned++;}return oidc.signEventReceipt(request,result,error);
    }}});
  async function send(token:string,contentType=true,extra:Record<string,unknown>={}){
    const res={code:200,body:undefined as any,setHeader(){return this;},status(code:number){this.code=code;return this;},json(value:unknown){this.body=value;return this;},end(){return this;}};
    await handler({body:{event_token:token,...extra},is:()=>contentType},res);return res;
  }
  const sign=(events:unknown,now=Date.now())=>protocol.signEventsV2(events,{issuer,kid:ssoJwk.kid,key:sso.privateKey,algorithm:'EdDSA'},clientId,now);
  const verify=(receipt:string,request:string)=>protocol.verifyReceiptV2(receipt,request,rpKeys,{issuer:clientId,audience:issuer,algorithms:['EdDSA']});
  return{send,sign,verify,state,stats:connection.stats,sso,rp};
}

test('actual Account receiver signs a bound positive receipt only after the native AOF barrier completes',async()=>{
  const held=gate(),entered=gate(),event=makeEvent(),local=await seed(event);
  const f=await receiver({faults:{beforePostWait:async()=>{entered.open();await held.promise;}}}),token=await f.sign([event]);
  let settled=false;const pending=f.send(token).then(value=>{settled=true;return value;});
  await Promise.race([entered.promise,pending.then(()=>{throw Error('Receiver returned before reaching the persistence barrier.');})]);
  assert.equal(settled,false);assert.equal(f.state.signed,0);
  const applied=await effects(event,local);assert.equal(applied.session,0);assert.equal(applied.fence,event.payload.sub);assert.ok(applied.receipt);
  held.open();const reply=await pending;assert.equal(reply.code,200);assert.deepEqual(await f.verify(reply.body.receipt_token,token),{result:'completed'});
  assert.equal(f.stats.waits,2);assert.equal(f.stats.evals,1);assert.equal(f.stats.disconnected,1);
});

test('exact duplicate and concurrent deliveries retain one digest and safe terminal state',async()=>{
  const event=makeEvent(),local=await seed(event),f=await receiver(),token=await f.sign([event]);
  const replies=await Promise.all(Array.from({length:6},()=>f.send(token)));
  for(const reply of replies){assert.equal(reply.code,200);assert.equal((await f.verify(reply.body.receipt_token,token)).result,'completed');}
  const renewed=await f.sign([event]),reply=await f.send(renewed);assert.equal(reply.code,200);assert.equal((await f.verify(reply.body.receipt_token,renewed)).result,'completed');
  await assert.rejects(f.verify(reply.body.receipt_token,token));
  const result=await effects(event,local);assert.equal(result.session,0);assert.equal(result.index,0);assert.equal(result.fence,event.payload.sub);
  assert.equal(result.receipt,logoutV2Jobs([event],issuer).jobs[0].digest);assert.equal(await admins.AOF.ttl(logoutV2Jobs([event],issuer).keys[0]),-1);
});

test('known metadata no-ops are durably completed without changing local claims and safely mix with logout',async()=>{
  const keep=makeEvent(),keepLocal=await seed(keep,admins.AOF,{claims:{name:'Before',roles:['reader']}}),original=await admins.AOF.get('acct:sess:'+keepLocal);
  const metadata=ACCOUNT_V2_NOOP_TYPES.map(type=>({id:crypto.randomUUID(),type,payload:{...keep.payload,name:'Must not be applied here'}}));
  const f=await receiver(),first=await f.sign(metadata),accepted=await f.send(first);
  assert.equal(accepted.code,200);assert.equal((await f.verify(accepted.body.receipt_token,first)).result,'completed');
  assert.equal(await admins.AOF.get('acct:sess:'+keepLocal),original);assert.equal(await admins.AOF.get('acct:ssorevoked:'+keep.payload.sid),null);
  for(const event of metadata)assert.equal(await admins.AOF.get(logoutV2Jobs([event],issuer).keys[0]),logoutV2Jobs([event],issuer).jobs[0].digest);
  const logout=makeEvent(),local=await seed(logout),mixed=await f.sign([metadata[0],logout,...metadata.slice(1)]),reply=await f.send(mixed);
  assert.equal(reply.code,200);assert.equal((await f.verify(reply.body.receipt_token,mixed)).result,'completed');
  assert.equal((await effects(logout,local)).session,0);assert.equal(await admins.AOF.get('acct:sess:'+keepLocal),original);
  const fresh=makeEvent(),freshLocal=await seed(fresh),changed={...metadata[0],payload:{...metadata[0].payload,name:'Different content'}};
  const conflicted=await f.sign([fresh,changed]),denied=await f.send(conflicted);
  assert.equal(denied.code,200);assert.deepEqual(await f.verify(denied.body.receipt_token,conflicted),{result:'rejected',errorCode:'event_conflict'});
  assert.deepEqual(await effects(fresh,freshLocal),{session:1,index:1,fence:null,receipt:null});assert.equal(await admins.AOF.get('acct:sess:'+keepLocal),original);
});

test('actual singleton Account createSession and getSession share the real v2 revocation keyspace',async()=>{
  assert.equal(process.env.DOTENV_CONFIG_PATH,'/dev/null');
  const previous={SSO_ISSUER:process.env.SSO_ISSUER,REDIS_URL:process.env.REDIS_URL,SSO_BACKCHANNEL_PROTOCOL:process.env.SSO_BACKCHANNEL_PROTOCOL,OIDC_CLIENT_PRIVATE_STORE_FILE:process.env.OIDC_CLIENT_PRIVATE_STORE_FILE};
  process.env.SSO_ISSUER=issuer;process.env.REDIS_URL=urls.AOF;process.env.SSO_BACKCHANNEL_PROTOCOL='1';delete process.env.OIDC_CLIENT_PRIVATE_STORE_FILE;
  const singleton=await import('../account/server/src/redis.js');
  try{
    await singleton.redis.ping();assert.equal(/^run_id:([^\r\n]+)\r?$/m.exec(await singleton.redis.info('server'))?.[1],process.env.ACCOUNT_V2_AOF_RUN_ID);
    const session=await import('../account/server/src/session.js'),event=makeEvent(),now=Math.floor(Date.now()/1000);
    const data={sub:event.payload.sub.toUpperCase(),ssoSid:event.payload.sid.toUpperCase(),claims:{name:'Synthetic'},accessToken:'synthetic-access',accessExpiresAt:now+300,amr:['pwd'],createdAt:now};
    const local=await session.createSession(data,300);assert.equal((await session.getSession(local))?.ssoSid,event.payload.sid);
    assert.deepEqual(await admins.AOF.smembers('acct:ssosid:'+event.payload.sid),[local]);
    const f=await receiver(),token=await f.sign([event]),reply=await f.send(token);
    assert.equal(reply.code,200);assert.equal((await f.verify(reply.body.receipt_token,token)).result,'completed');
    assert.equal(await session.getSession(local),null);assert.equal(await admins.AOF.exists('acct:sess:'+local),0);
    await assert.rejects(session.createSession(data,300),/sso_session_revoked/);
  }finally{
    singleton.redis.disconnect();
    for(const [key,value] of Object.entries(previous))if(value===undefined)delete process.env[key];else process.env[key]=value;
  }
});



test('server-owned login flow consumes once by exact state and byte CAS on real Redis',async()=>{
 const store=createLoginFlowStore({get:key=>admins.AOF.get(key),set:(key,value,ex,ttl,nx)=>admins.AOF.set(key,value,ex,ttl,nx),eval:(script,count,...args)=>admins.AOF.eval(script,count,...args)});
 const data={verifier:'v'.repeat(43),state:'s'.repeat(22),nonce:'n'.repeat(22),returnTo:'/profile'},id=await store.create(data),key='acct:login-flow:'+id;
 const ttl=await admins.AOF.ttl(key);assert.ok(ttl>590&&ttl<=600);
 assert.equal(await store.consume(id,'x'.repeat(22)),null);assert.equal(await admins.AOF.exists(key),1);
 const results=await Promise.all(Array.from({length:16},()=>store.consume(id,data.state)));assert.equal(results.filter(Boolean).length,1);
 assert.equal(await admins.AOF.exists(key),0);assert.equal(await store.consume(JSON.stringify(data),data.state),null);
 const broken=await store.create(data);await admins.AOF.set('acct:login-flow:'+broken,JSON.stringify({...data,nonce:'invalid'}),'EX',600);
 await assert.rejects(store.consume(broken,data.state));assert.equal(await admins.AOF.exists('acct:login-flow:'+broken),1);
});

test('PQ-only session refresh preserves master SID and immutable evidence through actual Redis Lua',async()=>{
  let algorithms:('EdDSA'|'ML-DSA-65')[]=['EdDSA','ML-DSA-65'],unavailable=false;
  const policy=()=>({issuer,algorithms,revokedKids:[],assertCurrent:()=>{if(unavailable)throw Error('synthetic_policy_unavailable');}});
  const session=load('session.ts',{'node:crypto':crypto,'./redis.js':{redis:admins.AOF},'./config.js':{config:{sessionTtl:300}},
    './session-signature-policy.js':sessionSignaturePolicy,'./session-signature-runtime.js':{checkSessionSignature:sessionSignaturePolicy.createSessionSignatureGate(policy)}});
  const event=makeEvent(),now=Math.floor(Date.now()/1000);
  const data={sub:event.payload.sub,ssoSid:event.payload.sid,claims:{},accessToken:'synthetic-access',accessExpiresAt:now+120,amr:['pwd'],createdAt:now};
  const evidence={algorithm:'ML-DSA-65',kid:'synthetic-pq-key',issuer,revision:'2',policy:'both'};
  const local=await session.createSession(data,300);
  assert.equal(await session.updateSession(local,{...data,signatureEvidence:evidence}),false,'renewal cannot promote legacy evidence');
  algorithms=['ML-DSA-65'];assert.equal(await session.getSession(local),null);
  assert.equal(await admins.AOF.exists('acct:sess:'+local),0);
  assert.equal(await admins.AOF.exists('acct:ssorevoked:'+data.ssoSid),0,'local reauthentication must not revoke the master SID');
  const next=await session.createSession({...data,signatureEvidence:evidence},300);
  assert.equal((await session.getSession(next)).signatureEvidence.algorithm,'ML-DSA-65');
  assert.equal(await session.updateSession(next,{...data,signatureEvidence:{...evidence,revision:'3'}}),false);
  assert.equal(await session.updateSession(next,{...data,signatureEvidence:evidence,accessToken:'synthetic-renewed'}),true);
  unavailable=true;await assert.rejects(session.getSession(next),session.SessionStateUnavailable);
  assert.equal(await admins.AOF.exists('acct:sess:'+next),1,'uncertain policy must not destroy the session');
});

test('a later batch conflict is a signed rejection before any new effect',async()=>{
  const old=makeEvent(),fresh=makeEvent(),oldLocal=await seed(old),freshLocal=await seed(fresh),f=await receiver();
  assert.equal((await f.send(await f.sign([old]))).code,200);
  const conflict={...old,payload:{...old.payload,extra:'changed'}},token=await f.sign([fresh,conflict]),reply=await f.send(token);
  assert.equal(reply.code,200);assert.deepEqual(await f.verify(reply.body.receipt_token,token),{result:'rejected',errorCode:'event_conflict'});
  assert.deepEqual(await effects(fresh,freshLocal),{session:1,index:1,fence:null,receipt:null});assert.equal((await effects(old,oldLocal)).fence,old.payload.sub);
});

test('subject or original master-SID mismatches are retryable and cannot partially apply a batch',async()=>{
  for(const patch of [{sub:crypto.randomUUID()},{ssoSid:crypto.randomUUID()}]){
    await admins.AOF.flushdb();const first=makeEvent(),bad=makeEvent(),a=await seed(first),b=await seed(bad,admins.AOF,patch),f=await receiver();
    const reply=await f.send(await f.sign([first,bad]));assert.equal(reply.code,503);assert.equal(f.state.signed,0);
    assert.deepEqual(await effects(first,a),{session:1,index:1,fence:null,receipt:null});assert.equal((await effects(bad,b)).session,1);
  }
});

test('wrong Redis key types are retryable and all are checked before effects',async()=>{
  for(const kind of ['receipt','index','fence','session']){
    await admins.AOF.flushdb();const first=makeEvent(),bad=makeEvent(),a=await seed(first),b=await seed(bad),jobs=logoutV2Jobs([bad],issuer);
    const target=kind==='receipt'?jobs.keys[0]:kind==='index'?jobs.keys[1]:kind==='fence'?jobs.keys[2]:'acct:sess:'+b;
    await admins.AOF.del(target);await admins.AOF.lpush(target,'synthetic-wrong-type');
    const f=await receiver(),reply=await f.send(await f.sign([first,bad]));assert.equal(reply.code,503,kind);assert.equal(f.state.signed,0);
    assert.deepEqual(await effects(first,a),{session:1,index:1,fence:null,receipt:null});
  }
});

test('malformed receipt strings are state unavailability rather than permanent content-conflict rejections',async()=>{
  for(const prior of ['1','A'.repeat(64),'0'.repeat(63),'z'.repeat(64)]){
    await admins.AOF.flushdb();const first=makeEvent(),bad=makeEvent(),a=await seed(first),b=await seed(bad);
    await admins.AOF.set(logoutV2Jobs([bad],issuer).keys[0],prior);
    const f=await receiver(),reply=await f.send(await f.sign([first,bad]));assert.equal(reply.code,503);assert.equal(f.state.signed,0);
    assert.deepEqual(await effects(first,a),{session:1,index:1,fence:null,receipt:null});assert.equal((await effects(bad,b)).session,1);
  }
});

test('conflicting subjects for the same master SID in one batch fail before creating terminal state',async()=>{
  const first=makeEvent(),second={...makeEvent(),payload:{sub:crypto.randomUUID(),sid:first.payload.sid}},f=await receiver();
  const reply=await f.send(await f.sign([first,second]));assert.equal(reply.code,503);assert.equal(f.state.signed,0);
  assert.equal(await admins.AOF.dbsize(),0);
});

test('unsupported/invalid business events have signed permanent results, while invalid envelopes never touch storage',async()=>{
  const f=await receiver(),event=makeEvent();
  for(const [value,errorCode] of [[{...event,type:'future.kind'},'unsupported_event'],[{...event,payload:{sub:'invalid',sid:event.payload.sid}},'invalid_event']] as const){
    const token=await f.sign([value]),reply=await f.send(token);assert.equal(reply.code,200);assert.equal((await f.verify(reply.body.receipt_token,token)).errorCode,errorCode);
  }
  assert.equal(f.state.processed,0);
  const bad=await new jose.SignJWT({v:2,events:[event],batch_hash:'0'.repeat(64)}).setProtectedHeader({alg:'EdDSA',typ:protocol.EVENT_V2_TYPE,kid:'sso-test'})
    .setIssuer(issuer).setAudience(clientId).setIssuedAt().setExpirationTime('120s').setJti(crypto.randomUUID()).sign(f.sso.privateKey);
  assert.equal((await f.send(bad)).code,503);assert.equal(f.state.processed,0);
  const good=await f.sign([event]);assert.equal((await f.send(good,false)).code,415);assert.equal((await f.send(good,true,{other:'field'})).code,415);
  assert.equal(f.state.processed,0);
});

test('expiry after durable effects prevents a stale positive receipt and a fresh re-signed retry completes',async()=>{
  const event=makeEvent(),local=await seed(event);let at=Date.now();
  const f=await receiver({receiptNow:()=>at,faults:{afterEval:()=>{at=Date.now()+200000;}}}),token=await f.sign([event]);
  const reply=await f.send(token);assert.equal(reply.code,503);assert.equal(reply.body.receipt_token,undefined);assert.equal((await effects(event,local)).session,0);
  const recovered=await receiver(),fresh=await recovered.sign([event]),ok=await recovered.send(fresh);assert.equal(ok.code,200);assert.equal((await recovered.verify(ok.body.receipt_token,fresh)).result,'completed');
});

test('lost EVAL replies, failed persistence or disconnected/replaced connections never produce success',async()=>{
  for(const faults of [{lostEvalReply:true},{failWait:'post' as const},{disconnectAfterEval:true},{changeClientId:true}]){
    await admins.AOF.flushdb();const event=makeEvent(),local=await seed(event),f=await receiver({faults}),token=await f.sign([event]);
    const reply=await f.send(token);assert.equal(reply.code,503);assert.equal(f.state.signed,0);assert.equal((await effects(event,local)).session,0);
    const retry=await receiver(),fresh=await retry.sign([event]),ok=await retry.send(fresh);assert.equal(ok.code,200);assert.equal((await retry.verify(ok.body.receipt_token,fresh)).result,'completed');
  }
});

test('unsupported persistence, eviction policy and pre-effect WAITAOF timeout refuse before mutation',async()=>{
  for(const kind of ['NOAOF','EVICT','AOF']){
    const event=makeEvent(),local=await seed(event,admins[kind]),f=await receiver({url:urls[kind],...(kind==='AOF'?{faults:{failWait:'pre' as const}}:{})});
    const reply=await f.send(await f.sign([event]));assert.equal(reply.code,503);assert.equal(f.stats.evals,0);assert.equal(f.state.signed,0);
    assert.deepEqual(await effects(event,local,admins[kind]),{session:1,index:1,fence:null,receipt:null});
  }
});

test('native Redis time refuses an expired signed-operation deadline before effects',async()=>{
  const event=makeEvent(),local=await seed(event);
  await assert.rejects(processLogoutV2([event],issuer,Math.floor(Date.now()/1000)-20,urls.AOF),code('durability_unavailable'));
  assert.deepEqual(await effects(event,local),{session:1,index:1,fence:null,receipt:null});
});

test('v2 health performs the actual no-effect durability probe and cannot report ready for incompatible Redis',async()=>{
  const source=fs.readFileSync(new URL('../account/server/src/server.ts',import.meta.url),'utf8');
  const parsed=ts.createSourceFile('server.ts',source,ts.ScriptTarget.Latest,true);let handlerSource='';
  const visit=(node:ts.Node)=>{if(ts.isCallExpression(node)&&ts.isPropertyAccessExpression(node.expression)&&node.expression.expression.getText(parsed)==='app'
    &&node.expression.name.text==='get'&&node.arguments[0]?.getText(parsed)==="'/healthz'")handlerSource=node.arguments[1].getText(parsed);ts.forEachChild(node,visit);};visit(parsed);assert.ok(handlerSource);
  for(const [kind,version] of [['AOF',2],['NOAOF',2],['EVICT',2],['NOAOF',1]] as const){
    const connection=connector(urls[kind]);let probes=0;
    const scope:Record<string,any>={pq:null,redis:admins[kind],isSetupSealed:()=>false,config:{clientId,issuer,backchannelProtocol:version,redisUrl:urls[kind]},
      checkLogoutV2Readiness:async(url:string)=>{probes++;return checkLogoutV2Readiness(url,connection.connect);}};
    vm.runInNewContext(ts.transpileModule('globalThis.handler='+handlerSource,{compilerOptions:{module:ts.ModuleKind.CommonJS,target:ts.ScriptTarget.ES2022}}).outputText,scope);
    const res={code:200,body:{} as any,headers:{} as Record<string,string>,setHeader(k:string,v:string){this.headers[k]=v;},status(code:number){this.code=code;return this;},json(body:unknown){this.body=body;return this;}};
    await scope.handler({},res);const expectedReady=version===1||kind==='AOF';assert.equal(res.code,expectedReady?200:503);
    if(version===2){assert.equal(res.body.backchannel_ready,expectedReady);if(!expectedReady)assert.equal(res.body.error,'backchannel_unavailable');}
    else{assert.equal(Object.hasOwn(res.body,'backchannel_ready'),false);assert.equal(probes,0);}
    assert.equal(connection.stats.evals,0);assert.equal(await admins[kind].dbsize(),0);
  }
  for(const faults of [{failWait:'pre' as const},{changeReadinessClientId:true}]){
    const connection=connector(urls.AOF,faults);await assert.rejects(checkLogoutV2Readiness(urls.AOF,connection.connect),code('durability_unavailable'));
    assert.equal(connection.stats.evals,0);assert.equal(connection.stats.disconnected,1);
  }
});

test('a cached positive health check never bypasses per-request persistence admission',async()=>{
  await checkLogoutV2Readiness(urls.AOF);
  const event=makeEvent(),local=await seed(event),f=await receiver({faults:{failWait:'pre'}});
  const reply=await f.send(await f.sign([event]));assert.equal(reply.code,503);assert.equal(f.stats.waits,1);assert.equal(f.stats.evals,0);assert.equal(f.state.signed,0);
  assert.deepEqual(await effects(event,local),{session:1,index:1,fence:null,receipt:null});
});
