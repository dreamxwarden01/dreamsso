import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import vm from 'node:vm';
import ts from 'typescript';
import * as jose from 'jose';
import {createAccountOidcCrypto} from '../src/oidc-crypto.js';
import * as policy from '../src/signature-policy.js';
import * as wire from '../src/backchannel-v2.js';
import * as keyControl from '../src/pqc/keyControl.js';

const active=()=>{};
const issuer='https://issuer.synthetic.invalid',clientId='account',nonce='synthetic-nonce';
const pairs=Promise.all([jose.generateKeyPair('ML-DSA-65'),jose.generateKeyPair('ML-DSA-65'),jose.generateKeyPair('EdDSA')]);
function load(relative:string,deps:Record<string,unknown>){
  const source=fs.readFileSync(new URL('../src/'+relative,import.meta.url),'utf8');
  const code=ts.transpileModule(source,{compilerOptions:{module:ts.ModuleKind.CommonJS,target:ts.ScriptTarget.ES2022,esModuleInterop:true}}).outputText;
  const exports:Record<string,any>={};
  vm.runInNewContext(code,{exports,URL,URLSearchParams,Buffer,Date,AbortSignal,console:{log(){},error(){}},
    require:(name:string)=>{assert.ok(Object.hasOwn(deps,name),name);return deps[name];}});
  return exports;
}
function response(){return{code:200,body:undefined as any,setHeader(){return this;},set(){return this;},status(code:number){this.code=code;return this;},json(body:unknown){this.body=body;return this;},end(){return this;}};}
const router=()=>({handler:undefined as unknown as Function,post(_path:string,fn:Function){this.handler=fn;},all(_path:string,fn:Function){this.handler=fn;}});
async function fixture(){
  const[sso,rp,ed]=await pairs;
  const purposes:string[]=[];
  const api=createAccountOidcCrypto({context:()=>({issuer,clientId}),selectSigner:purpose=>{purposes.push(purpose);return{kid:'account-ml',key:rp.privateKey,algorithm:'ML-DSA-65',assertCurrent:active};},
    verification:()=>({keys:async()=>sso.publicKey,algorithms:['ML-DSA-65'],assertCurrent:active})});
  const mint=(extra:Record<string,unknown>={},algorithm:policy.AccountSignatureAlgorithm='ML-DSA-65',typ='JWT',iss=issuer,aud=clientId)=>new jose.SignJWT({nonce,sub:crypto.randomUUID(),sid:crypto.randomUUID(),azp:clientId,...extra})
    .setProtectedHeader({alg:algorithm,typ,kid:'sso-test'}).setIssuer(iss).setAudience(aud).setIssuedAt().setExpirationTime('120s')
    .sign(algorithm==='EdDSA'?ed.privateKey:sso.privateKey);
  return{sso,rp,ed,api,mint,purposes};
}

test('explicit ML signer signs assertions and verified receipts without token-driven negotiation',async()=>{
  const f=await fixture(),token=await f.api.s2sAssertion('/token');
  const result=await jose.jwtVerify(token,f.rp.publicKey,{issuer:clientId,audience:issuer,algorithms:['ML-DSA-65']});
  assert.equal(result.protectedHeader.alg,'ML-DSA-65');assert.equal(result.protectedHeader.kid,'account-ml');
  assert.equal(result.payload.sub,clientId);assert.equal(result.payload.path,'/token');assert.equal(result.payload.method,'POST');
  assert.equal(result.payload.exp!-result.payload.iat!,60);assert.match(result.payload.jti!,/^[a-f0-9-]{36}$/);
  await assert.rejects(f.api.s2sAssertion('/token?wrong'),/invalid_assertion_path/);
  const events=[{id:crypto.randomUUID(),type:'logout',payload:{sub:crypto.randomUUID(),sid:crypto.randomUUID()}}];
  const request=await wire.signEventsV2(events,{issuer,kid:'sso-ml',key:f.sso.privateKey,algorithm:'ML-DSA-65'},clientId);
  const binding=await wire.verifyEventsV2(request,async()=>f.sso.publicKey,{issuer,audience:clientId,algorithms:['ML-DSA-65']});
  const receipt=await f.api.signEventReceipt(binding,'completed');
  assert.equal(jose.decodeProtectedHeader(receipt).alg,'ML-DSA-65');
  assert.deepEqual(f.purposes,['client-assertion','event-receipt']);
  assert.equal((await wire.verifyReceiptV2(receipt,request,async()=>f.rp.publicKey,{issuer:clientId,audience:issuer,algorithms:['ML-DSA-65']})).result,'completed');
  const other=await wire.signEventsV2(events,{issuer,kid:'sso-ml',key:f.sso.privateKey,algorithm:'ML-DSA-65'},clientId);
  await assert.rejects(wire.verifyReceiptV2(receipt,other,async()=>f.rp.publicKey,{issuer:clientId,audience:issuer,algorithms:['ML-DSA-65']}));
});

test('ML ID verification keeps nonce, issuer, audience, type and time boundaries; Ed is rejected by ML-only policy',async()=>{
  const f=await fixture(),token=await f.mint();assert.equal((await f.api.verifyIdToken(token,nonce)).nonce,nonce);
  await assert.rejects(f.api.verifyIdToken(token,'wrong'),/nonce_mismatch/);
  await assert.rejects(f.api.verifyIdToken(token,''),/nonce_mismatch/);
  await assert.rejects(f.api.verifyIdToken(await f.mint({},'EdDSA'),nonce),{code:'ERR_JOSE_ALG_NOT_ALLOWED'});
  for(const bad of [await f.mint({},'ML-DSA-65','events-v2+jwt'),await f.mint({},'ML-DSA-65','JWT','https://wrong.invalid'),await f.mint({},'ML-DSA-65','JWT',issuer,'other'),await f.mint({nbf:Math.floor(Date.now()/1000)+300})])await assert.rejects(f.api.verifyIdToken(bad,nonce));
  const expired=await new jose.SignJWT({nonce}).setProtectedHeader({alg:'ML-DSA-65',typ:'JWT',kid:'sso-ml'}).setIssuer(issuer).setAudience(clientId).setIssuedAt().setExpirationTime(Math.floor(Date.now()/1000)-1).sign(f.sso.privateKey);
  await assert.rejects(f.api.verifyIdToken(expired,nonce),{code:'ERR_JWT_EXPIRED'});
});

test('default legacy policy cannot accept ML and invalid explicit policies never fall back',async()=>{
  const f=await fixture(),token=await f.mint();let lookups=0;
  const api=createAccountOidcCrypto({context:()=>({issuer,clientId}),selectSigner:()=>({kid:'ed',key:f.ed.privateKey,algorithm:'EdDSA',assertCurrent:active}),
    verification:()=>({keys:async()=>{lookups++;return f.sso.publicKey;},algorithms:policy.LEGACY_ACCOUNT_ALGORITHMS,assertCurrent:active})});
  await assert.rejects(api.verifyIdToken(token,nonce),{code:'ERR_JOSE_ALG_NOT_ALLOWED'});assert.equal(lookups,0);
  for(const algorithms of [[],['HS256'],['ML-DSA-65','ML-DSA-65'],new Array(1),undefined])assert.throws(()=>policy.verificationPolicy({keys:async()=>f.sso.publicKey,algorithms:algorithms as any,assertCurrent:active}),/invalid_algorithm_policy/);
  const noAlgorithm=createAccountOidcCrypto({context:()=>({issuer,clientId}),selectSigner:()=>({kid:'ml',key:f.rp.privateKey} as any),verification:()=>({keys:async()=>f.sso.publicKey,algorithms:['ML-DSA-65'],assertCurrent:active})});
  await assert.rejects(noAlgorithm.s2sAssertion('/token'),/invalid_algorithm_policy/);
});

test('generic factories require explicit trusted policy and never inherit an omitted legacy profile',()=>{
  assert.throws(()=>createAccountOidcCrypto({context:()=>({issuer,clientId}),selectSigner:()=>({})} as any),/invalid_signature_dependencies/);
  const config={issuer,clientId,internal:issuer,backchannelProtocol:2};
  const back=load('routes/backchannel.ts',{express:{Router:router},jose,'../signature-policy.js':policy,'../config.js':{config},
    '../sso-public-jwks.js':{},'../redis.js':{},'../session.js':{},'../backchannel-v2.js':wire,'../logout-v2.js':{},'../oidc.js':{signEventReceipt(){throw Error('unused');}}});
  assert.throws(()=>back.createAccountBackchannelRouter(),/invalid_signature_dependencies/);
  assert.throws(()=>back.createAccountBackchannelRouter({signReceipt(){}}),/invalid_signature_dependencies/);
  const keys=load('routes/client-key.ts',{express:{Router:router},jose,'../signature-policy.js':policy,'../pqc/keyControl.js':keyControl});
  assert.throws(()=>keys.createClientKeyRouter({verificationKey:async()=>({})}),/invalid_signature_dependencies/);
});

test('verification copies a trusted algorithm snapshot before asynchronous key lookup',async()=>{
  const f=await fixture(),token=await f.mint();let release!:()=>void,started!:()=>void;
  const waiting=new Promise<void>(yes=>release=yes),entered=new Promise<void>(yes=>started=yes),algorithms:policy.AccountSignatureAlgorithm[]=['ML-DSA-65'];
  const api=createAccountOidcCrypto({context:()=>({issuer,clientId}),selectSigner:()=>({kid:'ml',key:f.rp.privateKey,algorithm:'ML-DSA-65',assertCurrent:active}),
    verification:()=>({keys:async()=>{started();await waiting;return f.sso.publicKey;},algorithms,assertCurrent:active})});
  const pending=api.verifyIdToken(token,nonce);await entered;algorithms[0]='EdDSA';release();assert.equal((await pending).nonce,nonce);
  await assert.rejects(api.verifyIdToken(token,nonce),{code:'ERR_JOSE_ALG_NOT_ALLOWED'});
});

test('OIDC evidence comes from verified header and trusted policy metadata only after flow checks',async()=>{
  const f=await fixture(),token=await f.mint({signatureEvidence:{revision:'forged',policy:'forged'}});
  const api=createAccountOidcCrypto({context:()=>({issuer,clientId}),selectSigner:()=>({kid:'rp',key:f.rp.privateKey,algorithm:'ML-DSA-65',assertCurrent:active}),
    verification:()=>({keys:async()=>f.sso.publicKey,algorithms:['ML-DSA-65'],assertCurrent:active,metadata:{revision:'8',policy:'pq-required'}})});
  assert.deepEqual((await api.verifyIdTokenWithEvidence(token,nonce)).evidence,{algorithm:'ML-DSA-65',kid:'sso-test',issuer,revision:'8',policy:'pq-required'});
  assert.equal((await f.api.verifyIdTokenWithEvidence(token,nonce)).evidence,null);
  await assert.rejects(api.verifyIdTokenWithEvidence(token,'wrong'),/nonce_mismatch/);
});

test('post-crypto assertion rejects a profile revoked during async verify or sign and receives the verified header',async t=>{
  const f=await fixture(),token=await f.mint();const revoked=Error('synthetic_profile_revoked');let stale=false,checked=0;
  const api=createAccountOidcCrypto({context:()=>({issuer,clientId}),
    selectSigner:()=>({kid:'account-ml',key:f.rp.privateKey,algorithm:'ML-DSA-65',assertCurrent:()=>{checked++;if(stale)throw revoked;}}),
    verification:()=>({keys:async()=>{stale=true;return f.sso.publicKey;},algorithms:['ML-DSA-65'],assertCurrent:header=>{
      assert.equal(header.alg,'ML-DSA-65');assert.equal(header.kid,'sso-test');checked++;if(stale)throw revoked;
    }})});
  await assert.rejects(api.verifyIdToken(token,nonce),error=>error===revoked);assert.equal(checked,1);
  stale=false;
  const original=crypto.webcrypto.subtle.sign.bind(crypto.webcrypto.subtle) as (...args:any[])=>Promise<ArrayBuffer>;
  t.mock.method(crypto.webcrypto.subtle,'sign',async(...args:any[])=>{const bytes=await original(...args);stale=true;return bytes;});
  await assert.rejects(api.s2sAssertion('/token'),error=>error===revoked);assert.equal(checked,2);
});

test('actual v2 receiver uses trusted ML policy, retains effect-before-receipt order and 503 rejection class',async()=>{
  const f=await fixture();let effects=0,unavailable=false;const purposes:string[]=[];
  const config={issuer,clientId,internal:issuer,backchannelProtocol:2,redisUrl:'redis://unused.invalid'};
  const exported=load('routes/backchannel.ts',{express:{Router:router},jose,'../signature-policy.js':policy,'../config.js':{config},
    '../sso-public-jwks.js':{createSsoPublicJwks(){throw Error('default_trust_used');}},'../redis.js':{redis:{}},'../session.js':{},'../backchannel-v2.js':wire,
    '../logout-v2.js':{LogoutV2Error:class extends Error{},ACCOUNT_V2_NOOP_TYPES:[],processLogoutV2:async()=>{if(unavailable)throw Error('synthetic_storage_unavailable');effects++;}},'../oidc.js':{signEventReceipt(){throw Error('default_signer_used');}}});
  const route=exported.createAccountBackchannelRouter({verification:(purpose:string)=>{purposes.push(purpose);return{keys:async()=>f.sso.publicKey,algorithms:['ML-DSA-65'],assertCurrent:active};},
    signReceipt:async(...args:Parameters<typeof f.api.signEventReceipt>)=>{assert.equal(effects,1);return f.api.signEventReceipt(...args);}});
  const events=[{id:crypto.randomUUID(),type:'logout',payload:{sid:crypto.randomUUID(),sub:crypto.randomUUID()}}];
  const send=async(token:string)=>{const res=response();await route.handler({body:{event_token:token},is:()=>true},res);return res;};
  const ed=await wire.signEventsV2(events,{issuer,kid:'ed',key:f.ed.privateKey,algorithm:'EdDSA'},clientId);assert.equal((await send(ed)).code,503);assert.equal(effects,0);
  const request=await wire.signEventsV2(events,{issuer,kid:'sso-ml',key:f.sso.privateKey,algorithm:'ML-DSA-65'},clientId);
  const accepted=await send(request);assert.equal(accepted.code,200);assert.equal(effects,1);
  assert.equal((await wire.verifyReceiptV2(accepted.body.receipt_token,request,async()=>f.rp.publicKey,{issuer:clientId,audience:issuer,algorithms:['ML-DSA-65']})).result,'completed');
  unavailable=true;const failed=await send(request);assert.equal(failed.code,503);assert.equal(failed.body.error,'events_unavailable');assert.equal(effects,1);
  assert(purposes.every(x=>x==='events-v2'));
});

test('actual v1 receiver keeps signed-purpose, time and completion/replay handling with explicit policy',async()=>{
  const f=await fixture(),completed=new Map();let effects=0;
  const config={issuer,clientId,internal:issuer,backchannelProtocol:1};
  const exported=load('routes/backchannel.ts',{express:{Router:router},jose,'../signature-policy.js':policy,'../config.js':{config},
    '../sso-public-jwks.js':{},'../backchannel-v2.js':wire,'../logout-v2.js':{},'../oidc.js':{signEventReceipt(){throw Error('unexpected_v2_receipt');}},
    '../redis.js':{redis:{get:async(key:string)=>completed.get(key),set:async(key:string,value:string)=>completed.set(key,value)}},'../session.js':{revokeBySsoSid:async()=>{effects++;}}});
  const route=exported.createAccountBackchannelRouter({verification:(purpose:string)=>{assert.equal(purpose,'events-v1');return{keys:async()=>f.sso.publicKey,algorithms:['ML-DSA-65'],assertCurrent:active};},signReceipt(){throw Error('unexpected_v2_receipt');}});
  const events=[{id:crypto.randomUUID(),type:'logout',payload:{sid:crypto.randomUUID(),sub:crypto.randomUUID()}}];
  const mint=(alg:'EdDSA'|'ML-DSA-65',typ='events+jwt',at=Math.floor(Date.now()/1000))=>new jose.SignJWT({events}).setProtectedHeader({alg,typ,kid:'synthetic'})
    .setIssuer(issuer).setAudience(clientId).setIssuedAt(at).setExpirationTime(at+120).sign(alg==='EdDSA'?f.ed.privateKey:f.sso.privateKey);
  const send=async(token:string)=>{const res=response();await route.handler({body:{event_token:token}},res);return res;};
  assert.equal((await send(await mint('EdDSA'))).code,401);assert.equal((await send(await mint('ML-DSA-65','JWT'))).code,401);
  assert.equal((await send(await mint('ML-DSA-65','events+jwt',Math.floor(Date.now()/1000)-600))).code,401);assert.equal(effects,0);
  const token=await mint('ML-DSA-65');assert.equal((await send(token)).code,204);assert.equal((await send(token)).code,204);assert.equal(effects,1);
});

test('actual client-key commands apply the same trusted policy and preserve nonce/method/type/error rules',async()=>{
  const f=await fixture(),seen=new Set<string>(),purposes:string[]=[];let schedules=0,reads=0,nonceUnavailable=false;
  const exported=load('routes/client-key.ts',{express:{Router:router},jose,'../signature-policy.js':policy,'../pqc/keyControl.js':keyControl});
  const route=exported.createClientKeyRouter({issuer:()=>issuer,audience:()=>clientId,
    verification:(purpose:string)=>{purposes.push(purpose);return{keys:async()=>f.sso.publicKey,algorithms:['ML-DSA-65'],assertCurrent:active};},
    claimNonce:async(key:string)=>{if(nonceUnavailable)throw Error('synthetic_unavailable');if(seen.has(key))return false;seen.add(key);return true;},
    status:async()=>{reads++;return{state:'active'};},schedule:async()=>{schedules++;return{state:'pending'};}});
  const mint=(reading:boolean,alg:'EdDSA'|'ML-DSA-65'='ML-DSA-65',payload:Record<string,unknown>={})=>new jose.SignJWT(reading?{method:'GET',path:'/internal/rotate-client-key',...payload}:payload)
    .setProtectedHeader({alg,typ:reading?'client-key-status+jwt':'rotate+jwt',kid:'synthetic'}).setIssuer(issuer).setAudience(clientId).setIssuedAt().setExpirationTime('60s').setJti(crypto.randomUUID()).sign(alg==='EdDSA'?f.ed.privateKey:f.sso.privateKey);
  const send=async(method:string,token:string)=>{const res=response();await route.handler({method,get:()=>method==='GET'?'Bearer '+token:'',body:{token}},res);return res;};
  assert.equal((await send('GET',await mint(true,'EdDSA'))).code,401);assert.equal(seen.size,0);assert.equal(reads,0);
  const valid=await mint(true);assert.equal((await send('GET',valid)).code,200);assert.equal((await send('GET',valid)).code,401);assert.equal(reads,1);
  assert.equal((await send('POST',await mint(false))).code,202);assert.equal(schedules,1);
  for(const token of [await mint(false),await mint(true,'ML-DSA-65',{method:'POST'}),await mint(true,'ML-DSA-65',{path:'/wrong'})])assert.equal((await send('GET',token)).code,401);
  assert.equal((await send('POST',await mint(true))).code,401);assert.equal(schedules,1);
  nonceUnavailable=true;const failed=await send('GET',await mint(true));assert.equal(failed.code,503);assert.equal(failed.body.error,'replay_guard_unavailable');
  assert(purposes.includes('client-key-status')&&purposes.includes('client-key-rotate'));
});


test('dynamic trusted metadata follows the verified key and cannot bypass currentness or nonce checks',async()=>{
  const f=await fixture();let calls=0,revoked=false,mode:'current'|'none'|'revoked'='current';
  const api=createAccountOidcCrypto({context:()=>({issuer,clientId}),selectSigner:()=>({kid:'rp',key:f.rp.privateKey,algorithm:'ML-DSA-65',assertCurrent:active}),
    verification:()=>({keys:async()=>f.sso.publicKey,algorithms:['ML-DSA-65'],metadata:{revision:'old',policy:'legacy'},
      assertCurrent:header=>{assert.equal(header.kid,'sso-test');if(revoked)throw Error('policy_changed');},
      metadataFor:async header=>{calls++;assert.equal(header.alg,'ML-DSA-65');assert.equal(header.kid,'sso-test');
        await Promise.resolve();if(mode==='revoked')revoked=true;return mode==='none'?null:{revision:'9',policy:'pq_only'};}})});
  const token=await f.mint();
  assert.deepEqual((await api.verifyIdTokenWithEvidence(token,nonce)).evidence,{algorithm:'ML-DSA-65',kid:'sso-test',issuer,revision:'9',policy:'pq_only'});
  await assert.rejects(api.verifyIdTokenWithEvidence(token,'wrong'),/nonce_mismatch/);assert.equal(calls,1);
  mode='none';assert.equal((await api.verifyIdTokenWithEvidence(token,nonce)).evidence,null);
  mode='revoked';await assert.rejects(api.verifyIdTokenWithEvidence(token,nonce),/policy_changed/);assert.equal(calls,3);
});

test('ML ID profile binds bounded integer lifetime, exact audience and UUID subject/session before evidence',async()=>{
  const f=await fixture(),now=Math.floor(Date.now()/1000);let evidenceReads=0;
  const api=createAccountOidcCrypto({context:()=>({issuer,clientId}),selectSigner:()=>({kid:'rp',key:f.rp.privateKey,algorithm:'ML-DSA-65',assertCurrent:active}),
    verification:()=>({keys:async()=>f.sso.publicKey,algorithms:['ML-DSA-65'],assertCurrent:active,
      metadataFor:async()=>{evidenceReads++;return{revision:'9',policy:'pq_only'};}})});
  const claims={iss:issuer,aud:clientId,azp:clientId,nonce,sub:crypto.randomUUID(),sid:crypto.randomUUID(),iat:now,exp:now+600};
  const sign=(payload:Record<string,unknown>)=>new jose.SignJWT(payload).setProtectedHeader({alg:'ML-DSA-65',typ:'JWT',kid:'sso-test'}).sign(f.sso.privateKey);
  assert.ok((await api.verifyIdTokenWithEvidence(await sign(claims),nonce)).evidence);
  const invalid=[{iat:undefined},{exp:undefined},{iat:now+0.5},{exp:now+599.5},{iat:-1},{iat:now+11},{iat:now-611},
    {exp:now+601},{exp:now},{iat:now+20,exp:now+19},{sub:'invalid'},{sid:'invalid'},{sid:undefined},{sub:undefined},
    {aud:[clientId]},{aud:[clientId,'other']},{azp:'other'},{azp:undefined}];
  for(const delta of invalid)await assert.rejects(api.verifyIdTokenWithEvidence(await sign({...claims,...delta}),nonce),
    e=>e instanceof jose.errors.JOSEError&&['ERR_JWT_CLAIM_VALIDATION_FAILED','ERR_JWT_EXPIRED'].includes(e.code));
  assert.equal(evidenceReads,1);
  const legacy=createAccountOidcCrypto({context:()=>({issuer,clientId}),selectSigner:()=>({kid:'ed',key:f.ed.privateKey,algorithm:'EdDSA',assertCurrent:active}),
    verification:()=>({keys:async()=>f.ed.publicKey,algorithms:['EdDSA'],assertCurrent:active})});
  const old=await new jose.SignJWT({iss:issuer,aud:clientId,nonce}).setProtectedHeader({alg:'EdDSA',typ:'JWT',kid:'old'}).sign(f.ed.privateKey);
  assert.equal((await legacy.verifyIdToken(old,nonce)).nonce,nonce,'legacy missing-claim behavior is unchanged');
});


test('ML token expiring during policy or metadata awaits cannot produce login evidence',async t=>{
 const f=await fixture(),start=Date.now(),seconds=Math.floor(start/1000);let clock=start;
 t.mock.method(Date,'now',()=>clock);
 const token=await new jose.SignJWT({nonce,sub:crypto.randomUUID(),sid:crypto.randomUUID(),azp:clientId,iss:issuer,aud:clientId,iat:seconds,exp:seconds+10})
  .setProtectedHeader({alg:'ML-DSA-65',typ:'JWT',kid:'sso-test'}).sign(f.sso.privateKey);
 for(const phase of ['policy','metadata']){
  clock=start;let metadataReads=0;
  const api=createAccountOidcCrypto({context:()=>({issuer,clientId}),selectSigner:()=>({kid:'rp',key:f.rp.privateKey,algorithm:'ML-DSA-65',assertCurrent:active}),
   verification:()=>({keys:async()=>f.sso.publicKey,algorithms:['ML-DSA-65'],assertCurrent:async()=>{await Promise.resolve();if(phase==='policy')clock=start+11000;},
    metadataFor:async()=>{metadataReads++;await Promise.resolve();clock=start+11000;return{revision:'9',policy:'pq_only'};}})});
  await assert.rejects(api.verifyIdTokenWithEvidence(token,nonce),error=>error instanceof jose.errors.JWTClaimValidationFailed);
  assert.equal(metadataReads,phase==='policy'?0:1);
 }
});
