import * as accountTrust from '../account/server/src/account-trust.js';
import * as sessionSignaturePolicy from '../account/server/src/session-signature-policy.js';
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import crypto from 'node:crypto';
import ts from 'typescript';
import * as jose from 'jose';
import * as rootSignaturePolicy from '../src/signaturePolicy.js';
import * as accountRuntime from '../account/server/src/pqc/runtime.js';

// Actual BFF modules and actual cryptography with synthetic keys. Only transport,
// configuration and durable stores are replaced; no real identity or endpoint.
function load(relative:string,dependencies:Record<string,unknown>) {
  dependencies={'../login-flow.js':{loginFlows:{consume:()=>{throw Error('unexpected_flow_read');}}},'./session-signature-policy.js':sessionSignaturePolicy,'../session-signature-policy.js':sessionSignaturePolicy,
    './session-signature-runtime.js':{checkSessionSignature:sessionSignaturePolicy.createSessionSignatureGate(()=>({issuer:'https://sso.example.invalid',algorithms:['EdDSA'],revokedKids:[],assertCurrent:()=>{}}))},...dependencies};
  const source=fs.readFileSync(new URL('../'+relative,import.meta.url),'utf8');
  const output=ts.transpileModule(source,{compilerOptions:{module:ts.ModuleKind.CommonJS,target:ts.ScriptTarget.ES2022,esModuleInterop:true}}).outputText;
  const exports:Record<string,any>={};
  vm.runInNewContext(output,{exports,URL,URLSearchParams,Buffer,Date,AbortSignal,console:{log(){},error(){}},
    require:(id:string)=>{assert.ok(Object.hasOwn(dependencies,id),id);return dependencies[id];}});
  return exports;
}
const issuer='https://sso.example.invalid',clientId='account',nonce='synthetic-nonce';
const config={issuer,clientId,internal:issuer,postLogoutRedirect:'https://account.example.invalid/',clientKeyFile:'unused'};
async function fixture() {
  const ed=await jose.generateKeyPair('EdDSA'),ec=await jose.generateKeyPair('ES256');
  const keys=jose.createLocalJWKSet({keys:[{...await jose.exportJWK(ed.publicKey),kid:'ed'}, {...await jose.exportJWK(ec.publicKey),kid:'ec'}]});
  const signing={...jose,createRemoteJWKSet:()=>keys};
  const publicReader=load('account/server/src/sso-public-jwks.ts',{jose:signing});
  const policy=load('account/server/src/signature-policy.ts',{'node:crypto':crypto,'./pqc/runtime.js':accountRuntime});
  const oidcCrypto=load('account/server/src/oidc-crypto.ts',{'node:crypto':crypto,jose:signing,
    './signature-policy.js':policy,'./backchannel-v2.js':{}});
  const oidc=load('account/server/src/oidc.ts',{'node:crypto':crypto,jose:signing,'./config.js':{config},
    './sso-public-jwks.js':publicReader,
    './account-trust.js':accountTrust,'./oidc-crypto.js':oidcCrypto,'./signature-policy.js':policy,
    './s2sFetch.js':{s2sFetch(){throw Error('unexpected_transport');}},'./client-key-store.js':{}});
  const mint=async(payload:Record<string,unknown>,typ:string|undefined='JWT',alg='EdDSA',overrides:{issuer?:string;audience?:string}={})=>{
    const key=alg==='EdDSA'?ed.privateKey:ec.privateKey;
    return new jose.SignJWT(payload).setProtectedHeader({alg,kid:alg==='EdDSA'?'ed':'ec',...(typ?{typ}:{})})
      .setIssuer(overrides.issuer??issuer).setAudience(overrides.audience??clientId).setIssuedAt().setExpirationTime('120s').sign(key);
  };
  return{oidc,mint,signing,ed,publicReader,policy};
}

test('Account ID verification accepts the real SSO token shape and enforces nonce, issuer, audience, algorithm and purpose',async()=>{
  const f=await fixture();
  const sender=load('src/oidc/tokens.ts',{jose,'../keys.js':{getSigningKey:async()=>({kid:'ed',privateKey:f.ed.privateKey,algorithm:'EdDSA'})},
    '../applicationTrust.js':{applicationTrust:()=>({signer:async()=>({kid:'ed',key:f.ed.privateKey,algorithm:'EdDSA',assertCurrent:()=>{}})})},
    '../signaturePolicy.js':rootSignaturePolicy,'../config.js':{config}});
  const token=await sender.mintIdToken({sub:crypto.randomUUID(),clientId,nonce,amr:['pwd'],authTime:Math.floor(Date.now()/1000),extra:{}});
  assert.equal((await f.oidc.verifyIdToken(token,nonce)).nonce,nonce);
  await assert.rejects(f.oidc.verifyIdToken(token,'wrong-nonce'),/nonce_mismatch/);
  const noNonce=await f.mint({});
  const emptyNonce=await f.mint({nonce:''});
  for(const missing of [undefined,null,'',false,0]){
    await assert.rejects(f.oidc.verifyIdToken(noNonce,missing),/nonce_mismatch/);
    await assert.rejects(f.oidc.verifyIdToken(emptyNonce,missing),/nonce_mismatch/);
  }
  for(const typ of ['events+jwt','at+jwt','verdict+jwt','rotate+jwt',undefined]){
    // An explicit undefined header is built separately because the helper has a default.
    const wrong=typ===undefined?await new jose.SignJWT({nonce}).setProtectedHeader({alg:'EdDSA',kid:'ed'})
      .setIssuer(issuer).setAudience(clientId).setIssuedAt().setExpirationTime('120s').sign(f.ed.privateKey):await f.mint({nonce},typ);
    await assert.rejects(f.oidc.verifyIdToken(wrong,nonce),typ??'missing typ');
  }
  await assert.rejects(f.oidc.verifyIdToken(await f.mint({nonce},'JWT','ES256'),nonce),/"alg"/);
  for(const override of [{issuer:'https://other.example.invalid'},{audience:'other-client'}])
    await assert.rejects(f.oidc.verifyIdToken(await f.mint({nonce},'JWT','EdDSA',override),nonce));
});

test('Account event verification rejects other valid signed purposes and algorithms before durable effects',async()=>{
  const f=await fixture(),completed=new Map<string,string>();let handler!:Function,effects=0;
  load('account/server/src/routes/backchannel.ts',{express:{Router:()=>({post:(_path:string,fn:Function)=>{handler=fn;}})},jose:f.signing,
    '../backchannel-v2.js':{},'../logout-v2.js':{},'../oidc.js':{accountVerification:f.oidc.accountVerification,signEventReceipt(){throw Error('unexpected_v2_receipt');}},
    '../signature-policy.js':f.policy,
    '../sso-public-jwks.js':f.publicReader,
    '../config.js':{config},'../redis.js':{redis:{get:async(key:string)=>completed.get(key),set:async(key:string,value:string)=>{completed.set(key,value);}}},
    '../session.js':{revokeBySsoSid:async()=>{effects++;}}});
  const events=[{id:crypto.randomUUID(),type:'logout',payload:{sub:crypto.randomUUID(),sid:crypto.randomUUID()}}];
  const call=async(token:string)=>{
    const res={code:200,setHeader(){},status(code:number){this.code=code;return this;},json(){return this;},end(){return this;}};
    await handler({body:{event_token:token}},res);return res.code;
  };
  for(const typ of ['JWT','at+jwt','verdict+jwt','rotate+jwt'])assert.equal(await call(await f.mint({events},typ)),401,typ);
  const noType=await new jose.SignJWT({events}).setProtectedHeader({alg:'EdDSA',kid:'ed'}).setIssuer(issuer).setAudience(clientId)
    .setIssuedAt().setExpirationTime('120s').sign(f.ed.privateKey);
  assert.equal(await call(noType),401);
  assert.equal(await call(await f.mint({events},'events+jwt','ES256')),401);
  assert.equal(effects,0);assert.equal(completed.size,0);
  // Exercise the actual SSO pump's signing callback, not a parallel token shape.
  // Only its durable queue and transport are replaced by this synthetic fixture.
  let valid='',destinationReads=0;
  const sender=load('src/events.ts',{'node:crypto':crypto,jose,'./lifecycle.js':{ActiveTasks:class{}},
    './applicationTrust.js':{applicationTrust:()=>({signer:async()=>({kid:'ed',key:f.ed.privateKey,algorithm:'EdDSA',assertCurrent:()=>{}})})},'./signaturePolicy.js':rootSignaturePolicy,
    './db.js':{pool:{}},'./redis.js':{redis:{}},'./keys.js':{getSigningKey:async()=>({kid:'ed',privateKey:f.ed.privateKey,algorithm:'EdDSA'})},
    './s2sFetch.js':{s2sFetch(){throw Error('unexpected_transport');}},'./config.js':{config},
    './clientKeys.js':{},'./backchannel/protocolPolicy.js':{backchannelProtocol:()=>1},'./backchannel/protocolV2.js':{},
    './events/outboxStore.js':{createLegacyImporter:()=>async()=>{},PostgresOutboxStore:class{async destinations(){return destinationReads++===0?[clientId]:[];}},
      drainDestination:async(options:{sign:(destination:string,events:unknown[])=>Promise<string>},destination:string)=>{valid=await options.sign(destination,events);}}});
  await sender.drainAll();assert.ok(valid);
  const signed=await jose.jwtVerify(valid,f.ed.publicKey,{issuer,audience:clientId,algorithms:['EdDSA'],typ:'events+jwt'});
  assert.equal(signed.payload.exp!-signed.payload.iat!,120);assert.deepEqual(signed.payload.events,events);
  assert.equal(await call(valid),204);assert.equal(await call(valid),204);assert.equal(effects,1);assert.equal(completed.size,1);
});

test('Account logout never places even a large legacy ID token in its URL and does not read it from the session',async()=>{
  const {oidc}=await fixture(),large='synthetic-id-token.'+'x'.repeat(32768);
  // JavaScript callers from an older component can still pass an argument: it is
  // deliberately ignored. New auth routes call without one.
  const direct=new URL(oidc.endSessionUrl(large));
  assert.equal(direct.pathname,'/logout');assert.equal(direct.searchParams.get('client_id'),clientId);
  assert.equal(direct.searchParams.get('post_logout_redirect_uri'),config.postLogoutRedirect);
  assert.equal(direct.searchParams.has('id_token_hint'),false);assert.ok(direct.href.length<300);
  const routes=new Map<string,Function>(),destroyed:string[]=[],argumentsSeen:unknown[][]=[];
  load('account/server/src/routes/auth.ts',{express:{Router:()=>({get:(path:string,handler:Function)=>routes.set(path,handler)})},
    '../branding.js':{BRAND_HEAD:''},'../config.js':{config},'../oidc.js':{...oidc,endSessionUrl:(...args:unknown[])=>{argumentsSeen.push(args);return oidc.endSessionUrl(...args);}},
    '../session.js':{createSession(){throw Error('unexpected_create');},getSession(){throw Error('logout_must_not_read_tokens');},destroySession:async(sid:string)=>{destroyed.push(sid);}}});
  const res={location:'',cleared:[] as string[],clearCookie(name:string){this.cleared.push(name);},redirect(url:string){this.location=url;}};
  await routes.get('/auth/logout')!({cookies:{acct_sid:'synthetic-session'}},res);
  assert.deepEqual(destroyed,['synthetic-session']);assert.deepEqual(argumentsSeen,[[]]);assert.deepEqual(res.cleared,['acct_sid']);
  assert.equal(res.location,direct.href);assert.ok(!res.location.includes(large));
});

test('legacy cached sessions with an unused ID token remain readable without a migration or rewrite',async()=>{
  const sub=crypto.randomUUID(),ssoSid=crypto.randomUUID(),reads:string[]=[];
  const legacy={sub,ssoSid,claims:{sub,name:'Legacy profile'},accessToken:'synthetic-access',accessExpiresAt:2_000_000,
    amr:['pwd'],createdAt:1_000_000,idToken:'synthetic-retired-token'};
  const session=load('account/server/src/session.ts',{'node:crypto':crypto,'./config.js':{config:{sessionTtl:3600}},
    './redis.js':{redis:{get:async(key:string)=>{reads.push(key);return key==='acct:sess:legacy'?JSON.stringify(legacy):null;},
      eval(){throw Error('legacy_read_must_not_rewrite_or_sweep');}}}});
  const restored=await session.getSession('legacy');
  assert.equal(restored.sub,sub);assert.equal(restored.ssoSid,ssoSid);assert.equal(restored.claims.name,'Legacy profile');
  assert.deepEqual(reads,['acct:sess:legacy','acct:ssorevoked:'+ssoSid]);
});
