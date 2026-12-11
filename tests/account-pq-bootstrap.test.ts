import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import vm from 'node:vm';
import crypto from 'node:crypto';
import {once} from 'node:events';
import express from 'express';
import ts from 'typescript';
import {createDirectoryHttpHandler} from '../account/server/src/pqc/http.js';
import {generateKeyPair,SignJWT,jwtVerify} from 'jose';
import {createAccountPqTrust,installAccountApplicationTrust,accountApplicationTrust,type AccountApplicationTrust} from '../account/server/src/account-trust.js';
import {startAccountPq} from '../account/server/src/pq-startup.js';
import type {PqRuntime} from '../account/server/src/pqc/runtime.js';
import type {SignaturePurpose} from '../account/server/src/pqc/types.js';
const issuer='https://sso.synthetic.invalid';
const config={issuer,clientId:'account',publicUrl:'https://account.synthetic.invalid',redirectUri:'https://account.synthetic.invalid/auth/callback',backchannelProtocol:2 as const,clientKeyFile:'/synthetic/legacy/client.json'};

test('Account maps every crypto purpose to the trusted runtime and uses legacy keys only on explicit selection',async()=>{
 const pair=await generateKeyPair('ML-DSA-65'),ed=await generateKeyPair('EdDSA');let oldReads=0,fenced=0,legacyMode=false,unavailable=false;
 const purposes:SignaturePurpose[]=[];
 const legacy:AccountApplicationTrust={signer:async()=>{oldReads++;return{kid:'old',key:ed.privateKey,algorithm:'EdDSA',assertCurrent:()=>{}};},verification:async()=>({keys:async()=>ed.publicKey,algorithms:['EdDSA'],assertCurrent:()=>{}})};
 const runtime={async signer(peer:string,purpose:SignaturePurpose){assert.equal(peer,issuer);purposes.push(purpose);if(unavailable)throw Error('unavailable');
  return legacyMode?{kind:'legacy',assertCurrent:async()=>{fenced++;}}:{kind:'pq',algorithm:'ML-DSA-65',kid:'new',key:pair.privateKey,assertCurrent:async()=>{fenced++;}};},
  async verification(peer:string,purpose:SignaturePurpose,options:any){assert.equal(peer,issuer);purposes.push(purpose);assert.equal(typeof options.legacyKeys,'function');
   return{algorithms:['ML-DSA-65'],keys:async()=>pair.publicKey,assertCurrent:async()=>{},metadataFor:async()=>({revision:'9',policy:'pq_only'})};}} as unknown as Pick<PqRuntime,'signer'|'verification'>;
 const trust=createAccountPqTrust(runtime,issuer,legacy),signer=await trust.signer('client-assertion');
 const token=await new SignJWT({synthetic:true}).setProtectedHeader({alg:signer.algorithm}).sign(signer.key);await signer.assertCurrent();
 await jwtVerify(token,pair.publicKey,{algorithms:['ML-DSA-65']});assert.equal(oldReads,0);assert.equal(fenced,1);
 await trust.signer('event-receipt');
 for(const purpose of ['id_token','events-v1','events-v2','client-key-status','client-key-rotate'] as const)await trust.verification(purpose);
 assert.deepEqual(purposes,['client-assertion','event-receipt','oidc-id-token','event-envelope','event-envelope','key-control','key-control']);
 legacyMode=true;await(await trust.signer('client-assertion')).assertCurrent();assert.equal(oldReads,1);assert.equal(fenced,2);
 unavailable=true;await assert.rejects(trust.signer('client-assertion'));assert.equal(oldReads,1);
 installAccountApplicationTrust(trust);assert.equal(accountApplicationTrust(legacy),trust);assert.throws(()=>installAccountApplicationTrust(legacy));
});

test('declared Account PQ deployment never becomes legacy or setup when required files or protocol are missing',async()=>{
 const root=fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(),'account-pq-bootstrap-'))),legacy:AccountApplicationTrust={signer:async()=>{throw Error('unexpected_legacy');},verification:async()=>{throw Error('unexpected_legacy');}};
 try{
  const env={PQC_REQUIRED:'1',PQC_TRUST_FILE:path.join(root,'missing.json'),PQC_STATE_DIRECTORY:path.join(root,'state'),PQC_BUILD_ID:'a'.repeat(40)};
  await assert.rejects(startAccountPq({...config,backchannelProtocol:1},legacy,env),/pq_configuration_unavailable/);
  await assert.rejects(startAccountPq(config,legacy,env));
  fs.writeFileSync(env.PQC_TRUST_FILE,'{}');await assert.rejects(startAccountPq(config,legacy,env));
  fs.unlinkSync(env.PQC_TRUST_FILE);fs.symlinkSync(path.join(root,'gone'),env.PQC_TRUST_FILE);await assert.rejects(startAccountPq(config,legacy,env));
 }finally{fs.rmSync(root,{recursive:true,force:true});}
});

test('actual Account server mounts directory before parsers and gates startup before setup resolution',()=>{
 const source=fs.readFileSync(new URL('../account/server/src/server.ts',import.meta.url),'utf8');
 assert(source.indexOf('pq.http(req,res)')<source.indexOf('app.use(cookieParser())'));
 assert(source.indexOf('pq=await startAccountPq')<source.indexOf('resolveSetupState();'));
 assert(source.includes('if(pq)await pq.runtime.initializeLocal();'));
 assert(source.includes('stopStateWriters()')&&source.includes('killStateWriters()'));
});


test('actual Account raw directory middleware bypasses parsers/auth and health never asks peers',async t=>{
 const source=fs.readFileSync(new URL('../account/server/src/server.ts',import.meta.url),'utf8'),tree=ts.createSourceFile('server.ts',source,ts.ScriptTarget.Latest,true);
 let middleware='',health='';
 const visit=(node:ts.Node)=>{
  if(ts.isCallExpression(node)&&ts.isPropertyAccessExpression(node.expression)&&node.expression.expression.getText(tree)==='app'){
   if(node.expression.name.text==='use'&&node.arguments[0]?.getText(tree).includes('pq.http(req,res)'))middleware=node.arguments[0]!.getText(tree);
   if(node.expression.name.text==='get'&&node.arguments[0]?.getText(tree)==="'/healthz'")health=node.arguments[1]!.getText(tree);
  }ts.forEachChild(node,visit);
 };visit(tree);assert(middleware&&health);
 let reads=0,answers=0,auth=0,broken=false;
 const runtime={issuer:'account',hasPeer:(peer:string)=>peer===issuer,async answerChallenge(){answers++;return 'synthetic.directory.response';},async answerReadiness(){throw Error('unused');},async publicJwks(){return{keys:[]};},async initializeLocal(){reads++;if(broken)throw Error('private_failure');}};
 const scope:Record<string,any>={pq:{runtime,http:createDirectoryHttpHandler({runtime})},config:{...config},isSetupSealed:()=>false,redis:{ping:async()=>{}},checkLogoutV2Readiness:async()=>{},publicClientJwks:async()=>({keys:[]})};
 vm.runInNewContext(ts.transpileModule('globalThis.middleware='+middleware+';globalThis.health='+health,{compilerOptions:{module:ts.ModuleKind.CommonJS,target:ts.ScriptTarget.ES2022}}).outputText,scope);
 const app=express();app.use((req,res,next)=>Promise.resolve(scope.middleware(req,res,next)));app.use(express.json());app.get('/healthz',(req,res)=>Promise.resolve(scope.health(req,res)));app.use((_req,res)=>{auth++;res.status(401).end();});
 const server=app.listen(0,'127.0.0.1');await once(server,'listening');t.after(async()=>{server.closeAllConnections();await new Promise<void>(resolve=>server.close(()=>resolve()));});
 const origin='http://127.0.0.1:'+(server.address() as {port:number}).port;
 const response=await fetch(origin+'/pq-directory/v1/challenge',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({v:1,issuer:'account',requester:issuer,nonce:crypto.randomBytes(32).toString('base64url')})});
 assert.equal(response.status,200);assert.equal(await response.text(),'synthetic.directory.response');assert.equal(answers,1);assert.equal(auth,0);
 assert.equal((await fetch(origin+'/healthz')).status,200);assert.equal(reads,1);
 broken=true;const unavailable=await fetch(origin+'/healthz');assert.equal(unavailable.status,503);assert.equal((await unavailable.text()).includes('private_failure'),false);
});
