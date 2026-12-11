import * as sessionSignaturePolicy from '../account/server/src/session-signature-policy.js';
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import vm from 'node:vm';
import crypto from 'node:crypto';
import type {AddressInfo} from 'node:net';
import express from 'express';
import cookieParser from 'cookie-parser';
import ts from 'typescript';
import {createClientKeyRouter} from '../account/server/src/routes/client-key.js';
import * as signaturePolicy from '../account/server/src/signature-policy.js';

const read=(name:string)=>fs.readFileSync(new URL('../account/server/src/'+name,import.meta.url),'utf8');
function compiled(source:string){return ts.transpileModule(source,{compilerOptions:{module:ts.ModuleKind.CommonJS,target:ts.ScriptTarget.ES2022,esModuleInterop:true}}).outputText;}
function functions(name:string,names:string[]){const text=read(name),tree=ts.createSourceFile(name,text,ts.ScriptTarget.Latest,true);return tree.statements
  .filter(node=>ts.isFunctionDeclaration(node)&&names.includes(node.name?.text??'')).map(node=>node.getText(tree).replace('export ','')).join('\n');}
function load(name:string,dependencies:Record<string,unknown>){dependencies={'../session-signature-policy.js':sessionSignaturePolicy,...dependencies};const exports:Record<string,any>={};vm.runInNewContext(compiled(read(name)),{exports,URL,URLSearchParams,Buffer,Date,AbortSignal,
  console:{error(){},log(){}},require(id:string){assert.ok(Object.hasOwn(dependencies,id),id);return dependencies[id];}});return exports;}

test('declared private intent blocks actual auth, API, events and rotation routes until required config and source presence are ready',async()=>{
  const root=fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(),'account-gate-fixture-'))),source=path.join(root,'present.bin');fs.writeFileSync(source,'presence-fixture',{mode:0o600});
  const serverText=read('server.ts'),tree=ts.createSourceFile('server.ts',serverText,ts.ScriptTarget.Latest,true);
  let early='',health='',earlyAt=-1,parserAt=-1,jwksAt=-1;
  const visit=(node:ts.Node)=>{
    if(ts.isCallExpression(node)&&ts.isPropertyAccessExpression(node.expression)&&node.expression.expression.getText(tree)==='app'){
      const first=node.arguments[0];
      if(node.expression.name.text==='use'&&first&&ts.isArrowFunction(first)&&first.getText(tree).includes('isSetupSealed()&&!isConfigured()')){early=first.getText(tree);earlyAt=node.pos;}
      if(node.expression.name.text==='use'&&first?.getText(tree).startsWith('express.json('))parserAt=node.pos;
      if(node.expression.name.text==='use'&&first?.getText(tree).startsWith('createAccountJwksRouter('))jwksAt=node.pos;
      if(node.expression.name.text==='get'&&first?.getText(tree)==="'/healthz'")health=node.arguments[1].getText(tree);
    }ts.forEachChild(node,visit);
  };visit(tree);assert.ok(early&&health);assert.ok(earlyAt>=0&&earlyAt<parserAt&&earlyAt<jwksAt,'the actual server gate runs before parsers and public JWKS');
  try{
    for(const patch of [{issuer:'',internal:'https://configured-internal.invalid'},{redirectUri:''},{clientPrivateStoreFile:path.join(root,'missing.bin')},{clientPrivateStoreFile:''}]){
      const config={issuer:'https://sso.invalid',internal:'https://sso.invalid',redirectUri:'https://account.invalid/auth/callback',clientId:'account',clientKeyFile:path.join(root,'legacy.json'),
        clientPrivateStoreFile:source,backchannelProtocol:2,redisUrl:'redis://must-not-connect.invalid',...patch};
      const calls={route:0,network:0,key:0,session:0};const trap=(kind:keyof typeof calls)=>()=>{calls[kind]++;throw Error('Gate bypassed.');};
      const scope:Record<string,any>={pq:null,startAccountPq:async()=>null,legacyAccountTrust:{},requirePqClientKeyManagement(){},config,fs,path,crypto,OPEN_PATHS:new Set(['/healthz']),isSetupComplete:()=>false,
        renderUnavailablePage:()=>'<h1>Temporarily unavailable</h1>',publicClientJwks:trap('key'),redis:{ping:trap('network')},checkLogoutV2Readiness:trap('network')};
      vm.runInNewContext(compiled(functions('config.ts',['isSetupSealed','isConfigured'])+'\n'+functions('routes/setup.ts',['serveUnavailable','setupGate'])+
        '\nglobalThis.early='+early+';\nglobalThis.health='+health+';'),scope);
      assert.equal(scope.isSetupSealed(),true);assert.equal(scope.isConfigured(),false);
      const boot={tokens:0,listeners:0,admissions:0};
      Object.assign(scope,{resolveSetupState(){},ensureSetupToken(){boot.tokens++;throw Error('Sealed setup must not generate a token.');},clearSetupToken(){},
        // This fixture isolates the private-setup gate with migration admission
        // released; migration hold behavior has its own dedicated tests.
        serverListening:false,migrationAdmission:{held:()=>false,startBusiness:async(work:()=>unknown)=>{boot.admissions++;await work();}},
        console:{log(){}},lifecycle:{listen(start:()=>unknown){return start();}},app:{listen(_port:unknown,ready:()=>void){boot.listeners++;ready();return{};}}});
      vm.runInNewContext(compiled(functions('server.ts',['main'])+'\nglobalThis.main=main;'),scope);await scope.main();
      assert.deepEqual(boot,{tokens:0,listeners:1,admissions:1},'the actual boot branch may listen degraded but never opens first-run setup');
      const app=express();app.use(scope.early);app.use(cookieParser());app.use(express.json());app.use(express.urlencoded({extended:false}));
      app.get('/healthz',(req,res)=>Promise.resolve(scope.health(req,res)));app.use((_req,_res,next)=>{calls.route++;next();});
      const auth=load('routes/auth.ts',{express,'../branding.js':{BRAND_HEAD:''},'../config.js':{config},'../oidc.js':{beginFlow:trap('key')},
        '../login-flow.js':{loginFlows:{create:trap('session'),consume:trap('session')}},
        '../session.js':{createSession:trap('session'),destroySession:trap('session')}});app.use(auth.authRouter);
      const api=load('routes/api.ts',{express,'../session.js':{getSession:trap('session'),updateSession:trap('session'),destroySession:trap('session')},'../config.js':{config},
        '../oidc.js':{s2sAssertion:trap('key')},'../s2sFetch.js':{s2sFetch:trap('network')},'./auth.js':{SESSION_COOKIE:'acct_sid'},'../request-source.js':{isTrustedMutation:()=>true}});app.use(api.apiRouter);
      const back=load('routes/backchannel.ts',{express,jose:{jwtVerify:trap('key')},'../sso-public-jwks.js':{createSsoPublicJwks:trap('key')},'../config.js':{config},'../redis.js':{redis:{}},
        '../signature-policy.js':signaturePolicy,
        '../session.js':{revokeBySsoSid:trap('session')},'../backchannel-v2.js':{},'../logout-v2.js':{},'../oidc.js':{signEventReceipt:trap('key'),accountVerification:trap('key')}});app.use(back.backchannelRouter);
      app.use(createClientKeyRouter({issuer:()=>config.issuer,audience:()=>config.clientId,verification:trap('key'),claimNonce:trap('session'),schedule:trap('key'),status:trap('key')}));
      const server=app.listen(0,'127.0.0.1');await new Promise<void>(resolve=>server.once('listening',resolve));
      const url='http://127.0.0.1:'+(server.address() as AddressInfo).port;
      try{
        for(const [method,route] of [['GET','/.well-known/jwks.json'],['GET','/auth/login'],['GET','/auth/callback?code=fixture&state=fixture'],['GET','/api/me'],['PATCH','/api/profile'],
          ['POST','/backchannel/events'],['GET','/internal/rotate-client-key'],['POST','/internal/rotate-client-key'],['POST','/register/start'],['POST','/reset/confirm'],['GET','/brand/mark.svg']]){
          const response=await fetch(url+route,{method,redirect:'manual',...(method==='GET'?{}:{headers:{'content-type':'application/json'},body:'{'})});
          assert.equal(response.status,503,method+' '+route);assert.match(response.headers.get('content-type')??'',/^text\/html/);assert.match(await response.text(),/Temporarily unavailable/);
        }
        for(const [route,contentType,body] of [['/backchannel/events','application/x-www-form-urlencoded','event_token=synthetic'],
          ['/internal/rotate-client-key','application/json','{"token":"synthetic"}']]){
          const response=await fetch(url+route,{method:'POST',headers:{'content-type':contentType},body});assert.equal(response.status,503);assert.match(await response.text(),/Temporarily unavailable/);
        }
        for(const route of ['/setup','/setup/config','/setup/mtls/start','/setup/mtls/install','/setup/finish'])assert.equal((await fetch(url+route,{method:'POST'})).status,404);
        assert.deepEqual(calls,{route:0,network:0,key:0,session:0});
        const health=await fetch(url+'/healthz'),body=await health.json() as {error:string};assert.equal(health.status,503);
        assert.equal(body.error,!config.issuer||!config.redirectUri?'configuration_unavailable':'key_storage_unavailable');
        assert.equal(calls.route,0);assert.equal(calls.network,0);assert.equal(calls.session,0);
      }finally{server.closeAllConnections();await new Promise<void>(resolve=>server.close(()=>resolve()));}
    }
  }finally{fs.rmSync(root,{recursive:true,force:true});}
});
