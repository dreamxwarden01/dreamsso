import test from 'node:test';import assert from 'node:assert/strict';import fs from 'node:fs';import vm from 'node:vm';import ts from 'typescript';
function fixture(options:{declared?:boolean;protocol?:number;issuer?:string;failOpen?:boolean;kind?:'pq'|'legacy'}={}){
 let opens=0,legacyReads=0,remoteReads=0,installed:any,selectedArgs:any,closed=0,stopped=0,schedulerStarted=0,schedulerStopped=0;
 const config={issuer:'https://sso.invalid',keyEncryptionKey:'a'.repeat(64)};
 const runtime={close:async()=>{closed++;},signer:async()=>options.kind==='legacy'?{kind:'legacy',assertCurrent:async()=>{}}:{kind:'pq',algorithm:'ML-DSA-65',kid:'fixture',key:{},assertCurrent:async()=>{}},
 verification:async(...args:any[])=>{selectedArgs=args;return{keys:async()=>({}),algorithms:['ML-DSA-65'],assertCurrent:async()=>{}};}};
 let authorize:any,client:any;
 const deps:Record<string,unknown>={'./db.js':{pool:{query:async(sql:string,args:string[])=>{
   assert.match(sql,/disabled_at IS NULL AND NOT is_system/);assert.equal(args[0],'app');return {rows:client?[client]:[]};
 }}},jose:{createLocalJWKSet:()=>async()=>({})},'./config.js':{config},
 './keys.js':{getExistingSigningKey:async()=>{legacyReads++;return{kid:'legacy',privateKey:{}};},getJwks:async()=>({keys:[]})},
 './clientKeys.js':{clientKeySet:()=>async()=>({})},'./directoryTransport.js':{createDirectoryTransport:()=>{throw Error('unexpected registration network');}},
 './mtls.js':{outboundIdentity:()=>null},
 './backchannel/protocolPolicy.js':{bindDirectoryPolicy:()=>{},backchannelProtocol:()=>options.protocol??2},
 './s2sFetch.js':{s2sFetch:()=>{remoteReads++;throw Error('no bootstrap network');}},
 './applicationTrust.js':{installApplicationTrust:(value:unknown)=>{installed=value;}},
 './pqc/canonical.js':{canonicalDigest:JSON.stringify},
 './pqc/runtimeConfig.js':{configuredTrustPaths:()=>options.declared===false?null:{file:'/pins',stateDirectory:'/state'},
 loadRuntimeTrustConfig:()=>({issuer:options.issuer??config.issuer,privateSealing:'aes-256-gcm',peers:[{issuer:'account'}]})},
 './pqc/runtime.js':{openPqRuntime:async(value:any)=>{opens++;authorize=value.authorizeManagedBusiness;assert.equal(value.serviceProfile,'sso');assert.equal(value.privateSealing.key.length,32);assert.equal(value.privateSealing.key.every((n:number)=>n===0xaa),true);if(options.failOpen)throw Error('corrupt floor');return runtime;}},
 './pqc/http.js':{createDirectoryHttpHandler:()=>async()=>true},
 './pqc/activationScheduler.js':{createActivationScheduler:()=>({start(){},quiesce(){},async settle(){}})},
 './pqc/rotationScheduler.js':{createRotationScheduler:()=>({start(){schedulerStarted++;},quiesce(){schedulerStopped++;},async settle(){schedulerStopped++;}})},
 './pqc/stateFile.js':{killStateWriters(){},stopStateWriters:async()=>{stopped++;}}};
 const source=fs.readFileSync(new URL('../../src/pqcBootstrap.ts',import.meta.url),'utf8'),exports:any={};
 const compiled=ts.transpileModule(source,{compilerOptions:{target:ts.ScriptTarget.ES2022,module:ts.ModuleKind.CommonJS}}).outputText;
 vm.runInNewContext(compiled,{exports,Buffer,URL,process:{env:{PQC_BUILD_ID:'b'.repeat(40)}},require:(name:string)=>{assert.ok(Object.hasOwn(deps,name),name);return deps[name];}});
 return{api:exports,authorize:(record:any)=>{client=record;return authorize('app','https://app.local');},counts:()=>({opens,legacyReads,remoteReads,closed,stopped,schedulerStarted,schedulerStopped}),trust:()=>installed,args:()=>selectedArgs};
}
test('required SSO PQ bootstrap is local, pins every peer to v2 and never silently chooses legacy',async()=>{
 for(const options of [{protocol:1},{issuer:'https://other.invalid'},{failOpen:true}]){
  const f=fixture(options);await assert.rejects(f.api.initializePqTrust());assert.equal(f.trust(),undefined);assert.equal(f.counts().legacyReads,0);assert.equal(f.counts().remoteReads,0);
 }
 const f=fixture();await f.api.initializePqTrust();assert.equal(f.counts().opens,1);assert.equal(f.counts().remoteReads,0);
 assert.equal(f.counts().schedulerStarted,0);f.api.startPqSchedulers();assert.equal(f.counts().schedulerStarted,1);
 f.api.quiescePqSchedulers();assert.equal(f.counts().schedulerStopped,1);
 assert.equal((await f.trust().signer('account','event-envelope')).algorithm,'ML-DSA-65');assert.equal(f.counts().legacyReads,0);
 await f.trust().ownVerification('account','oidc-access-token');assert.equal(f.args()[0],'https://sso.invalid');assert.equal(f.args()[2].peer,'account');
 await f.api.closePqTrust();assert.equal(f.counts().closed,1);assert.equal(f.counts().stopped,1);
 await assert.rejects(f.api.initializePqTrust());
});
test('only an explicit legacy publisher selection can read an existing Ed identity',async()=>{
 const f=fixture({kind:'legacy'});await f.api.initializePqTrust();assert.equal(f.counts().legacyReads,0);
 const signer=await f.trust().signer('account','event-envelope');assert.equal(signer.algorithm,'EdDSA');assert.equal(f.counts().legacyReads,1);
 const absent=fixture({declared:false});await absent.api.initializePqTrust();assert.equal(absent.counts().opens,0);assert.equal(absent.trust(),undefined);
});

test('first use checks the live OAuth binding including callback and events host',async()=>{
 const f=fixture();await f.api.initializePqTrust();
 const ok={redirect_uris:['https://app.local/login'],events_uri:'https://app.local/events'};
 await f.authorize(ok);await f.authorize({...ok,events_uri:null});
 for(const record of [null,{...ok,redirect_uris:[]},{...ok,redirect_uris:[...ok.redirect_uris,'https://other.local/login']},
   {...ok,events_uri:'https://another.local/events'}])await assert.rejects(f.authorize(record));
});
