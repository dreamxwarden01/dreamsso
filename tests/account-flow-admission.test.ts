import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import ts from 'typescript';
import {FlowAdmission,createAdmittedFlowCreator} from '../account/server/src/flow-admission.js';

test('flow creation caps each caller before storage and preserves existing records',async()=>{
 let now=0,writes=0;
 const create=createAdmittedFlowCreator(async()=>{writes++;return'opaque';},()=>now);
 const outcomes=await Promise.all(Array.from({length:40},()=>create({},'192.0.2.1')));
 assert.equal(outcomes.filter(Boolean).length,30);assert.equal(writes,30);
 assert.equal(await create({},'192.0.2.2'),'opaque');
 now=60_000;assert.equal(await create({},'192.0.2.1'),'opaque');
});
test('actual login route returns429 without replacing the last usable cookie or redirecting',async()=>{
 let writes=0,handler:((req:any,res:any)=>Promise<void>)|undefined;
 const source=fs.readFileSync(new URL('../account/server/src/routes/auth.ts',import.meta.url),'utf8');
 const start=source.indexOf("authRouter.get('/auth/login'");const end=source.indexOf('\n});',start)+4;assert.ok(start>=0&&end>start);
 const create=createAdmittedFlowCreator(async()=> 'opaque-'+(++writes),()=>0);
 vm.runInNewContext(ts.transpileModule(source.slice(start,end),{compilerOptions:{target:ts.ScriptTarget.ES2022}}).outputText,{
  authRouter:{get(_route:string,fn:typeof handler){handler=fn;}},loginFlows:{create},
  oidc:{beginFlow:()=>({verifier:'v',state:'s',nonce:'n',challenge:'c'}),authorizeUrl:()=>'/authorize'},
  sanitizeReturnTo:()=>'/kept',cookieOpts:()=>({}),FLOW_COOKIE:'flow',renderAuthErrorPage:()=>'<p>Try again</p>',
 });
 let cookie='before';
 async function request(){const headers:Record<string,string>={};const res={headers,statusCode:200,redirected:false,cookies:0,
  setHeader(k:string,v:string){headers[k]=v;},status(n:number){this.statusCode=n;return this;},type(){return this;},send(){return this;},
  cookie(_n:string,v:string){cookie=v;this.cookies++;},redirect(){this.redirected=true;},clearCookie(){throw Error('must_not_clear');}};
  await handler!({query:{},ip:'192.0.2.1'},res);return res;}
 for(let i=0;i<30;i++)assert.equal((await request()).redirected,true);
 const last=cookie,denied=await request();assert.equal(denied.statusCode,429);assert.equal(denied.headers['Retry-After'],'60');
 assert.equal(denied.headers['Cache-Control'],'no-store');assert.equal(denied.cookies,0);assert.equal(denied.redirected,false);assert.equal(cookie,last);assert.equal(writes,30);
});
test('changing caller identities never bypasses the aggregate flow budget',async()=>{
 let writes=0;const create=createAdmittedFlowCreator(async()=>{writes++;return'opaque';},()=>100);
 const outcomes=await Promise.all(Array.from({length:1000},(_,i)=>create({},'caller-'+i)));
 assert.equal(writes,600);assert.equal(outcomes.filter(Boolean).length,600);
 assert.equal(await create({},'another-caller'),null);
});
test('failed storage consumes admission and bad clocks cannot reopen a full window',async()=>{
 let calls=0;const create=createAdmittedFlowCreator(async()=>{calls++;throw Error('synthetic');},()=>100);
 for(let i=0;i<30;i++)await assert.rejects(create({},'caller'));
 assert.equal(await create({},'caller'),null);assert.equal(calls,30);
 const gate=new FlowAdmission();assert.equal(gate.allow('a',-1),false);assert.equal(gate.allow('a',NaN),false);
 for(let i=0;i<30;i++)assert.equal(gate.allow('a',100),true);
 assert.equal(gate.allow('a',99),false);assert.equal(gate.allow('a',100),false);
 assert.equal(gate.allow('a',60_100),true);
});
