import { legacyVerificationPolicy } from '../src/signaturePolicy.js';
import test from 'node:test';import assert from 'node:assert/strict';
import {generateKeyPair,exportJWK,createLocalJWKSet,SignJWT} from 'jose';
import {randomUUID} from 'node:crypto';
import express from 'express';
import {canonicalJson,eventPayload,signEventsV2,verifyEventsV2,signReceiptV2,verifyReceiptV2,receiptTokenFromResponse,
 signAccessQueryV2,verifyAccessQueryV2,signAccessReplyV2,verifyAccessReplyV2,ACCESS_V2_PATH,ACCESS_V2_QUERY_TYPE,protocolVersion} from '../src/backchannel/protocolV2.js';
import {createEventReceiver} from '../src/backchannel/eventReceiver.js';import {eventForm,EVENT_PATH} from '../src/backchannel/eventForm.js';
import {EventError} from '../src/backchannel/rolesSync.js';
import {createAccessStateV2Router,accessV2Body} from '../src/backchannel/accessStateV2.js';
import {deliverDestination,type DestinationClaim,type Settlement} from '../src/events/outboxStore.js';
const issuer='https://sso.invalid',client='rp-fixture';
async function fixture(){
 const a=await generateKeyPair('EdDSA'),b=await generateKeyPair('EdDSA');
 return{sso:{algorithm:'EdDSA',issuer,kid:'sso-fixture',key:a.privateKey},rp:{algorithm:'EdDSA',issuer:client,kid:'rp-fixture',key:b.privateKey},
 ssoKeys:createLocalJWKSet({keys:[{...await exportJWK(a.publicKey),kid:'sso-fixture'}]}),
 rpKeys:createLocalJWKSet({keys:[{...await exportJWK(b.publicKey),kid:'rp-fixture'}]})};
}
const events=()=>[{id:randomUUID(),type:'roles.sync',payload:{roles:[],catalog_epoch:randomUUID(),catalog_revision:'1'}}];
async function serve(app:ReturnType<typeof express>,run:(origin:string)=>Promise<void>){
 const server=app.listen(0,'127.0.0.1');await new Promise<void>(resolve=>server.once('listening',resolve));
 try{await run('http://127.0.0.1:'+(server.address() as {port:number}).port);}finally{server.closeAllConnections();await new Promise<void>(resolve=>server.close(()=>resolve()));}
}
test('v2 canonical transport digest is stable, bounded, and cannot replace per-event domain identity',()=>{
 assert.equal(canonicalJson({b:2,a:[true,null,'中文']}),'{"a":[true,null,"中文"],"b":2}');
 const e=events();assert.equal(eventPayload(e).batch_hash,eventPayload(JSON.parse(JSON.stringify(e))).batch_hash);
 const two=[...e,{...e[0],id:randomUUID()}];assert.notEqual(eventPayload(e).batch_hash,eventPayload(two).batch_hash);
 for(const bad of [NaN,Infinity,1.25,-0,Number.MAX_SAFE_INTEGER+1,'\0','\ud800',new Date(),[undefined],Array(2)])assert.throws(()=>canonicalJson(bad));
 assert.throws(()=>eventPayload([e[0],e[0]]));assert.throws(()=>eventPayload([{...e[0],id:e[0].id.toUpperCase()}]));
 assert.equal(protocolVersion(undefined),1);assert.equal(protocolVersion('2'),2);for(const bad of ['',true,'02','2,1'])assert.throws(()=>protocolVersion(bad));
});
test('real signatures bind receipts to the exact request, batch, audience, time and purpose',async()=>{
 const f=await fixture(),batch=events(),now=Date.now();
 const token=await signEventsV2(batch,f.sso,client,now);
 const request=await verifyEventsV2(token,f.ssoKeys,{algorithms:['EdDSA'],issuer,audience:client,now});
 const ack=await signReceiptV2(request,f.rp,'completed',undefined,now);
 assert.deepEqual(await verifyReceiptV2(ack,token,f.rpKeys,{algorithms:['EdDSA'],issuer:client,audience:issuer,now}),{result:'completed'});
 const retry=await signEventsV2(batch,f.sso,client,now);
 await assert.rejects(verifyReceiptV2(ack,retry,f.rpKeys,{algorithms:['EdDSA'],issuer:client,audience:issuer,now}));
 await assert.rejects(verifyReceiptV2(token,token,f.ssoKeys,{algorithms:['EdDSA'],issuer,audience:client,now}));
 await assert.rejects(verifyReceiptV2(ack,token,f.rpKeys,{algorithms:['EdDSA'],issuer:'other',audience:issuer,now}));
 await assert.rejects(verifyReceiptV2(ack,token,f.rpKeys,{algorithms:['EdDSA'],issuer:client,audience:issuer,now:now+72000}));
 assert.throws(()=>signReceiptV2(request,f.rp,'completed',undefined,now+132000));
 const rejected=await signReceiptV2(request,f.rp,'rejected','unsupported_event',now);
 assert.equal((await verifyReceiptV2(rejected,token,f.rpKeys,{algorithms:['EdDSA'],issuer:client,audience:issuer,now})).errorCode,'unsupported_event');
 for(const response of [new Response(null,{status:204}),new Response('<html>challenge</html>',{status:200,headers:{'content-type':'text/html'}}),Response.json({receipt_token:ack,other:true})])await assert.rejects(receiptTokenFromResponse(response));
});
test('100-subject signed snapshot is complete and bounded; altered query/authority cannot be substituted',async()=>{
 const f=await fixture(),ids=Array.from({length:100},()=>randomUUID());
 const query=await signAccessQueryV2(ids,f.rp,issuer);
 const binding=await verifyAccessQueryV2(query,f.rpKeys,{algorithms:['EdDSA'],issuer:client,audience:issuer+ACCESS_V2_PATH});
 const snapshot={client_id:client,request_id:binding.requestJti,checked_at:new Date().toISOString(),complete:true,
  subjects:ids.map(sub=>({sub,account:{status:'active'},rp:{catalog_synced:true,role_id:2147483647,role_source:'override',access:'allowed'},allowed:true})),
  authority:{epoch:randomUUID(),revision:'9223372036854775807'}};
 const reply=await signAccessReplyV2(binding,snapshot,f.sso);assert.ok(Buffer.byteLength(reply)<65536);
 assert.deepEqual(await verifyAccessReplyV2(reply,query,f.ssoKeys,{algorithms:['EdDSA'],issuer,audience:client}),snapshot);
 const other=await signAccessQueryV2(ids,f.rp,issuer);await assert.rejects(verifyAccessReplyV2(reply,other,f.ssoKeys,{algorithms:['EdDSA'],issuer,audience:client}));
 for(const patch of [{authority:null},{complete:false},{subjects:snapshot.subjects.slice(1)},{subjects:[...snapshot.subjects].reverse()}])assert.throws(()=>signAccessReplyV2(binding,{...snapshot,...patch},f.sso));
 await assert.rejects(verifyAccessQueryV2(query,f.rpKeys,{algorithms:['EdDSA'],issuer:client,audience:issuer}));
});
test('actual event HTTP receiver signs only after completion and distinguishes permanent from state conflicts',async()=>{
 const f=await fixture();let calls=0,fail:string|undefined;
 const app=express();app.use(EVENT_PATH,eventForm);app.use(createEventReceiver({issuer:()=>issuer,protocol:()=>2,
  loadClient:async id=>id===client?{client_id:id,disabled_at:null}:null,verification:()=>legacyVerificationPolicy(f.rpKeys),
  process:async()=>{calls++;if(fail)throw fail==='unknown_commit'?Error():new EventError(fail,409);},
  signReceipt:(request,result,code)=>signReceiptV2(request,f.sso,result,code)}));
 await serve(app,async origin=>{
  const token=await signEventsV2(events(),f.rp,issuer);
  const send=()=>fetch(origin+EVENT_PATH,{method:'POST',body:new URLSearchParams({event_token:token})});
  const response=await send();assert.equal(response.status,200);
  assert.equal((await verifyReceiptV2(await receiptTokenFromResponse(response),token,f.ssoKeys,{algorithms:['EdDSA'],issuer,audience:client})).result,'completed');
  fail='catalog_epoch_conflict';assert.equal((await send()).status,503);
  fail='unknown_commit';assert.equal((await send()).status,503);
  fail='event_identity_conflict';const rejected=await send();assert.equal((await verifyReceiptV2(await receiptTokenFromResponse(rejected),token,f.ssoKeys,{algorithms:['EdDSA'],issuer,audience:client})).errorCode,'event_conflict');
  const count=calls,unsupported=await signEventsV2([{id:randomUUID(),type:'unknown',payload:{}}],f.rp,issuer);
  const unknown=await fetch(origin+EVENT_PATH,{method:'POST',body:new URLSearchParams({event_token:unsupported})});
  assert.equal((await verifyReceiptV2(await receiptTokenFromResponse(unknown),unsupported,f.ssoKeys,{algorithms:['EdDSA'],issuer,audience:client})).errorCode,'unsupported_event');assert.equal(calls,count);
  const legacy=await new SignJWT({events:events()}).setProtectedHeader({alg:'EdDSA',kid:f.rp.kid,typ:'events+jwt'}).setIssuer(client).setAudience(issuer).setIssuedAt().setExpirationTime('2m').sign(f.rp.key);
  assert.equal((await fetch(origin+EVENT_PATH,{method:'POST',body:new URLSearchParams({event_token:legacy})})).status,401);assert.equal(calls,count);
 });
});
test('v2 HTTP query consumes a bounded POST body and signs the full authority instead of headers',async()=>{
 const f=await fixture(),id=randomUUID();let reads=0;
 const app=express();app.use(ACCESS_V2_PATH,accessV2Body);app.use(createAccessStateV2Router({issuer:()=>issuer,protocol:()=>2,
 loadClient:async value=>value===client?{client_id:client,disabled_at:null}:null,verification:()=>legacyVerificationPolicy(f.rpKeys),readStates:async()=>[],
 readSnapshot:async(_c,ids)=>{reads++;return{states:ids.map(sub=>({sub,account:{status:'not_found' as const},rp:{catalog_synced:false,role_id:null,role_source:'none' as const,access:'no_access' as const},allowed:false})),authority:null};},
 signReply:(q,s)=>signAccessReplyV2(q,s,f.sso)}));
 await serve(app,async origin=>{
 const query=await signAccessQueryV2([id],f.rp,issuer);
 const response=await fetch(origin+ACCESS_V2_PATH,{method:'POST',headers:{'content-type':'application/jwt'},body:query});
 assert.equal(response.status,200);assert.equal(response.headers.get('X-DreamSSO-Authority-Epoch'),null);
 assert.equal((await verifyAccessReplyV2(await response.text(),query,f.ssoKeys,{algorithms:['EdDSA'],issuer,audience:client})).complete,true);
 assert.equal((await fetch(origin+ACCESS_V2_PATH)).status,405);
 assert.equal((await fetch(origin+ACCESS_V2_PATH,{method:'POST',headers:{'content-type':'application/jwt'},body:'x'.repeat(65537)})).status,413);assert.equal(reads,1);
 });
});
test('outbox v2 never trusts 204, isolates a batch NACK, and fences a local protocol change',async()=>{
 let outcome:Settlement|undefined,mode:1|2=2,receipt:any=204;
 const claim:DestinationClaim={clientId:client,token:randomUUID(),uri:'https://rp.invalid/events',disabled:false,failures:0,events:events().map(e=>({...e,attempts:0,due:true}))};
 const deps={store:{destinations:async()=>[client],claim:async()=>claim,renew:async()=>true,settle:async(_c:any,_i:any,s:Settlement)=>{outcome=s;return true;}},
  protocol:()=>mode,sign:async()=>'synthetic',send:async()=>receipt,random:()=>0};
 assert.equal(await deliverDestination(deps,client),false);assert.equal(outcome?.kind,'retry');
 receipt={result:'rejected',errorCode:'invalid_event'};await deliverDestination(deps,client);assert.equal(outcome?.kind,'dead');
 claim.events.push({...events()[0],attempts:0,due:true});await deliverDestination(deps,client);assert.equal(outcome?.kind,'isolate');
 receipt={result:'completed'};assert.equal(await deliverDestination(deps,client),true);
 deps.send=async()=>{mode=1;return receipt;};mode=2;assert.equal(await deliverDestination(deps,client),false);assert.equal(outcome?.kind,'retry');
});

test('local v2 encoding faults isolate before terminalizing; key unavailability stays retryable',async()=>{
 let outcome:Settlement|undefined;const claim:DestinationClaim={clientId:client,token:randomUUID(),uri:'https://rp.invalid/events',disabled:false,failures:0,events:events().map(e=>({...e,attempts:0,due:true}))};
 const error=Error('synthetic_invalid_json');let malformed=true;
 const deps={store:{destinations:async()=>[],claim:async()=>claim,renew:async()=>true,settle:async(_c:any,_i:any,s:Settlement)=>{outcome=s;return true;}},protocol:()=>2 as const,
  sign:async():Promise<string>=>{throw error;},send:async()=>204,permanentEncodingFailure:(e:unknown)=>malformed&&e===error};
 await deliverDestination(deps,client);assert.equal(outcome?.kind,'dead');
 claim.events.push({...events()[0],attempts:0,due:true});await deliverDestination(deps,client);assert.equal(outcome?.kind,'isolate');
 claim.events.pop();malformed=false;await deliverDestination(deps,client);assert.equal(outcome?.kind,'retry');
});
