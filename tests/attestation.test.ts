import test from 'node:test';import assert from 'node:assert/strict';import {randomUUID} from 'node:crypto';
import {generateKeyPair,createLocalJWKSet,exportJWK,decodeJwt,SignJWT} from 'jose';
import * as codec from '../src/backchannel/protocolV2.js';
import {createProofs,inspectProof,createCoverage,makeInventory,inventoryPage,AttestationError,type LocalSubject} from '../src/ops/attestation.js';
const issuer='https://sso.example.invalid',client='fixture-rp';
async function fixture(client='fixture-rp'){
 const source=await generateKeyPair('ML-DSA-65'),rp=await generateKeyPair('ML-DSA-65'),sourceKid='source',rpKid='rp',now=Date.now(),operationId=randomUUID();let mode='pq_only',stale=false,clock=now;
 const keys={ [issuer]:createLocalJWKSet({keys:[{...await exportJWK(source.publicKey),kid:sourceKid}]}),[client]:createLocalJWKSet({keys:[{...await exportJWK(rp.publicKey),kid:rpKid}]})};
 const runtime=(own:string)=>({issuer:own,async signer(){return{kind:'pq',algorithm:'ML-DSA-65',key:own===client?rp.privateKey:source.privateKey,kid:own===client?rpKid:sourceKid,permission:{mode},assertCurrent(){if(stale)throw Error('source-private-detail');}};},async verification(peer:string){return{keys:keys[peer]!,algorithms:['ML-DSA-65'],assertCurrent(){if(stale)throw Error('source-private-detail');},async metadataFor(h:any){return{algorithm:'ML-DSA-65',kid:h.kid,issuer:peer,revision:'3',policy:mode,privateDiagnostic:'must-not-be-public'};}};}});
 const rpProofs=createProofs({operationId,startedAt:now,ssoIssuer:issuer,runtime:runtime(client),codec,now:()=>clock}),ssoProofs=createProofs({operationId,startedAt:now,ssoIssuer:issuer,runtime:runtime(issuer),codec,now:()=>clock});
 const epoch=randomUUID();
 async function reply(ids:string[],role:number|null=2,status='active'){
  const state=(sub:string)=>({sub,account:{status},rp:{catalog_synced:true,role_id:role,role_source:'override',access:role===null?'no_access':'allowed'},allowed:role!==null&&status==='active'});
  const query=await rpProofs.signQuery(ids),binding=await codec.verifyAccessQueryV2(query,keys[client]!,{issuer:client,audience:issuer+codec.ACCESS_V2_PATH,algorithms:['ML-DSA-65'],now:clock});
  const token=await codec.signAccessReplyV2(binding,{client_id:client,request_id:binding.requestJti,checked_at:new Date(clock).toISOString(),complete:true,authority:{epoch,revision:'9'},subjects:ids.map(state)}, {issuer,algorithm:'ML-DSA-65',kid:sourceKid,key:source.privateKey},clock);return{query,token};}
 return{rpProofs,ssoProofs,epoch,operationId,reply,source,now,mode:(value:string)=>{mode=value;},stale:()=>{stale=true;},advance:(ms:number)=>{clock+=ms;}};
}
const code=(wanted:string)=>(e:unknown)=>e instanceof AttestationError&&e.code===wanted;
for(const profile of ['dreamproxy','videosite'] as const)test(profile+' legacy status requires a newer signed matching projection and leaves the NULL in scope',async()=>{
 const f=await fixture(profile),subject=randomUUID(),video=profile==='videosite',role=video?2:null;
 const fence=video?{blocked:false,userPresent:true,projection:role,effectsPending:0,refreshPending:0}
  :{applicationStatus:'none',roleId:null,pending:false,hold:false,conflict:false};
 const row:LocalSubject={subject,epoch:f.epoch,revision:'7',role,status:null,allowed:video,unsettled:false,projectionRole:role,projectionRequired:true,fence};
 const signed=async(status='active',selected=role)=>{const {token,query}=await f.reply([subject],selected,status);return f.rpProofs.verifyAccess(token,query,[subject]);};
 const proof=await signed(),inventory=makeInventory([row]),coverage=createCoverage(inventory,f.operationId,profile);
 await coverage.compare(proof);assert.equal((await coverage.finish(inventory)).scopeDigest,inventory.digest);
 assert.notEqual(inventory.digest,makeInventory([{...row,status:'active'}]).digest);
 assert.equal(row.status,null);assert.equal(row.revision,'7');
 const compare=(change:Partial<LocalSubject>,value=proof)=>createCoverage(makeInventory([{...row,...change}]),f.operationId,profile).compare(value);
 for(const change of [{epoch:null},{revision:null},{revision:'9'},{projectionRequired:false},
   {fence:video?{...fence,blocked:true}:{...fence,applicationStatus:'deleted'}},
   {fence:video?{...fence,userPresent:false}:{...fence,hold:true}}])await assert.rejects(compare(change),code('missing_lineage'));
 await assert.rejects(compare({revision:'10'}),code('source_behind'));
 await assert.rejects(compare({epoch:randomUUID()}),code('authority_conflict'));
 await assert.rejects(compare({status:'disabled'}),code('authority_conflict'));
 await assert.rejects(compare({unsettled:true}),code('unsettled_state'));
 await assert.rejects(compare({projectionRole:1}),code('missing_lineage'));
 await assert.rejects(compare({},await signed('active',1)),code('authority_conflict'));
 await assert.rejects(compare({},await signed('disabled')),code(video?'authority_conflict':'missing_lineage'));
 await assert.rejects(createCoverage(inventory,f.operationId).compare(proof),code('missing_lineage'));
 await assert.rejects(createCoverage(inventory,f.operationId,video?'dreamproxy':'videosite').compare(proof),code('missing_lineage'));
 await assert.rejects(compare({},JSON.parse(JSON.stringify(proof))),code('invalid_proof'));
 f.advance(180_000);await assert.rejects(coverage.finish(inventory),code('proof_expired'));
});
test('fresh ML catalog proof is branded, phase-bound and never exposes its payload through serialization',async()=>{
 const f=await fixture(),eventId=randomUUID(),payload={roles:[],default_role:null,site_name:'Synthetic',catalog_epoch:f.epoch,catalog_revision:'1'};
 const token=await f.rpProofs.signCatalog(payload,eventId),proof=await f.ssoProofs.verifyCatalog(token,client,eventId);
 assert.equal((await inspectProof(proof,'catalog',f.operationId)).eventId,eventId);assert.equal(JSON.stringify(proof).includes('Synthetic'),false);assert.equal(JSON.stringify(proof).includes('must-not-be-public'),false);
 await assert.rejects(inspectProof(JSON.parse(JSON.stringify(proof)),'catalog',f.operationId),code('invalid_proof'));
 await assert.rejects(f.ssoProofs.verifyCatalog(token,client,randomUUID()),code('invalid_proof'));
 f.mode('both');await assert.rejects(f.ssoProofs.verifyCatalog(token,client,eventId),code('policy_unavailable'));
});
test('complete query-bound access evidence rejects swapped scope, malformed complete replies and stale policy',async()=>{
 const f=await fixture(),sub=randomUUID(),pair=await f.reply([sub]),proof=await f.rpProofs.verifyAccess(pair.token,pair.query,[sub]);
 assert.equal(JSON.stringify(proof).includes(sub),false);assert.equal(proof.count,1);
 await assert.rejects(f.rpProofs.verifyAccess(pair.token,pair.query,[randomUUID()]),code('scope_mismatch'));
 const payload=decodeJwt(pair.token);(payload.snapshot as any).subjects=[];const partial=await new SignJWT(payload).setProtectedHeader({alg:'ML-DSA-65',kid:'source',typ:codec.ACCESS_V2_REPLY_TYPE}).sign(f.source.privateKey);
 await assert.rejects(f.rpProofs.verifyAccess(partial,pair.query,[sub]),code('invalid_proof'));
 f.stale();await assert.rejects(inspectProof(proof,'access',f.operationId),code('policy_unavailable'));
});
test('whole-scope coverage is exact and never changes a local counter to match a fresh source',async()=>{
 const f=await fixture(),ids=[randomUUID(),randomUUID()].sort();
 const rows:LocalSubject[]=ids.map(subject=>({subject,epoch:f.epoch,revision:'7',role:2,status:'active',allowed:true,unsettled:false,projectionRole:2,projectionRequired:true,fence:{generation:'2'}}));
 const inv=makeInventory(rows);assert.deepEqual(inventoryPage(inv,0),ids);assert.equal(JSON.stringify(inv).includes(ids[0]!),false);
 const part=await f.reply([ids[0]!]),proof=await f.rpProofs.verifyAccess(part.token,part.query,[ids[0]!]),coverage=createCoverage(inv,f.operationId);
 await coverage.compare(proof);await assert.rejects(coverage.finish(inv),code('scope_mismatch'));
 const second=await f.reply([ids[1]!]);await coverage.compare(await f.rpProofs.verifyAccess(second.token,second.query,[ids[1]!]));assert.equal((await coverage.finish(inv)).count,2);
 assert.equal(rows[0]!.revision,'7');await assert.rejects(coverage.finish(makeInventory(rows.map(row=>({...row,fence:{generation:'3'}})))),code('state_drift'));
 const conflict=createCoverage(makeInventory(rows.map(row=>({...row,revision:'10'}))),f.operationId);await assert.rejects(conflict.compare(proof),code('source_behind'));await assert.rejects(conflict.finish(inv),code('scope_mismatch'));
});
