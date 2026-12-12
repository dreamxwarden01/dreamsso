import {createHash} from 'node:crypto';
import {jwtVerify,type JWTVerifyGetKey,type JWTPayload} from 'jose';
export type AttestationCode='invalid_request'|'invalid_proof'|'proof_expired'|'policy_unavailable'|'policy_drift'|'scope_mismatch'|'scope_limit'|'state_drift'|'missing_lineage'|'source_behind'|'authority_conflict'|'unsettled_state'|'catalog_mismatch'|'storage_unavailable';
export class AttestationError extends Error {constructor(readonly code:AttestationCode){super(code);this.name='AttestationError';}}
export const need=(value:unknown,code:AttestationCode):void=>{if(!value)throw new AttestationError(code);};
export const uuid=(v:unknown):v is string=>typeof v==='string'&&/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(v);
export function revision(v:unknown):string{need(typeof v==='string'&&/^(0|[1-9][0-9]{0,18})$/.test(v)&&BigInt(v)<=9223372036854775807n,'missing_lineage');return v as string;}
export function canonical(value:unknown):string{
 let nodes=0;const visit=(v:unknown,depth:number):string=>{need(++nodes<=1000000&&depth<=32,'scope_limit');
  if(v===null||typeof v==='boolean')return JSON.stringify(v);
  if(typeof v==='string'){need(!/[\u0000\uD800-\uDFFF]/u.test(v),'invalid_request');return JSON.stringify(v);}
  if(typeof v==='number'){need(Number.isSafeInteger(v)&&!Object.is(v,-0),'invalid_request');return String(v);}
  if(Array.isArray(v)){need(Object.keys(v).length===v.length,'invalid_request');return'['+v.map(x=>visit(x,depth+1)).join(',')+']';}
  need(!!v&&typeof v==='object'&&(Object.getPrototypeOf(v)===Object.prototype||Object.getPrototypeOf(v)===null),'invalid_request');return'{'+Object.keys(v as object).sort().map(k=>JSON.stringify(k)+':'+visit((v as Record<string,unknown>)[k],depth+1)).join(',')+'}';
 };const result=visit(value,0);need(Buffer.byteLength(result)<=16*1024*1024,'scope_limit');return result;
}
export const hash=(value:unknown):string=>createHash('sha256').update(canonical(value)).digest('hex');
export const bytesHash=(value:string):string=>createHash('sha256').update(value).digest('hex');
export function subjects(values:unknown):string[]{need(Array.isArray(values)&&values.length>0&&values.length<=100,'scope_mismatch');const ids=[...(values as unknown[])];need(ids.every(uuid)&&new Set(ids).size===ids.length,'scope_mismatch');return ids as string[];}
export interface Evidence {algorithm:'ML-DSA-65';kid:string;issuer:string;revision:string;policy:'pq_only';proofHash:string;requestHash:string;requestJti:string}
export interface Proof {readonly kind:'catalog'|'access';readonly operationId:string;readonly count:number;readonly digest:string;readonly evidence:Readonly<Evidence>}
interface HeldProof {data:Record<string,unknown>;current:()=>Promise<void>}
const proofs=new WeakMap<object,HeldProof>();
export async function inspectProof(proof:Proof,kind:Proof['kind'],operationId:string):Promise<Record<string,unknown>>{
 const held=proofs.get(proof);need(held&&proof.kind===kind&&proof.operationId===operationId,'invalid_proof');
 try{await held!.current();}catch(error){if(error instanceof AttestationError)throw error;throw new AttestationError('policy_unavailable');}
 return JSON.parse(canonical(held!.data));
}
export interface VerificationPolicy {keys:JWTVerifyGetKey;algorithms:readonly string[];assertCurrent(header:{alg?:string;kid?:string}):void|Promise<void>;metadataFor(header:{alg?:string;kid?:string}):Promise<{algorithm:string;kid:string;issuer:string;revision:string;policy:string}>}
export interface ProofRuntime {readonly issuer:string;signer(peer:string,purpose:any):Promise<any>;verification(issuer:string,purpose:any,options?:any):Promise<VerificationPolicy>}
export interface ProofCodec {signEventsV2:Function;signAccessQueryV2:Function;verifyEventsV2:Function;verifyAccessQueryV2:Function;verifyAccessReplyV2:Function}
/** Constructor ports are trusted local code; tokens/payloads and serialized proof
 * labels are not. Accepted proofs are process-branded and expose no subject rows. */
export function createProofs(options:{operationId:string;startedAt:number;ssoIssuer:string;runtime:ProofRuntime;codec:ProofCodec;now?:()=>number}){
 const {runtime,codec,operationId,ssoIssuer}=options,now=options.now??Date.now;
 need(uuid(operationId)&&Number.isSafeInteger(options.startedAt)&&options.startedAt>0&&runtime&&typeof runtime.verification==='function','invalid_request');
 const context=(issuer:string,audience:string)=>({issuer,audience,algorithms:['ML-DSA-65'],now:now()});
 const fresh=(payload:JWTPayload)=>{need(typeof payload.iat==='number'&&payload.iat>=Math.floor(options.startedAt/1000)-10&&typeof payload.exp==='number'&&payload.exp>Math.floor(now()/1000)-10,'proof_expired');};
 async function verified(token:string,issuer:string,audience:string,purpose:string,typ:string,selfPeer?:string){
  try{
   need(typeof token==='string'&&Buffer.byteLength(token)<=262144,'invalid_proof');
   const policy=await runtime.verification(issuer,purpose,{channel:'backchannel-v2',...(selfPeer?{peer:selfPeer}:{})});
   need(policy.algorithms.length===1&&policy.algorithms[0]==='ML-DSA-65'&&typeof policy.metadataFor==='function','policy_unavailable');
   const {payload,protectedHeader}=await jwtVerify(token,policy.keys,{issuer,audience,algorithms:['ML-DSA-65'],typ,currentDate:new Date(now()),clockTolerance:10});fresh(payload);
   await policy.assertCurrent(protectedHeader);const metadata=await policy.metadataFor(protectedHeader);await policy.assertCurrent(protectedHeader);
   need(metadata.algorithm==='ML-DSA-65'&&metadata.kid===protectedHeader.kid&&metadata.issuer===issuer&&metadata.policy==='pq_only','policy_unavailable');revision(metadata.revision);
   const fingerprint=hash(metadata);
   return{payload,policy,metadata,current:async()=>{fresh(payload);await policy.assertCurrent(protectedHeader);need(hash(await policy.metadataFor(protectedHeader))===fingerprint,'policy_drift');await policy.assertCurrent(protectedHeader);}};
  }catch(error){if(error instanceof AttestationError)throw error;throw new AttestationError('invalid_proof');}
 }
 async function selected(peer:string,purpose:string){let key;try{key=await runtime.signer(peer,purpose);}catch{throw new AttestationError('policy_unavailable');}need(key?.kind==='pq'&&key.algorithm==='ML-DSA-65'&&key.permission?.mode==='pq_only'&&typeof key.assertCurrent==='function','policy_unavailable');return key;}
 function hold(kind:Proof['kind'],data:Record<string,unknown>,evidence:Evidence,current:()=>Promise<void>,count:number):Proof{
  const detached=JSON.parse(canonical(data)),proof=Object.freeze({kind,operationId,count,digest:hash(detached),evidence:Object.freeze(evidence)});proofs.set(proof,{data:detached,current});return proof;
 }
 const api={
  async signCatalog(payload:Record<string,unknown>,eventId:string){need(uuid(eventId),'invalid_request');const signer=await selected(ssoIssuer,'event-envelope');const token=await codec.signEventsV2([{id:eventId,type:'roles.sync',payload}],{issuer:runtime.issuer,...signer},ssoIssuer,now());await signer.assertCurrent();return token as string;},
  async verifyCatalog(token:string,sourceIssuer:string,eventId:string):Promise<Proof>{
   need(uuid(eventId),'invalid_request');const verifiedToken=await verified(token,sourceIssuer,runtime.issuer,'event-envelope','events-v2+jwt');
   const binding=await codec.verifyEventsV2(token,verifiedToken.policy.keys,context(sourceIssuer,runtime.issuer));
   need(binding.events.length===1&&binding.events[0].id===eventId&&binding.events[0].type==='roles.sync','invalid_proof');
   await verifiedToken.current();return hold('catalog',{issuer:sourceIssuer,eventId,payload:binding.events[0].payload},{algorithm:'ML-DSA-65',kid:verifiedToken.metadata.kid,issuer:verifiedToken.metadata.issuer,revision:verifiedToken.metadata.revision,policy:'pq_only',proofHash:bytesHash(token),requestHash:binding.requestHash,requestJti:binding.requestJti},verifiedToken.current,1);
  },
  async signQuery(ids:string[]){subjects(ids);const signer=await selected(ssoIssuer,'access-state-query');const token=await codec.signAccessQueryV2(ids,{issuer:runtime.issuer,...signer},ssoIssuer,now());await signer.assertCurrent();return token as string;},
  async verifyAccess(reply:string,query:string,expectedIds:string[]):Promise<Proof>{
   const ids=subjects(expectedIds),audience=ssoIssuer.replace(/\/$/,'')+'/backchannel/access-state/v2';
   const own=await verified(query,runtime.issuer,audience,'access-state-query','backchannel-query-v2+jwt',ssoIssuer);
   const binding=await codec.verifyAccessQueryV2(query,own.policy.keys,context(runtime.issuer,audience));need(canonical(binding.subjects)===canonical(ids),'scope_mismatch');
   const remote=await verified(reply,ssoIssuer,runtime.issuer,'access-state-reply','backchannel-state-v2+jwt');
   const snapshot=await codec.verifyAccessReplyV2(reply,query,remote.policy.keys,context(ssoIssuer,runtime.issuer));
   need(snapshot.complete===true&&Array.isArray(snapshot.subjects)&&canonical(snapshot.subjects.map((s:any)=>s.sub))===canonical(ids),'scope_mismatch');
   const current=async()=>{await own.current();await remote.current();};await current();
   return hold('access',snapshot,{algorithm:'ML-DSA-65',kid:remote.metadata.kid,issuer:remote.metadata.issuer,revision:remote.metadata.revision,policy:'pq_only',proofHash:bytesHash(reply),requestHash:binding.requestHash,requestJti:binding.requestJti},current,ids.length);
  },
 };
 const safe=<A extends unknown[],R>(fn:(...args:A)=>Promise<R>,code:AttestationCode)=>async(...args:A):Promise<R>=>{try{return await fn(...args);}catch(error){if(error instanceof AttestationError)throw error;throw new AttestationError(code);}};
 return{signCatalog:safe(api.signCatalog,'policy_unavailable'),verifyCatalog:safe(api.verifyCatalog,'invalid_proof'),signQuery:safe(api.signQuery,'policy_unavailable'),verifyAccess:safe(api.verifyAccess,'invalid_proof')};
}

export interface LocalSubject {subject:string;epoch:string|null;revision:string|null;role:number|null;status:string|null;allowed:boolean;unsettled:boolean;projectionRole:number|null;projectionRequired:boolean;fence:Record<string,unknown>}
export interface Inventory {readonly kind:'subjects';readonly count:number;readonly digest:string}
const inventories=new WeakMap<object,LocalSubject[]>();
export function makeInventory(input:LocalSubject[],maximum=10000):Inventory{
 need(Number.isSafeInteger(maximum)&&maximum>=0&&maximum<=10000&&input.length<=maximum,'scope_limit');
 const rows=input.map(row=>JSON.parse(canonical(row)) as LocalSubject).sort((a,b)=>a.subject<b.subject?-1:a.subject>b.subject?1:0);
 need(rows.every(row=>uuid(row.subject))&&new Set(rows.map(r=>r.subject)).size===rows.length,'scope_mismatch');
 const result=Object.freeze({kind:'subjects' as const,count:rows.length,digest:hash(rows)});inventories.set(result,rows);return result;
}
export function inventoryPage(inventory:Inventory,offset:number):string[]{
 const rows=inventories.get(inventory);need(rows&&Number.isSafeInteger(offset)&&offset>=0&&offset<=inventory.count,'scope_mismatch');return rows!.slice(offset,offset+100).map(row=>row.subject);
}
export function sameInventory(actual:Inventory,expected:Pick<Inventory,'count'|'digest'>):void{need(actual.count===expected.count&&actual.digest===expected.digest,'state_drift');}
type Projection='dreamproxy'|'videosite';
/** Early role snapshots predate the nullable account status. A newer, authenticated
 * observation can confirm these two existing projections without backfilling the
 * row. The NULL and all local fences stay in the original inventory digest. */
function confirmsLegacyProjection(profile:Projection|undefined,client:unknown,local:LocalSubject,
 state:{account:{status:string};rp:{access:string};allowed:boolean},sourceRevision:string):boolean{
 if(!profile||client!==profile||state.account.status!=='active'||local.unsettled!==false
  ||BigInt(local.revision!)>=BigInt(sourceRevision)||local.projectionRequired!==true)return false;
 if(profile==='dreamproxy')return local.fence.applicationStatus==='none'&&local.fence.roleId===null
  &&local.fence.pending===false&&local.fence.hold===false&&local.fence.conflict===false
  &&local.role===null&&local.projectionRole===null&&local.allowed===false
  &&state.rp.access==='no_access'&&state.allowed===false;
 return profile==='videosite'&&local.fence.blocked===false&&local.fence.userPresent===true
  &&local.fence.effectsPending===0&&local.fence.refreshPending===0&&local.fence.projection===local.role
  &&local.role!==null&&local.role===local.projectionRole&&local.allowed===true
  &&state.rp.access==='allowed'&&state.allowed===true;
}
export function createCoverage(inventory:Inventory,operationId:string,profile?:Projection){
 const rows=inventories.get(inventory);need(rows&&uuid(operationId),'invalid_request');const byId=new Map(rows!.map(row=>[row.subject,row])),seen=new Set<string>(),accepted:Proof[]=[];let failed=false,authority:string|undefined;
 return{
  async compare(proof:Proof):Promise<{count:number;proofDigest:string}>{
   try{
    const data=await inspectProof(proof,'access',operationId),states=data.subjects as any[],version=data.authority as any;
    need(Array.isArray(states)&&states.length>0&&states.length<=100&&version&&uuid(version.epoch),'missing_lineage');revision(version.revision);
    const source=hash(version);if(authority!==undefined)need(authority===source,'state_drift');authority=source;
    for(const state of states){
     const local=byId.get(state.sub);need(local&&!seen.has(state.sub),'scope_mismatch');need(!local!.unsettled,'unsettled_state');
     need(uuid(local!.epoch)&&local!.revision!==null,'missing_lineage');revision(local!.revision);
     need(local!.epoch===version.epoch,'authority_conflict');need(BigInt(local!.revision!)<=BigInt(version.revision),'source_behind');
     need(state.rp.catalog_synced===true&&state.rp.access!=='unmanaged'&&state.rp.access!=='unknown_role','missing_lineage');
     const role=state.rp.role_id,allowed=state.allowed===true&&state.account.status==='active'&&state.rp.access==='allowed';
     need(local!.role===role&&local!.allowed===allowed,'authority_conflict');
     if(local!.status===null)need(confirmsLegacyProjection(profile,data.client_id,local!,state,version.revision),'missing_lineage');
     else need(local!.status===state.account.status,'authority_conflict');
     if(local!.projectionRequired&&allowed)need(local!.projectionRole===role,'authority_conflict');
    }
    for(const state of states)seen.add(state.sub);accepted.push(proof);return{count:states.length,proofDigest:proof.digest};
   }catch(error){failed=true;if(error instanceof AttestationError)throw error;throw new AttestationError('invalid_proof');}
  },
  async finish(current:Inventory){need(!failed&&seen.size===inventory.count,'scope_mismatch');
   try{for(const proof of accepted)await inspectProof(proof,'access',operationId);}catch(error){failed=true;throw error;}
   sameInventory(current,inventory);return Object.freeze({count:inventory.count,scopeDigest:inventory.digest,sourceDigest:authority??null});},
 };
}
