import {MAX_SIGNED_CHALLENGE_BYTES} from '../pqc/schema.js';
import {Agent,fetch as undiciFetch} from 'undici';
import {X509Certificate,createPrivateKey} from 'node:crypto';
import {configuredTrustPaths,loadRuntimeTrustConfig} from '../pqc/runtimeConfig.js';
import {openPqRuntime,type PqRuntime} from '../pqc/runtime.js';
import {readMigrationAdmission} from '../pqc/migrationAdmission.js';
import {stopStateWriters} from '../pqc/stateFile.js';
import {requiredSigningPurposes,type ServiceProfile} from '../pqc/serviceProfile.js';
import {need,hash} from './attestation.js';
import type {Init} from './attestationCli.js';
/** Configured HTTPS transport, fixed pinned origins/routes and no cache/DB writes. */
export function operatorTransport(origins:readonly string[],cert:string|Buffer|null,key:string|Buffer|null){
 need((cert===null)===(key===null),'policy_unavailable');
 const ownedCert=cert===null?null:Buffer.from(cert),ownedKey=key===null?null:Buffer.from(key);
 try {
 const leaf=ownedCert&&new X509Certificate(ownedCert);
 if(leaf)need(leaf.checkPrivateKey(createPrivateKey(ownedKey!)),'policy_unavailable');
 const routes=new Map<string,string>();for(const origin of origins){need(new URL(origin).origin===origin&&origin.startsWith('https://'),'invalid_request');for(const [path,type] of [['/pq-directory/v1/challenge','application/json'],['/pq-directory/v1/readiness','application/jose'],['/backchannel/access-state/v2','application/jwt']])routes.set(origin+path,type!);}
 const dispatcher=new Agent({connections:3,headersTimeout:5000,bodyTimeout:5000,maxResponseSize:262144,connect:{...(leaf?{cert:ownedCert!,key:ownedKey!}:{}),minVersion:'TLSv1.2',rejectUnauthorized:true,timeout:5000}});
 return{async request(url:string,init:RequestInit):Promise<Response>{
  need(process.env.NODE_TLS_REJECT_UNAUTHORIZED!=='0'&&(!leaf||Date.now()>=Date.parse(leaf.validFrom)&&Date.now()<Date.parse(leaf.validTo)),'policy_unavailable');
  const type=routes.get(url),headers=new Headers(init.headers);need(type&&init.method==='POST'&&typeof init.body==='string'&&
    (headers.get('content-type')===type||type==='application/json'&&url.endsWith('/pq-directory/v1/challenge')&&
      headers.get('content-type')==='application/jose'&&Buffer.byteLength(init.body)<=MAX_SIGNED_CHALLENGE_BYTES)&&Buffer.byteLength(init.body)<=262144,'invalid_request');
  for(const [name]of headers)need(['content-type','accept'].includes(name),'invalid_request');
  return await undiciFetch(url,{method:'POST',body:init.body as string,headers:Object.fromEntries(headers),redirect:'error',credentials:'omit',cache:'no-store',signal:AbortSignal.any([AbortSignal.timeout(10000),...(init.signal?[init.signal]:[])]),dispatcher}) as unknown as Response;
 },async close(){try{await dispatcher.close();}finally{ownedCert?.fill(0);ownedKey?.fill(0);}}};
 }catch(error){ownedCert?.fill(0);ownedKey?.fill(0);throw error;}
}
type InventoryPeer=Pick<Awaited<ReturnType<PqRuntime['peerStatus']>>,
 'issuer'|'origin'|'managed'|'state'|'ready'|'rolloutState'|'signingKids'|'trustGeneration'|'fingerprint'>;

/** Bind the complete ceremony to both its static inventory and effective
 * identities. A paused active RP is a failed check, never a skipped one. */
export function attestationScope(peers:InventoryPeer[],expected:Pick<Init['participant'],'peerIssuers'|'peerOrigins'>){
 const roster=peers.filter(p=>!p.managed||p.signingKids.length>0||p.rolloutState==='paused');
 need(hash(roster.map(p=>p.issuer).sort())===hash([...expected.peerIssuers].sort())&&
   hash(Object.fromEntries(roster.map(p=>[p.issuer,p.origin])))===hash(expected.peerOrigins),'scope_mismatch');
 const active=roster.filter(p=>p.state==='active');
 need(active.every(p=>p.ready&&p.rolloutState!=='paused'&&p.signingKids.length===1),'policy_unavailable');
 const digest=hash(Object.fromEntries(roster.map(p=>[p.issuer,
   [p.state,p.fingerprint,p.trustGeneration,p.signingKids]])));
 return {digest,activePeerIds:Object.freeze(active.map(p=>p.issuer).sort())};
}
export async function operatorRuntime(service:ServiceProfile,init:Init,key:Uint8Array,transport:(url:string,init:RequestInit)=>Promise<Response>,identity:{issuer:string;origin:string},env=process.env,registration?:import('../pqc/scopedLinks.js').ScopedTransport){
 const expected=init.participant,paths=configuredTrustPaths(env);need(paths&&env.PQC_REQUIRED==='1'&&env.PQC_MIGRATION_OPERATION===init.operationId,'invalid_request');
 need(expected.issuer===identity.issuer&&expected.origin===identity.origin&&expected.build===env.PQC_BUILD_ID&&expected.uid===process.getuid?.(),'scope_mismatch');
 const pins=loadRuntimeTrustConfig(paths!.file);
 need(pins.issuer===expected.issuer&&pins.storeId===expected.storeId&&pins.privateSealing==='aes-256-gcm','scope_mismatch');
 const checkGate=()=>need(readMigrationAdmission(env.PQC_MIGRATION_FILE??'/pq-migration/admission.json',init.operationId).phase==='attest','policy_unavailable');checkGate();
 const runtime=await openPqRuntime({serviceProfile:service,...(registration?{registration}:{}),paths:paths!,expectedIssuer:expected.issuer,origin:expected.origin,build:expected.build,privateSealing:{mode:'aes-256-gcm',key},transport,
  channelForPurpose:purpose=>purpose==='key-readiness'?'readiness':['event-envelope','event-receipt','access-state-query','access-state-reply'].includes(purpose)?'backchannel-v2':'oidc'});
 try{
  need(hash(runtime.serving)===hash(expected.serving),'scope_mismatch');
  const initial=attestationScope(await runtime.peerStatuses(),expected);
  const current=async()=>{
    checkGate();await runtime.initializeLocal();
    const roster=attestationScope(await runtime.peerStatuses(),expected);
    need(roster.digest===initial.digest,'policy_drift');
    for(const id of roster.activePeerIds){
      need(runtime.hasPeer(id),'policy_unavailable');
      for(const purpose of requiredSigningPurposes(service)){
        const signer=await runtime.signer(id,purpose);
        need(signer.kind==='pq'&&signer.permission.mode==='pq_only','policy_unavailable');await signer.assertCurrent();
      }
    }
    need(attestationScope(await runtime.peerStatuses(),expected).digest===initial.digest,'policy_drift');
    checkGate();
  };
  await current();return{runtime,activePeerIds:initial.activePeerIds,assertLive:current,async close(){try{await runtime.close();}finally{await stopStateWriters();}}};
 }catch(error){await runtime.close().catch(()=>{});await stopStateWriters().catch(()=>{});throw error;}
}
