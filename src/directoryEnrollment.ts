import { createHash, randomBytes } from 'node:crypto';
import type { Redis } from 'ioredis';
import type { outboundIdentity } from './mtls.js';
import { bootstrapFingerprint } from './pqc/bootstrap.js';
import { canonicalDigest } from './pqc/canonical.js';
import { members, record } from './pqc/schema.js';
import { publicKeyForRole, publicKeyFromMaterial } from './pqc/publicKey.js';
import type { PeerPin } from './pqc/runtimeConfig.js';
import { DirectoryTransportError, directoryRootUrl, fetchDirectoryRoot, validateDirectoryOrigin } from './directoryTransport.js';

export { bootstrapFingerprint as rootFingerprint };

type ReviewActor = { sid: string; userSub: string };
type Store = Pick<Redis,'get'|'set'|'eval'>;
type Field = 'client_id' | 'hostname' | 'jwks' | 'jwks_uri';
export class EnrollmentError extends Error {
  constructor(readonly code:string, readonly field:Field, readonly explanation:string, readonly status=422){
    super('Directory registration could not be confirmed.');
  }
}
export const invalidReview = () => new EnrollmentError('directory_review_expired','jwks_uri',
  'The review expired or the registration changed. Fetch the root again.');
export const changedRoot = () => new EnrollmentError('directory_root_changed','jwks',
  'The directory root has changed. The original pin is intact. Verify the replacement separately.');
export const unavailable = () => new EnrollmentError('directory_unavailable','jwks',
  'The directory did not confirm its signing identity. Check the client and retry.');
export const changedClient = () => new EnrollmentError('directory_client_changed','client_id',
  'The registration changed. Reload the client list and review it again.',409);

// Cleanup bound matches the console session. Only a URL preview needs a receipt.
const REVIEW_SECONDS=12*60*60;
const hash=(value:string)=>createHash('sha256').update(value).digest('hex');

export function transportFailure(error:unknown, field:Field='jwks_uri'):EnrollmentError{
  if(error instanceof EnrollmentError)return error;
  if(!(error instanceof DirectoryTransportError))return unavailable();
  const issue=error.issue;
  const message={
    origin:'Use the registered HTTPS hostname with a direct directory path, without credentials, a port, a query or a fragment.',
    address:'Use a public or private network address. Loopback, link-local and other special addresses are not allowed.',
    request:'The directory request does not match the expected endpoint.',
    mtls:'The configured outbound client certificate is unavailable. Check the mTLS settings.',
    tls:'The client failed HTTPS certificate verification.',
    timeout:'The client did not respond before the deadline. Check its connectivity and retry.',
    body:'The directory response was interrupted or empty. Check the connection and retry.',
    size:'The directory response exceeded the size limit.',
    format:'The directory endpoint did not return the expected content type and format.',
    challenge:'The edge returned a browser challenge. Permit authenticated directory requests and try again.',
    redirect:'Redirects are not allowed. Use the final HTTPS directory address.',
    unavailable:error.status?'The directory endpoint returned HTTP '+error.status+'.':'Could not reach the directory. Check DNS and connectivity.',
  }[issue];
  return new EnrollmentError('directory_unavailable',field,message);
}

/** Only the initial root is importable. Operational JWKS never establishes a
 * trust anchor and is never used here as an algorithm negotiation mechanism. */
export function parseDirectoryRoot(value:unknown,issuer:string,previousEpoch?:string) {
  try{
    let key=value,epoch='1';
    if(record(value)&&Object.hasOwn(value,'keys')){
      const named=Object.hasOwn(value,'issuer')||Object.hasOwn(value,'anchor_epoch');
      members(value,named?['issuer','anchor_epoch','keys']:['keys']);
      if(named){
        if(value.issuer!==issuer||typeof value.anchor_epoch!=='string')throw Error();
        epoch=value.anchor_epoch;
        if(epoch!=='1'&&(!previousEpoch||epoch!==String(BigInt(previousEpoch)+1n)))throw Error();
      }
      if(!Array.isArray(value.keys)||value.keys.length!==1)throw Error();
      key=value.keys[0];
    }
    if(!record(key))throw Error();
    const publicKey=Object.hasOwn(key,'kid')||Object.hasOwn(key,'use')
      ?publicKeyForRole(key,'directory'):publicKeyFromMaterial(key,'directory');
    return {issuer,epoch,publicKey};
  }catch{throw new EnrollmentError('directory_invalid_root','jwks',
    'Use a single public ML-DSA-87 directory root for this client. Signing keys and private fields are not accepted.');}
}

export interface ReviewInput {
  id:string; hostname:string; directory:unknown;
  actor:ReviewActor; issuer:string; replacement?:{fingerprint:string;epoch:string;generation:string};
}
export function parseReview(input:ReviewInput,confirm=false) {
  const {actor,id,hostname,directory}=input,origin='https://'+hostname;
  try{validateDirectoryOrigin(origin,input.issuer);}
  catch{throw new EnrollmentError('directory_scope_mismatch','hostname',
    'Use the client’s HTTPS hostname, distinct from this issuer.');}
  if(!record(directory)||!['uri','paste'].includes(String(directory.mode)))throw invalidReview();
  const mode=directory.mode;
  if(!confirm&&mode!=='uri')throw invalidReview();
  const receipt=confirm&&mode==='uri';
  try{members(directory,['mode',mode==='uri'?'jwks_uri':'jwks',...(receipt?['ticket']:[])]);}
  catch{throw invalidReview();}
  let source:string;
  let pasted: PeerPin['anchor'] | undefined;
  if(mode==='uri'){
    try{source=directoryRootUrl(origin,directory.jwks_uri);}
    catch(error){throw transportFailure(error);}
  }else if(mode==='paste'){
    pasted=parseDirectoryRoot(directory.jwks,id,input.replacement?.epoch);
    source=bootstrapFingerprint(pasted);
  }else throw invalidReview();
  if(receipt&&(typeof directory.ticket!=='string'||!/^[A-Za-z0-9_-]{43}$/.test(directory.ticket)))throw invalidReview();
  const binding=canonicalDigest({purpose:'directory-review/v1',subject:actor.userSub,session:actor.sid,issuer:input.issuer,
    id,origin,mode,source,...(input.replacement?{replacement:input.replacement}:{})});
  return {binding,pasted,source,origin,id,previousEpoch:input.replacement?.epoch,ticket:receipt?directory.ticket as string:undefined};
}

type ParsedReview=ReturnType<typeof parseReview>;
export async function resolvePin(input:ParsedReview,identity:typeof outboundIdentity,fetchRoot=fetchDirectoryRoot):Promise<PeerPin>{
  try{
    const anchor=input.pasted??parseDirectoryRoot(await fetchRoot(input.origin,input.source,identity),input.id,input.previousEpoch);
    return {issuer:input.id,origin:input.origin,anchor};
  }catch(error){throw transportFailure(error);}
}

const budgetScript=`local n=redis.call('INCR',KEYS[1])
if n==1 then redis.call('EXPIRE',KEYS[1],60) end
return n`;
export async function checkReviewBudget(store:Store,user:string){
  if(Number(await store.eval(budgetScript,1,'admin:directory:checks:'+hash(user)))>30)
    throw new EnrollmentError('rate_limited','jwks','Too many directory checks. Wait one minute and retry.',429);
}

const key=(ticket:string)=>'admin:directory:review:'+hash(ticket);
const claimScript=`if redis.call('GET',KEYS[1]) ~= ARGV[1] then return 0 end
redis.call('SET',KEYS[1],ARGV[2],'XX','KEEPTTL')
return 1`;
// Retain the reviewed public root so saving never follows a changed DNS
// answer or downloads a replacement. Neither the session nor the URL is stored.
export async function issueReview(store:Store,input:ParsedReview,pin:PeerPin){
  const ticket=randomBytes(32).toString('base64url');
  const fingerprint=bootstrapFingerprint(pin.anchor);
  const saved=await store.set(key(ticket),JSON.stringify({binding:input.binding,root:pin.anchor.publicKey,epoch:pin.anchor.epoch,fingerprint,expires:Date.now()+REVIEW_SECONDS*1000,used:false}),
    'EX',REVIEW_SECONDS,'NX');
  if(saved!=='OK')throw unavailable();
  return {ticket,issuer:pin.issuer,origin:pin.origin,anchorEpoch:pin.anchor.epoch,fingerprint};
}

export async function readReview(store:Store,input:ParsedReview){
  if(!input.ticket)throw invalidReview();
  const name=key(input.ticket),raw=await store.get(name);
  if(!raw||raw.length>8192)throw invalidReview();
  let entry:unknown;
  try{entry=JSON.parse(raw);}catch{throw invalidReview();}
  if(!record(entry)||entry.binding!==input.binding||typeof entry.used!=='boolean'||
    typeof entry.fingerprint!=='string'||!/^[a-f0-9]{64}$/.test(entry.fingerprint)||
    typeof entry.expires!=='number'||!Number.isSafeInteger(entry.expires)||entry.expires<=Date.now())throw invalidReview();
  const {fingerprint,used,expires}=entry;
  const pin={issuer:input.id,origin:input.origin,anchor:parseDirectoryRoot({issuer:input.id,anchor_epoch:entry.epoch??'1',keys:[entry.root]},input.id,input.previousEpoch)};
  if(bootstrapFingerprint(pin.anchor)!==fingerprint)throw changedRoot();
  const claimed=JSON.stringify({...entry,used:true});
  return {pin,fingerprint,used,
    async assertCurrent(){
      if(await store.get(name)!==claimed||Date.now()>=expires)throw invalidReview();
    },
    async claim(){
      if(used||Date.now()>=expires||await store.eval(claimScript,1,name,raw,claimed)!==1)
        throw invalidReview();
    }};
}
