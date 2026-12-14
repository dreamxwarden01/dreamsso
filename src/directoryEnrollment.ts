import { createHash, randomBytes } from 'node:crypto';
import type { Redis } from 'ioredis';
import type { outboundIdentity } from './mtls.js';
import { bootstrapFingerprint } from './pqc/bootstrap.js';
import { canonicalDigest } from './pqc/canonical.js';
import { members, record } from './pqc/schema.js';
import { publicKeyForRole, publicKeyFromMaterial } from './pqc/publicKey.js';
import type { PeerPin } from './pqc/runtimeConfig.js';
import { DirectoryTransportError, directoryRootUrl, fetchDirectoryRoot, validateDirectoryOrigin } from './directoryTransport.js';

type ReviewActor = { sid: string; userSub: string };
type Store = Pick<Redis,'get'|'set'|'eval'>;
type Field = 'client_id' | 'hostname' | 'jwks' | 'jwks_uri';
export class EnrollmentError extends Error {
  constructor(readonly code:string, readonly field:Field, readonly explanation:string, readonly status=422){
    super('Directory registration could not be confirmed.');
  }
}
export const invalidReview = () => new EnrollmentError('directory_review_expired','jwks',
  'The review expired or the registration changed. Verify the root again.');
export const changedRoot = () => new EnrollmentError('directory_root_changed','jwks',
  'The directory root has changed. The original pin is intact. Verify the replacement separately.');
export const unavailable = () => new EnrollmentError('directory_unavailable','jwks',
  'The directory did not confirm its signing identity. Check the client and retry.');
export const changedClient = () => new EnrollmentError('directory_client_changed','client_id',
  'The registration changed. Reload the client list and review it again.',409);

const REVIEW_SECONDS=120;
const hash=(value:string)=>createHash('sha256').update(value).digest('hex');

export function transportFailure(error:unknown, field:Field='jwks_uri'):EnrollmentError{
  if(error instanceof EnrollmentError)return error;
  if(!(error instanceof DirectoryTransportError))return unavailable();
  const issue=error.issue;
  const message={
    origin:'Use the registered HTTPS hostname with a public directory path, without credentials, a port, a query or a fragment.',
    address:'The directory must resolve exclusively to public addresses.',
    request:'The directory request does not match the expected endpoint.',
    mtls:'Configure a valid client certificate and enable mTLS before adding this client.',
    tls:'The client failed HTTPS certificate verification.',
    timeout:'The client did not respond before the deadline. Check its connectivity and retry.',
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
export function parseDirectoryRoot(value:unknown,issuer:string) {
  try{
    let key=value;
    if(record(value)&&Object.hasOwn(value,'keys')){
      const named=Object.hasOwn(value,'issuer')||Object.hasOwn(value,'anchor_epoch');
      members(value,named?['issuer','anchor_epoch','keys']:['keys']);
      if(!Array.isArray(value.keys)||value.keys.length!==1||named&&(value.issuer!==issuer||value.anchor_epoch!=='1'))throw Error();
      key=value.keys[0];
    }
    if(!record(key))throw Error();
    const publicKey=Object.hasOwn(key,'kid')||Object.hasOwn(key,'use')
      ?publicKeyForRole(key,'directory'):publicKeyFromMaterial(key,'directory');
    return {issuer,epoch:'1',publicKey};
  }catch{throw new EnrollmentError('directory_invalid_root','jwks',
    'Use a single public ML-DSA-87 directory root for this client. Signing keys and private fields are not accepted.');}
}

export interface ReviewInput {
  id:string; hostname:string; form:unknown; directory:unknown;
  actor:ReviewActor; issuer:string; rpId:string; allowedOrigins?:string;
}
export function parseReview(input:ReviewInput,confirm=false) {
  const {actor,id,hostname,directory}=input,origin='https://'+hostname;
  try{validateDirectoryOrigin(origin,input.issuer,input.rpId,input.allowedOrigins);}
  catch{throw new EnrollmentError('directory_scope_mismatch','hostname',
    'Use a public HTTPS application within the configured site or an explicitly allowed directory origin.');}
  if(!record(directory)||!['uri','paste'].includes(String(directory.mode)))throw invalidReview();
  const mode=directory.mode;
  try{members(directory,['mode',mode==='uri'?'jwks_uri':'jwks',...(confirm?['ticket']:[])]);}
  catch{throw invalidReview();}
  let source:string;
  let pasted: PeerPin['anchor'] | undefined;
  if(mode==='uri'){
    try{source=directoryRootUrl(origin,directory.jwks_uri);}
    catch(error){throw transportFailure(error);}
  }else if(mode==='paste'){
    pasted=parseDirectoryRoot(directory.jwks,id);
    source=bootstrapFingerprint(pasted);
  }else throw invalidReview();
  if(confirm&&(typeof directory.ticket!=='string'||!/^[A-Za-z0-9_-]{43}$/.test(directory.ticket)))throw invalidReview();
  const binding=canonicalDigest({purpose:'directory-review/v1',subject:actor.userSub,session:actor.sid,issuer:input.issuer,
    id,origin,form:input.form,mode,source});
  return {binding,pasted,source,origin,id,ticket:confirm?directory.ticket as string:undefined};
}

type ParsedReview=ReturnType<typeof parseReview>;
export async function resolvePin(input:ParsedReview,identity:typeof outboundIdentity,fetchRoot=fetchDirectoryRoot):Promise<PeerPin>{
  try{
    const anchor=input.pasted??parseDirectoryRoot(await fetchRoot(input.origin,input.source,identity),input.id);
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
/** Redis contains a one-way binding, fingerprint and deadline, never the input
 * key, review ticket, HTTP body, raw session identifier or mTLS material. */
export async function issueReview(store:Store,input:ParsedReview,pin:PeerPin,ready:boolean){
  const ticket=randomBytes(32).toString('base64url');
  const fingerprint=bootstrapFingerprint(pin.anchor);
  const saved=await store.set(key(ticket),JSON.stringify({binding:input.binding,fingerprint,expires:Date.now()+REVIEW_SECONDS*1000,used:false}),
    'EX',REVIEW_SECONDS,'NX');
  if(saved!=='OK')throw unavailable();
  return {ticket,expires_in:REVIEW_SECONDS,issuer:pin.issuer,origin:pin.origin,anchorEpoch:pin.anchor.epoch,fingerprint,ready};
}

export async function readReview(store:Store,input:ParsedReview){
  if(!input.ticket)throw invalidReview();
  const name=key(input.ticket),raw=await store.get(name);
  if(!raw||raw.length>500)throw invalidReview();
  let entry:unknown;
  try{entry=JSON.parse(raw);}catch{throw invalidReview();}
  if(!record(entry)||entry.binding!==input.binding||typeof entry.used!=='boolean'||
    typeof entry.fingerprint!=='string'||!/^[a-f0-9]{64}$/.test(entry.fingerprint)||
    typeof entry.expires!=='number'||!Number.isSafeInteger(entry.expires)||entry.expires<=Date.now())throw invalidReview();
  const {fingerprint,used,expires}=entry;
  const claimed=JSON.stringify({...entry,used:true});
  return {fingerprint,used,
    async assertCurrent(){
      if(await store.get(name)!==claimed||Date.now()>=expires)throw invalidReview();
    },
    async claim(pin:PeerPin){
      if(used||Date.now()>=expires||await store.eval(claimScript,1,name,raw,claimed)!==1)
        throw invalidReview();
      // Changed roots burn this approval. A later return to the earlier source
      // still requires a new, visible administrator decision.
      if(bootstrapFingerprint(pin.anchor)!==fingerprint)throw changedRoot();
    }};
}
