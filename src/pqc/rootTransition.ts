import {bootstrapFingerprint} from './bootstrap.js';
import {canonicalJson} from './canonical.js';
import {requirePqc} from './errors.js';
import {importPublicKey} from './publicKey.js';
import {members,validateAnchor} from './schema.js';
import type {DirectoryAnchor} from './types.js';

const TTL=1800;
const fields=['version','issuer','origin','audience','expectedFingerprint','newFingerprint','issuedAt','expiresAt'];
const now=()=>Math.floor(Date.now()/1000);
function statement(oldRoot:DirectoryAnchor,newRoot:DirectoryAnchor,origin:string,audience:string,issuedAt:number) {
  const a=validateAnchor(oldRoot),b=validateAnchor(newRoot);
  for(const url of [origin,audience])requirePqc(new URL(url).origin===url&&url.startsWith('https://'),'root_origin');
  requirePqc(a.issuer===b.issuer&&origin!==audience&&a.publicKey.kid!==b.publicKey.kid&&
    (b.epoch==='1'||BigInt(b.epoch)===BigInt(a.epoch)+1n)&&Number.isSafeInteger(issuedAt)&&issuedAt>0,'root_transition_binding');
  return {version:1,issuer:a.issuer,origin,audience,expectedFingerprint:bootstrapFingerprint(a),
    newFingerprint:bootstrapFingerprint(b),issuedAt,expiresAt:issuedAt+TTL};
}
const message=(body:ReturnType<typeof statement>)=>Buffer.from('dreamsso/rp-root-transition/v1\0'+canonicalJson(body));
function signature(value:unknown) {
  requirePqc(typeof value==='string'&&value.length===Math.ceil(4627*4/3)&&/^[a-zA-Z0-9_-]+$/.test(value),'transition_signature');
  const bytes=Buffer.from(value,'base64url');
  requirePqc(bytes.length===4627&&bytes.toString('base64url')===value,'transition_signature');
  return bytes;
}
export async function verifyTransition(input:unknown,oldRoot:DirectoryAnchor,newRoot:DirectoryAnchor,origin:string,
  audience:string,nowSeconds=now()) {
  members(input,[...fields,'oldSignature','newSignature'],'root_transition_shape');
  const {oldSignature,newSignature,...presented}=input;
  const expected=statement(oldRoot,newRoot,origin,audience,presented.issuedAt as number);
  requirePqc(Number.isSafeInteger(nowSeconds)&&nowSeconds>=expected.issuedAt-30&&nowSeconds<expected.expiresAt&&
    canonicalJson(expected)===canonicalJson(presented),'root_transition_binding');
  const data=message(expected);
  for(const [anchor,sig] of [[oldRoot,oldSignature],[newRoot,newSignature]] as const){
    const key=await importPublicKey(anchor.publicKey,'directory');
    requirePqc(await crypto.subtle.verify('ML-DSA-87',key,signature(sig),data),'root_transition_invalid');
  }
  return expected;
}
/** Used by the RP's offline tool only. Neither private key leaves its own maintenance environment. */
export async function signTransition(oldRoot:DirectoryAnchor,newRoot:DirectoryAnchor,origin:string,
  audience:string,oldKey:CryptoKey,newKey:CryptoKey,nowSeconds=now()){
  const body=statement(oldRoot,newRoot,origin,audience,nowSeconds);
  const sign=async(k:CryptoKey)=>Buffer.from(await crypto.subtle.sign('ML-DSA-87',k,message(body))).toString('base64url');
  const proof={...body,oldSignature:await sign(oldKey),newSignature:await sign(newKey)};
  await verifyTransition(proof,oldRoot,newRoot,origin,audience,nowSeconds);
  return proof;
}
