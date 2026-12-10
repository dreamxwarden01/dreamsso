import crypto from 'node:crypto';
import path from 'node:path';
import {exportJWK,CompactSign,compactVerify,calculateJwkThumbprint} from 'jose';
import {ClientKeyStateError,CLIENT_KEY_PROPAGATION_MS} from './client-key-state.js';

export const PRIVATE_STORE_MAX_BYTES=4*1024*1024;
export const PRIVATE_STORE_MAX_RETIRED=512;
const MAGIC=Buffer.from('DREAMSSO-ACCOUNT-PRIVATE\0\x01','binary');
const MAX_DER_BYTES=16384,ALGORITHMS=['EdDSA','ML-DSA-65'] as const;
export type PrivateAlgorithm=typeof ALGORITHMS[number];
export type PublicClientJwk=({kty:'OKP';crv:'Ed25519';x:string;alg:'EdDSA'}|{kty:'AKP';pub:string;alg:'ML-DSA-65'})&{kid:string;use:'sig'};
export interface PrivateSlot {publicJwk:PublicClientJwk;privateDer:Buffer}
export interface PrivateRing {
  current:PrivateSlot;rotated_at:string|null;
  pending:null|{id:string;key:PrivateSlot;created_at:string;published_at:string|null;activate_after:string|null};
  retired:{key:PublicClientJwk;retired_at:string}[];
}
export interface LegacyKeyBinding {path:string;kid:string;thumbprint:string}
export interface PrivateStoreState {version:1;generation:string;legacyBinding:LegacyKeyBinding;rings:Partial<Record<PrivateAlgorithm,PrivateRing>>}
const invalid=():never=>{throw new ClientKeyStateError('client_key_state_invalid');};
const object=(value:unknown):value is Record<string,any>=>!!value&&typeof value==='object'&&!Array.isArray(value);
const exact=(value:Record<string,unknown>,names:string[])=>Object.keys(value).length===names.length&&Object.keys(value).every(name=>names.includes(name));
const uuid=(value:unknown):value is string=>typeof value==='string'&&/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(value);
function date(value:unknown):string {
  if(typeof value!=='string'||!Number.isFinite(Date.parse(value))||new Date(value).toISOString()!==value)return invalid();return value;
}
function encoded(value:unknown,bytes:number):value is string {
  return typeof value==='string'&&/^[A-Za-z0-9_-]+$/.test(value)&&Buffer.from(value,'base64url').length===bytes&&Buffer.from(value,'base64url').toString('base64url')===value;
}
export function privateStorePublicKey(value:unknown,alg:PrivateAlgorithm):PublicClientJwk {
  if(!object(value)||typeof value.kid!=='string'||!/^[A-Za-z0-9_-]{1,200}$/.test(value.kid)||value.alg!==alg||value.use!=='sig')return invalid();
  if(alg==='EdDSA'){
    if(!exact(value,['kty','crv','x','kid','alg','use'])||value.kty!=='OKP'||value.crv!=='Ed25519'||!encoded(value.x,32))return invalid();
    return{kty:'OKP',crv:'Ed25519',x:value.x,kid:value.kid,alg,use:'sig'};
  }
  if(!exact(value,['kty','pub','kid','alg','use'])||value.kty!=='AKP'||!encoded(value.pub,1952))return invalid();
  return{kty:'AKP',pub:value.pub,kid:value.kid,alg,use:'sig'};
}
async function importBinaryPrivate(der:Buffer,alg:PrivateAlgorithm){
  const bytes=Uint8Array.from(der);
  try{return await crypto.webcrypto.subtle.importKey('pkcs8',bytes,{name:alg==='EdDSA'?'Ed25519':alg},false,['sign']);}
  finally{bytes.fill(0);}
}
const importBinaryPublic=(der:Buffer,alg:PrivateAlgorithm)=>crypto.webcrypto.subtle.importKey('spki',Uint8Array.from(der),{name:alg==='EdDSA'?'Ed25519':alg},true,['verify']);
async function slot(value:unknown,alg:PrivateAlgorithm):Promise<PrivateSlot> {
  if(!object(value)||!exact(value,['publicJwk','privateDer'])||!Buffer.isBuffer(value.privateDer)||!value.privateDer.length||value.privateDer.length>MAX_DER_BYTES)return invalid();
  const pub=privateStorePublicKey(value.publicJwk,alg),der=value.privateDer;
  try{
    const native=crypto.createPrivateKey({key:der,format:'der',type:'pkcs8'});
    if(native.asymmetricKeyType!==(alg==='EdDSA'?'ed25519':'ml-dsa-65'))return invalid();
    const canonical=native.export({format:'der',type:'pkcs8'});try{if(!canonical.equals(der))return invalid();}finally{canonical.fill(0);}
    const publicDer=crypto.createPublicKey(native).export({format:'der',type:'spki'});
    const publicKey=await importBinaryPublic(publicDer,alg),derived=await exportJWK(publicKey);
    if(alg==='EdDSA'?(derived.x!==(pub as {x:string}).x):(derived.pub!==(pub as {pub:string}).pub))return invalid();
    const privateKey=await importBinaryPrivate(der,alg);
    const proof=await new CompactSign(Buffer.from('account-private-store-pair-check')).setProtectedHeader({alg}).sign(privateKey);
    await compactVerify(proof,publicKey,{algorithms:[alg]});
    return{publicJwk:pub,privateDer:Buffer.from(der)};
  }catch{return invalid();}
}
export function clearPrivateStore(state:PrivateStoreState):void {
  for(const alg of ALGORITHMS){const ring=state.rings[alg];ring?.current.privateDer.fill(0);ring?.pending?.key.privateDer.fill(0);}
}
export async function validatePrivateStore(value:unknown):Promise<PrivateStoreState> {
  if(!object(value)||!exact(value,['version','generation','legacyBinding','rings'])||value.version!==1||typeof value.generation!=='string'
    ||!/^(0|[1-9][0-9]{0,18})$/.test(value.generation)||BigInt(value.generation)>9223372036854775807n
    ||!object(value.rings)||!Object.keys(value.rings).length||Object.keys(value.rings).some(alg=>!ALGORITHMS.includes(alg as PrivateAlgorithm)))return invalid();
  const binding=value.legacyBinding;
  if(!object(binding)||!exact(binding,['path','kid','thumbprint'])||typeof binding.path!=='string'||!path.isAbsolute(binding.path)||path.normalize(binding.path)!==binding.path
    ||typeof binding.kid!=='string'||!/^[A-Za-z0-9_-]{1,200}$/.test(binding.kid)||!encoded(binding.thumbprint,32))return invalid();
  const result:PrivateStoreState={version:1,generation:value.generation,legacyBinding:{path:binding.path,kid:binding.kid,thumbprint:binding.thumbprint},rings:{}};
  try{
    for(const alg of ALGORITHMS){
      if(!(alg in value.rings))continue;const r=value.rings[alg];
      if(!object(r)||!exact(r,['current','rotated_at','pending','retired'])||!Array.isArray(r.retired)||r.retired.length>PRIVATE_STORE_MAX_RETIRED)return invalid();
      const rotated_at=r.rotated_at===null?null:date(r.rotated_at);
      const retired=r.retired.map((entry:unknown)=>{if(!object(entry)||!exact(entry,['key','retired_at']))return invalid();return{key:privateStorePublicKey(entry.key,alg),retired_at:date(entry.retired_at)};});
      const ring:PrivateRing={current:await slot(r.current,alg),rotated_at,pending:null,retired};result.rings[alg]=ring;
      if(r.pending!==null){const p=r.pending;
        if(!object(p)||!exact(p,['id','key','created_at','published_at','activate_after'])||!uuid(p.id))return invalid();
        const created=date(p.created_at),published=p.published_at===null?null:date(p.published_at),activate=p.activate_after===null?null:date(p.activate_after);
        if((published===null)!==(activate===null)||published!==null&&(Date.parse(published)<Date.parse(created)||Date.parse(activate!)!==Date.parse(published)+CLIENT_KEY_PROPAGATION_MS))return invalid();
        ring.pending={id:p.id,key:await slot(p.key,alg),created_at:created,published_at:published,activate_after:activate};
      }
      const keys=[ring.current.publicJwk,...(ring.pending?[ring.pending.key.publicJwk]:[]),...ring.retired.map(entry=>entry.key)];
      if(new Set(keys.map(key=>key.kid)).size!==keys.length)return invalid();
    }
    return result;
  }catch(error){clearPrivateStore(result);throw error;}
}
function length(value:number):Buffer {const b=Buffer.alloc(4);b.writeUInt32BE(value);return b;}
function metadata(state:PrivateStoreState) {
  return{version:1,generation:state.generation,legacyBinding:state.legacyBinding,rings:ALGORITHMS.filter(alg=>state.rings[alg]).map(alg=>{
    const ring=state.rings[alg]!;return{alg,current:ring.current.publicJwk,rotated_at:ring.rotated_at,
      pending:ring.pending?{...ring.pending,key:ring.pending.key.publicJwk}:null,retired:ring.retired};
  })};
}
/** Opaque binary, not encryption: public JSON metadata plus private DER slots.
 * The checksum detects corruption; host compromise is outside this boundary. */
export async function encodePrivateStore(input:PrivateStoreState):Promise<Buffer> {
  const state=await validatePrivateStore(input);
  try{
    const meta=Buffer.from(JSON.stringify(metadata(state))),chunks=[MAGIC,length(meta.length),meta];
    for(const alg of ALGORITHMS){const ring=state.rings[alg];if(!ring)continue;
      chunks.push(length(ring.current.privateDer.length),ring.current.privateDer);
      if(ring.pending)chunks.push(length(ring.pending.key.privateDer.length),ring.pending.key.privateDer);
    }
    const body=Buffer.concat(chunks);try{if(body.length+32>PRIVATE_STORE_MAX_BYTES)return invalid();return Buffer.concat([body,crypto.createHash('sha256').update(body).digest()]);}finally{body.fill(0);}
  }finally{clearPrivateStore(state);}
}
export async function decodePrivateStore(bytes:Buffer):Promise<PrivateStoreState> {
  if(bytes.length>PRIVATE_STORE_MAX_BYTES||bytes.length<MAGIC.length+4+32||!bytes.subarray(0,MAGIC.length).equals(MAGIC))return invalid();
  const end=bytes.length-32;if(!crypto.timingSafeEqual(crypto.createHash('sha256').update(bytes.subarray(0,end)).digest(),bytes.subarray(end)))return invalid();
  let offset=MAGIC.length;
  const take=(maximum:number)=>{if(offset+4>end)return invalid();const size=bytes.readUInt32BE(offset);offset+=4;if(!size||size>maximum||offset+size>end)return invalid();const part=bytes.subarray(offset,offset+size);offset+=size;return part;};
  let meta:Record<string,any>,raw:string;
  try{raw=new TextDecoder('utf-8',{fatal:true}).decode(take(PRIVATE_STORE_MAX_BYTES));meta=JSON.parse(raw);}catch{return invalid();}
  if(!object(meta)||!exact(meta,['version','generation','legacyBinding','rings'])||!Array.isArray(meta.rings)||!meta.rings.length||meta.rings.length>2)return invalid();
  const state:PrivateStoreState={version:meta.version,generation:meta.generation,legacyBinding:meta.legacyBinding,rings:{}};
  try{
    for(const r of meta.rings){
      if(!object(r)||!exact(r,['alg','current','rotated_at','pending','retired'])||!ALGORITHMS.includes(r.alg)||state.rings[r.alg as PrivateAlgorithm])return invalid();
      const ring:PrivateRing={current:{publicJwk:r.current,privateDer:Buffer.from(take(MAX_DER_BYTES))},rotated_at:r.rotated_at,pending:null,retired:r.retired};state.rings[r.alg as PrivateAlgorithm]=ring;
      if(r.pending!==null){if(!object(r.pending))return invalid();ring.pending={...r.pending,key:{publicJwk:r.pending.key,privateDer:Buffer.from(take(MAX_DER_BYTES))}} as PrivateRing['pending'];}
    }
    if(offset!==end||raw!==JSON.stringify(metadata(state)))return invalid();
    return await validatePrivateStore(state);
  }finally{clearPrivateStore(state);}
}
/** Explicit caller-owned fixture/operator input; never invoked by a read path. */
export async function privateSlotFromPkcs8(der:Buffer,alg:PrivateAlgorithm,kid?:string):Promise<PrivateSlot> {
  try{
    const native=crypto.createPrivateKey({key:der,format:'der',type:'pkcs8'}),publicDer=crypto.createPublicKey(native).export({format:'der',type:'spki'});
    const jwk=await exportJWK(await importBinaryPublic(publicDer,alg));
    const publicJwk=alg==='EdDSA'?{kty:'OKP',crv:'Ed25519',x:jwk.x,alg,kid:kid??await calculateJwkThumbprint(jwk),use:'sig'}
      :{kty:'AKP',pub:jwk.pub,alg,kid:kid??await calculateJwkThumbprint(jwk),use:'sig'};
    return await slot({publicJwk,privateDer:der},alg);
  }catch{return invalid();}
}
export async function importPrivateStoreSigner(value:PrivateSlot,alg:PrivateAlgorithm) {
  const validated=await slot(value,alg);try{return await importBinaryPrivate(validated.privateDer,alg);}finally{validated.privateDer.fill(0);}
}
