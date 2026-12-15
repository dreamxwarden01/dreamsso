/** Offline RP maintenance command. It does not initialize the web application,
 * import its environment file, contact SSO, or write either identity. */
import {createHash} from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import {pathToFileURL} from 'node:url';
import {calculateJwkThumbprint} from 'jose';
import {confirmBootstrapFingerprint} from '../pqc/bootstrap.js';
import {canonicalDigest,canonicalJson} from '../pqc/canonical.js';
import {requirePqc} from '../pqc/errors.js';
import {existingOperatorKek,readOperatorFile} from '../pqc/operatorApplication.js';
import {readOperatorInput} from '../pqc/operatorMain.js';
import {clearPrivateStore,decodePrivateStore,importSlotSigner,type PrivateSealing} from '../pqc/privateStore.js';
import {loadRuntimeTrustConfig,type RuntimeTrustConfig} from '../pqc/runtimeConfig.js';
import {signTransition} from '../pqc/rootTransition.js';
import {digest,members,record,validateDirectorySnapshot} from '../pqc/schema.js';
import {readStateFile,stateDirectory} from '../pqc/stateFile.js';

const issue='operator_transition_invalid';
type Side='OLD'|'NEW';
type Pair={dir:string;file:string;pins:RuntimeTrustConfig;kek?:string};
function plan(text:string){
  const value:unknown=JSON.parse(text);
  members(value,['version','origin','oldFingerprint','newFingerprint'],issue);
  requirePqc(value.version===1&&typeof value.origin==='string'&&value.origin.length<=261&&
    /^https:\/\/[a-z0-9.-]+$/.test(value.origin)&&new URL(value.origin).origin===value.origin,issue);
  return {origin:value.origin,oldFingerprint:digest(value.oldFingerprint),newFingerprint:digest(value.newFingerprint)};
}
function pair(env:NodeJS.ProcessEnv,side:Side,fingerprint:string):Pair{
  const file=env['PQC_'+side+'_TRUST_FILE'],dir=env['PQC_'+side+'_STATE_DIRECTORY'],kek=env['PQC_'+side+'_KEK_FILE'];
  requirePqc(file&&dir&&path.isAbsolute(dir)&&path.resolve(dir)===dir&&stateDirectory(path.join(dir,'purpose.bin'))===dir,issue);
  const pins=loadRuntimeTrustConfig(file);
  requirePqc(/^[a-z0-9](?:[a-z0-9_-]{0,62}[a-z0-9])?$/.test(pins.issuer)&&pins.peers.length===1&&
    pins.peers[0]!.origin===pins.peers[0]!.issuer&&confirmBootstrapFingerprint(pins.ownAnchor,fingerprint),issue);
  return {file,dir,pins,kek};
}

function encodedKey(value:unknown):value is string{
  if(typeof value!=='string'||!/^[A-Za-z0-9_-]{43}$/.test(value))return false;
  const bytes=Buffer.from(value,'base64url');
  try{return bytes.toString('base64url')===value&&bytes.some(byte=>byte!==0);}
  finally{bytes.fill(0);}
}
// Accept only the two published DreamProxy bundle layouts or a standalone
// 32-byte hex KEK from the RP's secret manager. Never parse a general .env.
async function sealing(pair:Pair,origin:string):Promise<PrivateSealing>{
  const {pins,kek}=pair;
  if(pins.privateSealing==='os-protected'){
    requirePqc(kek===undefined,issue);
    return {mode:'os-protected'};
  }
  requirePqc(kek&&path.isAbsolute(kek)&&fs.realpathSync(kek)===kek,issue);
  const mode=fs.lstatSync(kek).mode&0o777;
  requirePqc(mode===0o400||mode===0o600,issue);
  const bytes=readOperatorFile(kek,8192);
  try{
    const text=new TextDecoder('utf8',{fatal:true}).decode(bytes).trim();
    if(!text.startsWith('{'))return {mode:'aes-256-gcm',key:existingOperatorKek(text)};
    const bundle:unknown=JSON.parse(text);
    requirePqc(record(bundle)&&encodedKey(bundle.encryptionKey)&&encodedKey(bundle.csrfKey)&&bundle.encryptionKey!==bundle.csrfKey,issue);
    if(bundle.version===2){
      members(bundle,['version','clientId','issuer','publicOrigin','keyId','encryptionKey','csrfKey'],issue);
      const id=createHash('sha256').update(JSON.stringify(['dreamproxy-pq-install-v2',pins.issuer,pins.peers[0]!.issuer,
        origin,bundle.encryptionKey,bundle.csrfKey])).digest('base64url');
      requirePqc(bundle.clientId===pins.issuer&&bundle.issuer===pins.peers[0]!.issuer&&bundle.publicOrigin===origin&&bundle.keyId===id,issue);
    }else{
      members(bundle,['version','keyId','signingKey','encryptionKey','csrfKey'],issue);
      const jwk=bundle.signingKey;
      requirePqc(bundle.version===1&&record(jwk)&&jwk.kty==='OKP'&&jwk.crv==='Ed25519'&&
        encodedKey(jwk.x)&&encodedKey(jwk.d)&&bundle.keyId===await calculateJwkThumbprint({kty:'OKP',crv:'Ed25519',x:jwk.x}),issue);
    }
    return {mode:'aes-256-gcm',key:Buffer.from(bundle.encryptionKey,'base64url')};
  }finally{bytes.fill(0);}
}

function readBoundFile(dir:string,name:string){
  const {bytes}=readStateFile(path.join(dir,name));
  try{
    const text=new TextDecoder('utf8',{fatal:true}).decode(bytes),value:unknown=JSON.parse(text);
    requirePqc(record(value)&&canonicalJson(value)===text,issue);
    return value;
  }finally{bytes.fill(0);}
}
function installation({dir,pins}:Pair,origin:string){
  const intent=readBoundFile(dir,'provision-intent.json'),done=readBoundFile(dir,'provision-complete.json');
  members(intent,['version','request','requestDigest','ownerNonce'],issue);
  members(done,['version','operationId','requestDigest','pinConfigDigest','artifacts'],issue);
  const req=intent.request,peer=pins.peers[0]!;
  requirePqc(intent.version===1&&done.version===1&&record(req)&&req.version===1&&req.issuer===pins.issuer&&
    req.storeId===pins.storeId&&req.origin===origin&&req.sealingMode===pins.privateSealing&&req.operationId===done.operationId&&
    canonicalDigest(req)===intent.requestDigest&&intent.requestDigest===done.requestDigest&&done.pinConfigDigest===canonicalDigest(pins)&&
    canonicalDigest(req.peers)===canonicalDigest([{issuer:peer.issuer,origin:peer.origin}]),issue);
  return canonicalDigest({intent,done});
}
async function loadSigner(pair:Pair,origin:string){
  const {pins,dir}=pair,binding=installation(pair,origin);
  const protection=await sealing(pair,origin);
  try{
    const file=path.join(dir,'purpose.bin'),record=readStateFile(file);
    try{
      const store=await decodePrivateStore(record.bytes,{issuer:pins.issuer,storeId:pins.storeId,sealing:protection});
      try{
        const roots=store.slots.filter(slot=>slot.role==='directory');
        const view=validateDirectorySnapshot(store.state.snapshot);
        requirePqc(roots.length===1&&canonicalDigest(roots[0]!.publicJwk)===canonicalDigest(pins.ownAnchor.publicKey)&&
          view.issuer===pins.issuer&&view.anchorEpoch===pins.ownAnchor.epoch&&view.peers[pins.peers[0]!.issuer]?.policy==='pq_only',issue);
        const key=await importSlotSigner(roots[0]!);
        return {key,check(){
          const after=readStateFile(file);
          try{
            requirePqc(after.digest===record.digest&&installation(pair,origin)===binding&&
              canonicalDigest(loadRuntimeTrustConfig(pair.file))===canonicalDigest(pins),issue);
          }finally{after.bytes.fill(0);}
        }};
      }finally{clearPrivateStore(store);}
    }finally{record.bytes.fill(0);}
  }finally{if(protection.mode==='aes-256-gcm')protection.key.fill(0);}
}

export async function buildRootTransition(text:string,env:NodeJS.ProcessEnv){
  const {origin,oldFingerprint,newFingerprint}=plan(text);
  const a=pair(env,'OLD',oldFingerprint),b=pair(env,'NEW',newFingerprint);
  const old=a.pins,next=b.pins,audience=old.peers[0]!.issuer;
  requirePqc(a.dir!==b.dir&&old.issuer===next.issuer&&old.storeId!==next.storeId&&origin!==audience&&
    old.ownAnchor.publicKey.kid!==next.ownAnchor.publicKey.kid&&canonicalDigest(old.peers)===canonicalDigest(next.peers),issue);
  const previous=await loadSigner(a,origin),replacement=await loadSigner(b,origin);
  const proof=await signTransition(old.ownAnchor,next.ownAnchor,origin,audience,previous.key,replacement.key);
  previous.check();replacement.check();
  return proof;
}

if(process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href){
  try{
    requirePqc(process.argv.length===2,issue);
    const proof=await buildRootTransition(await readOperatorInput(),process.env);
    process.stdout.write(canonicalJson(proof)+'\n');
  }catch{
    process.stderr.write('Root transition refused. Check both offline RP identities, fingerprints and file permissions.\n');
    process.exitCode=1;
  }
}
