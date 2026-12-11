import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import {calculateJwkThumbprint} from 'jose';
import {ClientKeyStateError,CLIENT_KEY_PROPAGATION_MS,CLIENT_KEY_RETENTION_MS,type ClientKeyStatus,
  readClientKeyBytes,publishClientKeyBytes,checkClientKeyDirectory,cleanClientKeyOrphans,isSingleClientKeyMount,runClientKeyWorker,inspectClientKeyState,clientKeyTemporaryPrefix} from './client-key-state.js';
import {PRIVATE_STORE_MAX_BYTES,PRIVATE_STORE_MAX_RETIRED,decodePrivateStore,encodePrivateStore,clearPrivateStore,
  privateSlotFromPkcs8,importPrivateStoreSigner,type PrivateStoreState,type PrivateAlgorithm,type PrivateRing} from './client-private-codec.js';

const unavailable=():never=>{throw new ClientKeyStateError('client_key_storage_unavailable');};
function directory(file:string,write=false):void {
  const parent=checkClientKeyDirectory(file,write),st=fs.lstatSync(parent);
  if(st.mode&0o077||process.getuid&&st.uid!==process.getuid())return unavailable();
  if(isSingleClientKeyMount(file))return unavailable();
}
async function verifyLegacyBinding(file:string,state:PrivateStoreState,expectedLegacyFile:string,initial=false) {
  const binding=state.legacyBinding,oldParent=path.dirname(binding.path),newParent=path.dirname(file);
  const contains=(parent:string,child:string)=>{const relative=path.relative(parent,child);return relative===''||!relative.startsWith('..'+path.sep)&&relative!=='..'&&!path.isAbsolute(relative);};
  if(typeof expectedLegacyFile!=='string'||!path.isAbsolute(expectedLegacyFile)||path.normalize(expectedLegacyFile)!==expectedLegacyFile
    ||contains(oldParent,newParent)||contains(newParent,oldParent)||binding.path!==expectedLegacyFile)return unavailable();
  const snapshot=inspectClientKeyState(expectedLegacyFile),reference=snapshot.current;
  if(snapshot.pending)throw new ClientKeyStateError('client_key_legacy_rotation_pending');
  if(reference.kid!==binding.kid||await calculateJwkThumbprint(reference)!==binding.thumbprint)return unavailable();
  if(initial){const current=state.rings.EdDSA?.current.publicJwk;
    if(!snapshot.retirementTimesStable||snapshot.retired.some(entry=>Date.parse(entry.retired_at)>snapshot.observedAt))
      throw new ClientKeyStateError('client_key_legacy_overlap_unstable');
    if(!current||current.kid!==binding.kid||await calculateJwkThumbprint(current)!==binding.thumbprint)return unavailable();
  }
  return snapshot;
}
async function read(file:string,expectedLegacyFile:string) {
  directory(file);const record=readClientKeyBytes(file,PRIVATE_STORE_MAX_BYTES);
  let state:PrivateStoreState|undefined;
  try{state=await decodePrivateStore(record.bytes);await verifyLegacyBinding(file,state,expectedLegacyFile);return{state,witness:record.witness};}
  catch(error){if(state)clearPrivateStore(state);throw error;}finally{record.bytes.fill(0);}
}
function requiredRing(state:PrivateStoreState,algorithm:PrivateAlgorithm):PrivateRing {
  const ring=state.rings[algorithm];if(!ring)throw new ClientKeyStateError('client_key_state_invalid');return ring;
}
function status(ring:PrivateRing):ClientKeyStatus {
  return{kid:ring.current.publicJwk.kid,rotated_at:ring.rotated_at,state:ring.pending?'pending':'active',rotation:ring.pending?{
    id:ring.pending.id,kid:ring.pending.key.publicJwk.kid,published_at:ring.pending.published_at,activate_after:ring.pending.activate_after}:null};
}
async function checked<T>(work:()=>Promise<T>):Promise<T> {
  try{return await work();}catch(error){if(error instanceof ClientKeyStateError)throw error;return unavailable();}
}
function assertInitialInput(state:PrivateStoreState):void {
  if(state.generation!=='0'||!state.rings.EdDSA)throw new ClientKeyStateError('client_key_state_invalid');
  for(const ring of Object.values(state.rings))if(ring.pending!==null||ring.retired.length||ring.rotated_at!==null)
    throw new ClientKeyStateError('client_key_state_invalid');
}
function initialExisting(state:PrivateStoreState):void {
  if(state.generation!=='0'||!state.rings.EdDSA)throw new ClientKeyStateError('client_key_provision_conflict');
  for(const [algorithm,ring] of Object.entries(state.rings))if(ring.pending!==null||ring.rotated_at!==null||algorithm!=='EdDSA'&&ring.retired.length)
    throw new ClientKeyStateError('client_key_provision_conflict');
}
function syncPublication(file:string):void {
  const fd=fs.openSync(file,fs.constants.O_RDONLY|fs.constants.O_NOFOLLOW);try{fs.fsyncSync(fd);}finally{fs.closeSync(fd);}
  const dir=fs.openSync(path.dirname(file),fs.constants.O_RDONLY|fs.constants.O_DIRECTORY|fs.constants.O_NOFOLLOW);try{fs.fsyncSync(dir);}finally{fs.closeSync(dir);}
}
function recoverCreationLink(file:string,witness:fs.Stats):void {
  const parent=path.dirname(file),prefix=clientKeyTemporaryPrefix(file),uuid=/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
  const candidates=[];
  for(const name of fs.readdirSync(parent)){
    if(!name.startsWith(prefix)||!name.endsWith('.tmp')||!uuid.test(name.slice(prefix.length,-4)))continue;
    const candidate=path.join(parent,name),info=fs.lstatSync(candidate);
    if(info.isFile()&&!info.isSymbolicLink()&&info.dev===witness.dev&&info.ino===witness.ino&&info.nlink===2
      &&info.size===witness.size&&info.mtimeMs===witness.mtimeMs&&(info.mode&0o777)===0o600&&info.uid===process.getuid?.())candidates.push(candidate);
  }
  const current=fs.lstatSync(file);
  if(candidates.length!==1||!current.isFile()||current.dev!==witness.dev||current.ino!==witness.ino||current.nlink!==2
    ||current.size!==witness.size||current.mtimeMs!==witness.mtimeMs)throw new ClientKeyStateError('client_key_provision_conflict');
  fs.unlinkSync(candidates[0]);syncPublication(file);
}
function cleanMatchingInitialOrphans(file:string,expected:Buffer):void {
  const parent=path.dirname(file),prefix=clientKeyTemporaryPrefix(file),uuid=/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
  let changed=false;
  for(const name of fs.readdirSync(parent)){
    if(!name.startsWith(prefix)||!name.endsWith('.tmp')||!uuid.test(name.slice(prefix.length,-4)))continue;
    const candidate=path.join(parent,name),first=fs.lstatSync(candidate);
    if(!first.isFile()||first.isSymbolicLink()||first.nlink!==1||first.size!==expected.length||(first.mode&0o777)!==0o600||first.uid!==process.getuid?.())continue;
    let read:ReturnType<typeof readClientKeyBytes>|undefined;
    try{
      read=readClientKeyBytes(candidate,PRIVATE_STORE_MAX_BYTES);if(!read.bytes.equals(expected))continue;
      const current=fs.lstatSync(candidate);
      if(!current.isFile()||current.dev!==read.witness.dev||current.ino!==read.witness.ino||current.nlink!==1
        ||current.size!==read.witness.size||current.mtimeMs!==read.witness.mtimeMs||(current.mode&0o777)!==0o600||current.uid!==process.getuid?.())continue;
      fs.unlinkSync(candidate);changed=true;
    }catch{/* Preserve anything whose ownership or contents cannot be confirmed. */}
    finally{read?.bytes.fill(0);}
  }
  if(changed)syncPublication(file);
}
/** Internal operation: the caller must own the persistent OS flock. Input is the
 * canonical caller-provided initial container, never a supplied history import. */
export async function applyClientPrivateProvisionLocked(file:string,expectedLegacyFile:string,inputBytes:Buffer):Promise<void> {
  return checked(async()=>{
    directory(file,true);const input=await decodePrivateStore(inputBytes);let existing:PrivateStoreState|undefined,record:{bytes:Buffer;witness:fs.Stats}|undefined;
    try{
      assertInitialInput(input);const reference=await verifyLegacyBinding(file,input,expectedLegacyFile,true);
      let witness:fs.Stats|undefined;try{witness=fs.lstatSync(file);}catch(error){if((error as NodeJS.ErrnoException).code!=='ENOENT')throw error;}
      if(witness){
        if(witness.nlink!==1&&witness.nlink!==2)throw new ClientKeyStateError('client_key_provision_conflict');
        record=readClientKeyBytes(file,PRIVATE_STORE_MAX_BYTES,witness.nlink);existing=await decodePrivateStore(record.bytes);
        initialExisting(existing);await verifyLegacyBinding(file,existing,expectedLegacyFile,true);
        // Retry keeps the exact stable history already derived by the first
        // publication, including entries that expired while its reply was lost.
        const allowed=new Map(reference.retired.map(entry=>[entry.key.kid,JSON.stringify(entry)]));
        for(const entry of existing.rings.EdDSA!.retired)if(allowed.get(entry.key.kid)!==JSON.stringify(entry))
          throw new ClientKeyStateError('client_key_provision_conflict');
        input.rings.EdDSA!.retired=existing.rings.EdDSA!.retired;
      }else input.rings.EdDSA!.retired=reference.retired.filter(entry=>Date.parse(entry.retired_at)+CLIENT_KEY_RETENTION_MS>reference.observedAt);
      const bytes=await encodePrivateStore(input);
      try{
        if(record){
          if(!bytes.equals(record.bytes))throw new ClientKeyStateError('client_key_provision_conflict');
          if(record.witness.nlink===2)recoverCreationLink(file,record.witness);else syncPublication(file);
        }else publishClientKeyBytes(file,bytes,null,PRIVATE_STORE_MAX_BYTES);
        cleanMatchingInitialOrphans(file,bytes);
      }finally{bytes.fill(0);}
    }finally{clearPrivateStore(input);if(existing)clearPrivateStore(existing);record?.bytes.fill(0);}
  });
}
/** Explicit operator provisioning only, serialized by flock. An identical retry
 * may confirm its already-published bytes; different/existing active state is
 * never overwritten. No startup, setup or HTTP route invokes this operation. */
export async function provisionClientPrivateStore(file:string,state:PrivateStoreState,expectedLegacyFile:string):Promise<void> {
  return checked(async()=>{
    directory(file,true);const bytes=await encodePrivateStore(state);let copy:PrivateStoreState|undefined;
    try{
      copy=await decodePrivateStore(bytes);
      assertInitialInput(copy);const reference=await verifyLegacyBinding(file,copy,expectedLegacyFile,true);
      await runClientKeyWorker(file,'provision','private',()=>false,expectedLegacyFile,bytes);
    }finally{if(copy)clearPrivateStore(copy);bytes.fill(0);}
  });
}
export async function getPrivateClientPublicJwks(file:string,expectedLegacyFile:string,algorithm:PrivateAlgorithm='EdDSA',now=Date.now) {
  return checked(async()=>{const record=await read(file,expectedLegacyFile);
    try{const ring=requiredRing(record.state,algorithm),at=now();return{keys:[ring.current.publicJwk,
      ...(ring.pending?[ring.pending.key.publicJwk]:[]),...ring.retired.filter(r=>Date.parse(r.retired_at)+CLIENT_KEY_RETENTION_MS>at).map(r=>r.key)]};}
    finally{clearPrivateStore(record.state);}
  });
}
const signingCooldown=new Map<string,number>();
async function mutate(file:string,operation:'schedule'|'reconcile',expectedLegacyFile:string) {
  await runClientKeyWorker(file,operation,'private',async()=>{const record=await read(file,expectedLegacyFile);
    try{return!!requiredRing(record.state,'EdDSA').pending;}finally{clearPrivateStore(record.state);}
  },expectedLegacyFile);
}
/** This first operational profile stays EdDSA. An optional ML-DSA ring may be
 * validated/stored for preparation; existing endpoints cannot rotate/activate it. */
export async function applyClientPrivateOperationLocked(file:string,operation:'schedule'|'reconcile',expectedLegacyFile:string,now=Date.now,
  afterPublish?:(phase:'stage'|'arm'|'activate')=>void):Promise<ClientKeyStatus> {
  return checked(async()=>{
    directory(file,true);let record=await read(file,expectedLegacyFile),state=record.state;
    try{
      let ring=requiredRing(state,'EdDSA');cleanClientKeyOrphans(file,PRIVATE_STORE_MAX_BYTES);
      const save=async(phase:'stage'|'arm'|'activate')=>{
        if(BigInt(state.generation)>=9223372036854775807n)throw new ClientKeyStateError('client_key_state_invalid');
        state.generation=(BigInt(state.generation)+1n).toString();const bytes=await encodePrivateStore(state);
        try{publishClientKeyBytes(file,bytes,record.witness,PRIVATE_STORE_MAX_BYTES);}finally{bytes.fill(0);}
        afterPublish?.(phase);const next=await read(file,expectedLegacyFile);clearPrivateStore(state);record=next;state=next.state;ring=requiredRing(state,'EdDSA');
      };
      if(operation==='schedule'&&!ring.pending){
        const at=now();ring.retired=ring.retired.filter(r=>Date.parse(r.retired_at)+CLIENT_KEY_RETENTION_MS>at);
        if(ring.retired.length>=PRIVATE_STORE_MAX_RETIRED)throw new ClientKeyStateError('client_key_rotation_unavailable');
        const der=crypto.generateKeyPairSync('ed25519').privateKey.export({format:'der',type:'pkcs8'});
        try{ring.pending={id:crypto.randomUUID(),key:await privateSlotFromPkcs8(der,'EdDSA'),created_at:new Date(at).toISOString(),published_at:null,activate_after:null};}
        finally{der.fill(0);}
        await save('stage');
      }
      if(ring.pending&&!ring.pending.published_at){
        const at=Math.max(now(),Date.parse(ring.pending.created_at));ring.pending.published_at=new Date(at).toISOString();
        ring.pending.activate_after=new Date(at+CLIENT_KEY_PROPAGATION_MS).toISOString();await save('arm');
      }
      if(ring.pending?.activate_after&&now()>=Date.parse(ring.pending.activate_after)){
        const at=now();ring.retired=ring.retired.filter(r=>Date.parse(r.retired_at)+CLIENT_KEY_RETENTION_MS>at);
        ring.retired.push({key:ring.current.publicJwk,retired_at:new Date(at).toISOString()});ring.current.privateDer.fill(0);
        ring.current=ring.pending.key;ring.pending=null;ring.rotated_at=new Date(at).toISOString();await save('activate');
      }
      return status(ring);
    }finally{clearPrivateStore(state);}
  });
}
export async function selectPrivateClientSigningKey(file:string,expectedLegacyFile:string) {
  return checked(async()=>{const record=await read(file,expectedLegacyFile);
    try{
      const ring=requiredRing(record.state,'EdDSA');
      if(ring.pending&&(!ring.pending.activate_after||Date.now()>=Date.parse(ring.pending.activate_after))
        &&(signingCooldown.get(file)??0)<=performance.now())void mutate(file,'reconcile',expectedLegacyFile)
        .then(()=>signingCooldown.delete(file),()=>signingCooldown.set(file,performance.now()+10000));
      return{kid:ring.current.publicJwk.kid,key:await importPrivateStoreSigner(ring.current,'EdDSA')};
    }finally{clearPrivateStore(record.state);}
  });
}
export async function getPrivateClientKeyStatus(file:string,expectedLegacyFile:string):Promise<ClientKeyStatus> {
  return checked(async()=>{
    if(process.platform==='linux')await mutate(file,'reconcile',expectedLegacyFile);
    const record=await read(file,expectedLegacyFile);try{return status(requiredRing(record.state,'EdDSA'));}finally{clearPrivateStore(record.state);}
  });
}
export async function schedulePrivateClientKeyRotation(file:string,expectedLegacyFile:string):Promise<ClientKeyStatus> {
  return checked(async()=>{await mutate(file,'schedule',expectedLegacyFile);const record=await read(file,expectedLegacyFile);
    try{return status(requiredRing(record.state,'EdDSA'));}finally{clearPrivateStore(record.state);}
  });
}


/** The unified PQ purpose store must be the sole ML signing authority. This
 * check reads the existing legacy store and never migrates or generates keys. */
export async function assertPrivateClientLegacyOnly(file:string,expectedLegacyFile:string):Promise<void> {
 return checked(async()=>{const record=await read(file,expectedLegacyFile);
  try{if(Object.keys(record.state.rings).some(algorithm=>algorithm!=='EdDSA'))throw new ClientKeyStateError('client_key_state_invalid');}
  finally{clearPrivateStore(record.state);}
 });
}
