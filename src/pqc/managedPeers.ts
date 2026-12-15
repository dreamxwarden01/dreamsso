import fs from 'node:fs';
import path from 'node:path';
import {createHash,createHmac,timingSafeEqual} from 'node:crypto';
import {bootstrapFingerprint,confirmBootstrapFingerprint} from './bootstrap.js';
import {canonicalJson,canonicalDigest} from './canonical.js';
import {requirePqc} from './errors.js';
import {validateTrustFloor} from './policy.js';
import {counter,digest,kid,members,validateAnchor} from './schema.js';
import {compareAndSwapStateFile,readStateFile,stateDirectory,StateFileError} from './stateFile.js';
import type {PeerPin,RuntimeTrustConfig} from './runtimeConfig.js';
import type {TrustFloor,TrustFloorStore} from './types.js';
import type {ReadinessProofRecord} from './readiness.js';
import {requireFreshVerifiedReadinessProof} from './readiness.js';

const FILE=/^scoped-peer-([a-f0-9]{64})\.json$/;
const WITNESS=/^scoped-root-([a-f0-9]{64})\.json(?:\.lock)?$/;
export interface ManagedPeer {
  pin:PeerPin; actor:string; createdAt:number; retiredBy:string|null; retiredAt:number|null; suspendedBy:string|null;
  floor:TrustFloor; signingKid:string|null; acceptance:string|null;
  staged:{kid:string;digest:string}|null;
  /** Independent of the RP's wire epoch. A rebuilt RP can start at epoch 1. */
  trustGeneration?:string;
  previousRoots?:string[];
  staticPin?:string;
  lastRootChange?:{by:string;at:number;previousFingerprint:string};
  accessGeneration?:string;
}
type Entry={generation:string;value:ManagedPeer;fileDigest:string};
const nameHash=(id:string)=>createHash('sha256').update(id).digest('hex');
const nextAccess=(row:ManagedPeer)=>counter(String(BigInt(row.accessGeneration??'0')+1n));

function checkedPin(pin:PeerPin):PeerPin{
  members(pin,['issuer','origin','anchor'],'managed_pin_invalid');
  const anchor=validateAnchor(pin.anchor);
  requirePqc(typeof pin.issuer==='string'&&/^[a-z0-9](?:[a-z0-9_-]{0,62}[a-z0-9])?$/.test(pin.issuer)
    &&pin.issuer!=='new'&&!Object.hasOwn(Object.prototype,pin.issuer)&&anchor.issuer===pin.issuer
    &&typeof pin.origin==='string'&&pin.origin.length<=261&&/^https:\/\/[a-z0-9.-]+$/.test(pin.origin)
    &&new URL(pin.origin).origin===pin.origin,'managed_pin_invalid');
  return {issuer:pin.issuer,origin:pin.origin,anchor};
}
export function validatePin(pin:PeerPin):PeerPin{
  const parsed=checkedPin(pin);
  requirePqc(parsed.anchor.epoch==='1','managed_pin_invalid');
  return parsed;
}
function actor(value:string):string {
  requirePqc(typeof value==='string'&&value.length>0&&value.length<=256&&!/[\x00-\x1f]/.test(value),'managed_actor_required');
  return value;
}
function validate(row:ManagedPeer,owner:string):ManagedPeer{
  const optional=['staticPin','trustGeneration','previousRoots','lastRootChange','accessGeneration'].filter(k=>Object.hasOwn(row,k));
  members(row,['pin','actor','createdAt','retiredBy','retiredAt','suspendedBy','floor','signingKid','acceptance','staged',...optional],'managed_row_invalid');
  const pin=checkedPin(row.pin),floor=validateTrustFloor(row.floor);
  requirePqc(floor.version===2&&floor.issuer===pin.issuer&&floor.anchorEpoch===pin.anchor.epoch&&
    floor.peers[owner]?.policy==='pq_only'&&Number.isSafeInteger(row.createdAt),'managed_floor_invalid');
  actor(row.actor);
  if(row.accessGeneration!==undefined)counter(row.accessGeneration);
  if(row.staticPin!==undefined)digest(row.staticPin);
  if(row.previousRoots!==undefined){
    const history=row.previousRoots;
    requirePqc(Array.isArray(history)&&history.length>0&&counter(row.trustGeneration)===String(history.length+1)
      &&new Set(history.map(v=>kid(v))).size===history.length&&!history.includes(pin.anchor.publicKey.kid),'managed_root_history');
    const last=row.lastRootChange;
    members(last,['at','by','previousFingerprint'],'managed_root_history');
    actor(last.by);digest(last.previousFingerprint);
    requirePqc(Number.isSafeInteger(last.at),'managed_root_history');
  }else{
    requirePqc(row.lastRootChange===undefined&&(row.trustGeneration??'1')==='1'&&(pin.anchor.epoch==='1'||row.staticPin!==undefined),'managed_root_history');
  }
  if(row.suspendedBy!==null){actor(row.suspendedBy);requirePqc(row.signingKid===null&&row.staged===null,'managed_suspension_invalid');}
  if(row.retiredBy!==null){
    actor(row.retiredBy);
    requirePqc(Number.isSafeInteger(row.retiredAt)&&row.signingKid===null&&row.staged===null,'managed_retirement_invalid');
  }else requirePqc(row.retiredAt===null,'managed_retirement_invalid');
  if(row.signingKid!==null){kid(row.signingKid);digest(row.acceptance);requirePqc(floor.revision!=='0','managed_floor_invalid');}
  if(row.staged!==null){members(row.staged,['kid','digest'],'managed_evidence_invalid');kid(row.staged.kid);digest(row.staged.digest);}
  return {...row,pin,floor};
}
export function initialFloor(pin:PeerPin,owner:string):TrustFloor {
  return validateTrustFloor({version:2,issuer:pin.issuer,anchorEpoch:pin.anchor.epoch,revision:'0',
    contentDigest:null,peers:{[owner]:{policy:'pq_only'}},revokedKids:[]});
}

/** An operator pin stays on the read-only mount. Its authenticated overlay
 * becomes authoritative on first suspension. Each approved root supersedes
 * exactly one suspended predecessor, retaining all retired root key IDs. */
export class ManagedPeers {
  readonly #directory:string;
  readonly #identity:RuntimeTrustConfig;
  readonly #mac:Buffer;
  readonly #ids=new Set<string>();
  readonly #origins=new Map<string,string>();
  readonly #roots=new Map<string,string>();
  #tail:Promise<void>=Promise.resolve();
  constructor(directory:string,config:RuntimeTrustConfig,key:Uint8Array){
    this.#directory=stateDirectory(path.join(directory,'scoped-check'));
    this.#identity=config;
    this.#mac=createHmac('sha256',key).update(canonicalJson({domain:'scoped-peer/v2',store:config.storeId,anchor:config.ownAnchor})).digest();
    this.scan();
  }
  #file(id:string){return path.join(this.#directory,'scoped-peer-'+nameHash(id)+'.json');}
  #witnessFile(id:string){return path.join(this.#directory,'scoped-root-'+nameHash(id)+'.json');}
  #signature(text:string){return createHmac('sha256',this.#mac).update(text).digest();}
  #load(file:string):Entry{
    const contents=readStateFile(file);
    try{
      const raw=contents.bytes.toString('utf8'),doc=JSON.parse(raw);
      const {generation,value,tag}=doc;
      const data=canonicalJson({generation,value});
      requirePqc(canonicalJson({generation,value,tag})===raw&&timingSafeEqual(Buffer.from(digest(tag),'hex'),this.#signature(data)),'managed_mac_invalid');
      const parsed=validate(value,this.#identity.issuer);
      requirePqc(this.#file(parsed.pin.issuer)===file,'managed_file_identity');
      this.#checkOrigin(parsed);
      this.#witness(parsed);
      return {generation:counter(generation,true),value:parsed,fileDigest:contents.digest};
    }finally{contents.bytes.fill(0);}
  }
  #checkOrigin(row:ManagedPeer){
    const source=this.#identity.peers.find(p=>p.issuer===row.pin.issuer);
    if(!source){requirePqc(row.staticPin===undefined,'managed_static_binding');return;}
    requirePqc(row.staticPin===bootstrapFingerprint(source.anchor)&&row.pin.origin===source.origin&&
      (row.previousRoots?.[0]??row.pin.anchor.publicKey.kid)===source.anchor.publicKey.kid,'managed_static_binding');
  }
  // A missing overlay must never select an original static pin after restart.
  // Write the suspended record first. A crash between the two CAS operations
  // leaves it suspended until the witness is completed before resumption.
  #witness(row:ManagedPeer){
    const {issuer,origin,anchor}=row.pin;
    const file=this.#witnessFile(issuer),sequence=row.trustGeneration??'1';
    if(!fs.lstatSync(file,{throwIfNoEntry:false})){
      if(!row.previousRoots&&!row.staticPin){
        requirePqc(!fs.lstatSync(file+'.lock',{throwIfNoEntry:false}),'managed_witness_missing');
        return;
      }
      requirePqc(row.suspendedBy!==null,'managed_witness_missing');
      return {file,expected:null};
    }
    const contents=readStateFile(file);
    try{
      const raw=contents.bytes.toString('utf8'),{generation,root,tag}=JSON.parse(raw);
      const text=canonicalJson({domain:'scoped-root/v1',issuer,origin,generation,root});
      requirePqc(canonicalJson({generation,root,tag})===raw&&
        timingSafeEqual(Buffer.from(digest(tag),'hex'),this.#signature(text)),'managed_witness_invalid');
      if(generation===sequence){
        requirePqc(root===anchor.publicKey.kid,'managed_root_rollback');
        return;
      }
      requirePqc(row.suspendedBy!==null&&BigInt(counter(generation))+1n===BigInt(sequence)
        &&row.previousRoots?.at(-1)===root,'managed_root_rollback');
      return {file,expected:contents.digest};
    }finally{contents.bytes.fill(0);}
  }
  async #commitWitness(row:ManagedPeer){
    const pending=this.#witness(row);
    if(!pending)return;
    const {issuer,origin,anchor}=row.pin,generation=row.trustGeneration??'1',root=anchor.publicKey.kid;
    const tag=this.#signature(canonicalJson({domain:'scoped-root/v1',issuer,origin,generation,root})).toString('hex');
    const bytes=Buffer.from(canonicalJson({generation,root,tag}));
    try{await compareAndSwapStateFile(pending.file,pending.expected,bytes);}
    finally{bytes.fill(0);}
  }
  scan(){
    const entries=fs.readdirSync(this.#directory);
    const names=new Set(entries.filter(name=>FILE.test(name)));
    for(const name of entries){
      const match=WITNESS.exec(name);
      if(match&&!names.has('scoped-peer-'+match[1]+'.json'))throw new StateFileError('state_unavailable');
    }
    for(const id of this.#ids){
      const found=names.delete(path.basename(this.#file(id)));
      if(!found)throw new StateFileError('state_unavailable');
    }
    for(const name of names){
      const {value}=this.#load(path.join(this.#directory,name));
      this.#unique(value);
      this.#index(value);
    }
  }
  #index(row:ManagedPeer) {
    const pin=row.pin;
    this.#ids.add(pin.issuer);
    this.#roots.set(pin.anchor.publicKey.kid,pin.issuer);
    for(const old of row.previousRoots??[])this.#roots.set(old,pin.issuer);
    if(!row.retiredBy)this.#origins.set(pin.origin,pin.issuer);
    else if(this.#origins.get(pin.origin)===pin.issuer)this.#origins.delete(pin.origin);
  }
  #unique(row:ManagedPeer){
    const {pin,retiredBy}=row;
    this.#checkOrigin(row);
    const roots=[pin.anchor.publicKey.kid,...row.previousRoots??[]];
    requirePqc(pin.issuer!==this.#identity.issuer&&!this.#ids.has(pin.issuer)
      && !roots.includes(this.#identity.ownAnchor.publicKey.kid)&&roots.every(k=>!this.#roots.has(k))
      &&this.#identity.peers.every(other=>other.issuer===pin.issuer||
        (!roots.includes(other.anchor.publicKey.kid)&&(retiredBy!==null||other.origin!==pin.origin)))
      &&(retiredBy!==null||!this.#origins.has(pin.origin)),'managed_reserved_identity');
  }
  ids(){return Array.from(this.#ids);}
  has(id:string){return this.#ids.has(id);}
  read(id:string){requirePqc(this.has(id),'managed_unknown_peer');return this.#load(this.#file(id));}
  active(id:string){const record=this.read(id);requirePqc(!record.value.retiredBy,'managed_retired');return record;}
  async #store(row:ManagedPeer,previous:Entry|null){
    const generation=previous?counter(String(BigInt(previous.generation)+1n)):'0';
    const value=validate(row,this.#identity.issuer),file=this.#file(value.pin.issuer);
    this.#checkOrigin(value);
    const tag=this.#signature(canonicalJson({generation,value})).toString('hex');
    const bytes=Buffer.from(canonicalJson({generation,value,tag}));
    try{await compareAndSwapStateFile(file,previous?.fileDigest??null,bytes);}
    finally{bytes.fill(0);}
    const stored=this.#load(file);
    this.#index(stored.value);
    await this.#commitWitness(stored.value);
    return stored;
  }
  async #serial<T>(work:()=>Promise<T>):Promise<T>{
    const task=this.#tail.then(work,work);
    this.#tail=task.then(()=>{},()=>{});
    return task;
  }
  async approve(input:PeerPin,approvedBy:string,assertCurrent:()=>Promise<void>){
    const pin=validatePin(input);
    return this.#serial(async()=>{
      this.scan();
      if(this.has(pin.issuer)){
        const existing=this.active(pin.issuer);
        requirePqc(canonicalDigest(existing.value.pin)===canonicalDigest(pin),'managed_root_change');
        return existing;
      }
      const row:ManagedPeer={pin,actor:actor(approvedBy),createdAt:Date.now(),suspendedBy:null,retiredBy:null,retiredAt:null,floor:initialFloor(pin,this.#identity.issuer),
        signingKid:null,acceptance:null,staged:null};
      this.#unique(row);
      await assertCurrent();
      return this.#store(row,null);
    });
  }
  checkStatic(id:string,existingFloor:TrustFloor){
    const source=this.#identity.peers.find(pin=>pin.issuer===id);
    const floor=validateTrustFloor(existingFloor);
    requirePqc(source&&!this.has(id)&&floor.version===2&&floor.issuer===id&&
      floor.anchorEpoch===source.anchor.epoch&&floor.peers[this.#identity.issuer]?.policy==='pq_only','managed_static_binding');
    return checkedPin(source);
  }
  async suspendStatic(id:string,by:string,existingFloor:TrustFloor){
    const floor=validateTrustFloor(existingFloor);
    return this.#serial(async()=>{
      this.scan();
      const pin=this.checkStatic(id,floor);
      const row:ManagedPeer={pin,staticPin:bootstrapFingerprint(pin.anchor),trustGeneration:'1',
        actor:actor(by),createdAt:Date.now(),suspendedBy:by,retiredBy:null,retiredAt:null,floor,
        signingKid:null,acceptance:null,staged:null,accessGeneration:'1'};
      this.#unique(row);
      return this.#store(row,null);
    });
  }
  // Run before spending a URL approval or committing session cutoffs. Repeat
  // under the registry writer immediately before installing the replacement.
  checkReplacement(input:PeerPin,expectedFingerprint:string){
    this.scan();
    const pin=checkedPin(input);
    const current=this.has(pin.issuer)?this.active(pin.issuer).value:undefined;
    const original=current?.pin??this.#identity.peers.find(p=>p.issuer===pin.issuer);
    requirePqc(original&&original.origin===pin.origin&&confirmBootstrapFingerprint(original.anchor,expectedFingerprint),'managed_root_change');
    if(current)requirePqc(current.suspendedBy&&current.signingKid===null&&current.staged===null,'managed_suspend_required');
    requirePqc(pin.anchor.epoch==='1'||BigInt(pin.anchor.epoch)===BigInt(original.anchor.epoch)+1n,'managed_root_epoch');
    const root=pin.anchor.publicKey.kid;
    requirePqc(!this.#roots.has(root)&&this.#identity.ownAnchor.publicKey.kid!==root&&
      this.#identity.peers.every(peer=>peer.anchor.publicKey.kid!==root),'managed_reserved_identity');
    return pin;
  }
  async replaceRoot(input:PeerPin,expectedFingerprint:string,by:string,assertCurrent:()=>Promise<void>){
    const proposed=checkedPin(input);
    return this.#serial(async()=>{
      const pin=this.checkReplacement(proposed,expectedFingerprint);
      const old=this.active(pin.issuer),row=old.value;
      await this.#commitWitness(row);
      await assertCurrent();
      return this.#store({...row,pin,trustGeneration:String(BigInt(row.trustGeneration??'1')+1n),
        previousRoots:[...row.previousRoots??[],row.pin.anchor.publicKey.kid],
        lastRootChange:{by:actor(by),at:Date.now(),previousFingerprint:expectedFingerprint},
        // Revisions belong to one directory. Business-key revocations still
        // apply if the rebuilt RP publishes a previously rejected key.
        floor:{...initialFloor(pin,this.#identity.issuer),revokedKids:row.floor.revokedKids},
        accessGeneration:nextAccess(row),acceptance:null},old);
    });
  }
  boundFloors(pin:PeerPin):TrustFloorStore{
    const id=pin.issuer,root=pin.anchor.publicKey.kid;
    const active=this.active(id).value;
    requirePqc(!active.suspendedBy&&canonicalDigest(active.pin)===canonicalDigest(pin),'managed_root_change');
    const access=active.accessGeneration??'0';
    const read=(issuer:string)=>{
      const entry=this.active(issuer);
      requirePqc(issuer===id&&!entry.value.suspendedBy&&entry.value.pin.anchor.publicKey.kid===root&&
        (entry.value.accessGeneration??'0')===access,'managed_access_changed');
      return entry;
    };
    return {
      read:async issuer=>{const {generation,value}=read(issuer);return {generation,floor:value.floor};},
      compareAndSwap:async(issuer,generation,next)=>{
        read(issuer);
        return this.advanceFloor(issuer,generation,next,root,access);
      }
    };
  }
  async advanceFloor(id:string,generation:string,next:TrustFloor,expectedRootKid?:string,expectedAccessGeneration?:string){
    const floor=validateTrustFloor(next);
    return this.#serial(async()=>{
      const record=this.active(id);
      if(record.generation!==generation)return false;
      this.#checkAccess(record.value,expectedRootKid,expectedAccessGeneration);
      requirePqc(BigInt(floor.revision)>=BigInt(record.value.floor.revision)&&
        (floor.revision!==record.value.floor.revision||floor.contentDigest===record.value.floor.contentDigest)&&
        record.value.floor.revokedKids.every(k=>floor.revokedKids.includes(k)),'managed_rollback');
      await this.#store({...record.value,floor},record);return true;
    });
  }
  #checkAccess(row:ManagedPeer,expectedRootKid?:string,expectedAccessGeneration?:string){
    requirePqc(!row.suspendedBy,'managed_suspended');
    if(expectedRootKid!==undefined||row.previousRoots)
      requirePqc(expectedRootKid===row.pin.anchor.publicKey.kid,'managed_root_change');
    if(expectedAccessGeneration!==undefined)
      requirePqc(expectedAccessGeneration===(row.accessGeneration??'0'),'managed_access_changed');
  }
  async record(id:string,proof:ReadinessProofRecord,change:'enroll'|'staged'|'active'|'switch',check:()=>void,authorize?:()=>Promise<void>,expectedRootKid?:string,expectedAccessGeneration?:string){
    return this.#serial(async()=>{
      if(authorize)await authorize();
      const old=this.active(id),row=old.value,b=proof.binding;
      this.#checkAccess(row,expectedRootKid,expectedAccessGeneration);
      requirePqc(!row.accessGeneration||expectedAccessGeneration!==undefined,'managed_access_changed');
      requireFreshVerifiedReadinessProof(proof);check();
      requirePqc(proof.version===2&&b.issuer===this.#identity.issuer&&b.peer===id&&
        b.phase===(change==='staged'?'staged':'active')&&proof.responderAnchorEpoch===row.pin.anchor.epoch&&
        row.floor.revision===b.responderRevision&&row.floor.contentDigest===b.responderDigest,'managed_proof_invalid');
      const hash=canonicalDigest(proof);
      if(change==='staged'){
        requirePqc(row.signingKid!==null,'managed_not_ready');
        row.staged={kid:b.kid,digest:hash};
      }else{
        if(change==='switch')requirePqc(row.signingKid!==null&&row.signingKid!==b.kid,'managed_not_ready');
        else requirePqc(change!=='active'?row.signingKid===null:row.staged?.kid===b.kid,'managed_missing_stage');
        row.acceptance=canonicalDigest({staged:row.staged?.digest??null,active:hash});
        row.signingKid=b.kid;row.staged=null;
      }
      return this.#store(row,old);
    });
  }
  async expire(id:string,expectedKid:string){
    kid(expectedKid);
    return this.#serial(async()=>{
      const previous=this.active(id);
      if(previous.value.signingKid!==expectedKid)return false;
      await this.#store({...previous.value,signingKid:null,staged:null,accessGeneration:nextAccess(previous.value)},previous);
      return true;
    });
  }
  async hold(id:string,by:string|null){
    return this.#serial(async()=>{
      const previous=this.active(id);
      if(previous.value.signingKid===null&&(by===null||previous.value.suspendedBy))return;
      await this.#store({...previous.value,suspendedBy:by===null?null:actor(by),signingKid:null,staged:null,accessGeneration:nextAccess(previous.value)},previous);
    });
  }
  async resume(id:string,assertCurrent:()=>Promise<void>){
    return this.#serial(async()=>{
      const previous=this.active(id);
      await assertCurrent();
      // Restoring registration never restores an old issuance decision.
      if(previous.value.suspendedBy||previous.value.signingKid){
        await this.#commitWitness(previous.value);
        await this.#store({...previous.value,suspendedBy:null,signingKid:null,staged:null,accessGeneration:nextAccess(previous.value)},previous);
      }
    });
  }
  async retire(id:string,by:string){
    return this.#serial(async()=>{
      const previous=this.read(id);
      if(previous.value.retiredBy)return;
      await this.#store({...previous.value,retiredBy:actor(by),retiredAt:Date.now(),signingKid:null,staged:null,accessGeneration:nextAccess(previous.value)},previous);
    });
  }
  async close(){await this.#tail;this.#mac.fill(0);}
}
