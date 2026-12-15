import {randomUUID} from 'node:crypto';
import {PqcValidationError,requirePqc} from './errors.js';
import {DirectoryUnavailable} from './client.js';
import {generatePrivateSlot} from './privateStore.js';
import {operationId} from './preparedRotation.js';
import {memberState,rolloutExpired,rolloutReplayed,type LocalPublisher} from './localPublisher.js';
import type {RotationStatus} from './rotationDriver.js';
import type {ManagedPeer,ManagedPeers} from './managedPeers.js';
import type {ClockGuard,SignaturePurpose} from './types.js';
import type {ReadinessProofRecord} from './readiness.js';
import {directoryDigest} from './schema.js';
import {viewFor} from './scopedChallenge.js';
import {isStateIoFault} from './stateFile.js';

type View=Awaited<ReturnType<LocalPublisher['inspectLocal']>>;
type EntryState='current'|'waiting'|'paused'|'inactive';
type Attempt={lastAttemptWallMs:number; nextAttemptWallMs:number; attempt:number;due:number};
type Ports={
  publisher:LocalPublisher; managed:ManagedPeers; clock:ClockGuard;
  purposes:readonly SignaturePurpose[];
  open:()=>void; prove:(id:string)=>Promise<ReadinessProofRecord>;
  check:(proof:ReadinessProofRecord)=>void;
  forget:(id:string)=>Promise<void>;
};
const mutation=(view:View,id=randomUUID() as string)=>({operationId:id,expectedGeneration:view.generation,expectedDigest:view.digest});

/** Only the publisher, its persistent timestamps, and individual issuance
 * records decide whether a key may sign. In-memory retry hints are advisory. */
export class PeerRollout {
  readonly #ports:Ports;
  #attempts=new Map<string,Attempt>();
  readonly #probes=new Map<string,Promise<void>>();
  #cursor=0;
  #pending:Promise<void>|undefined;
  #tail=Promise.resolve();
  constructor(ports:Ports){this.#ports=ports;}
  async #serial<T>(work:()=>Promise<T>):Promise<T>{
    const run=this.#tail.then(()=>{this.#ports.open();return work();});
    this.#tail=run.then(()=>{},()=>{});
    return run;
  }
  async settle(){await Promise.allSettled([this.#pending,...this.#probes.values()]);await this.#tail;}
  async view(){return this.#ports.publisher.inspectLocal();}
  async signingView(){return this.#ports.publisher.readForSigning();}
  async begin(id:string,emergencyKid:string|null,authorize:()=>Promise<void>){
    operationId(id);
    return this.#serial(async()=>{
      const current=await this.view();
      if(current.rollout?.operationId===id){
        requirePqc(current.rollout.emergencyKid===emergencyKid,'rotation_operation_conflict');return;
      }
      requirePqc(!current.rollout||!rolloutReplayed(current.rollout,id),'rotation_operation_completed');
      requirePqc(!current.rollout||current.rollout.complete||emergencyKid!==null,'rotation_busy');
      const slot=await generatePrivateSlot('operational');
      try{
        await authorize();
        await this.#ports.publisher.beginRollout({...mutation(current,id),slot,
          purposes:this.#ports.purposes,emergencyKid,guard:this.#ports.open});
        // In-flight results from an older operation only affect its own hints.
        this.#attempts=new Map();
      }finally{slot.privateDer.fill(0);}
    });
  }
  async clearStatic(id:string){
    await this.#serial(async()=>{
      const local=await this.view();
      if(this.#ports.purposes.some(p=>local.issuance[id]?.[p]!=null))
        await this.#ports.publisher.clearIssuance({...mutation(local),peer:id,guard:this.#ports.open});
    });
  }
  state(view:View,id:string,record?:ManagedPeer|null):EntryState {
    const {managed,purposes,clock}=this.#ports;
    const r=view.rollout;
    if(!r || memberState(view.membership,id)!=='active')return 'inactive';
    if(record===undefined)record=managed.has(id)?managed.read(id).value:null;
    if(!record&&!Object.hasOwn(view.snapshot.peers,id))return 'inactive';
    if(record&&(record.suspendedBy||record.retiredBy||(!record.signingKid&&!record.acceptance)))return 'inactive';
    const kids=record?[record.signingKid]:purposes.map(p=>view.issuance[id]?.[p]);
    if(kids.every(k=>k===r.kid))return 'current';
    if(!r.complete && kids.every(k=>typeof k==='string'&&r.previousKids.includes(k))){
      // An uncertain clock cannot authorize continued use of the old key.
      // Its deadline remains unchanged and the publisher still enforces it.
      try{return rolloutExpired(r,clock)?'paused':'waiting';}
      catch(e){if(!(e instanceof PqcValidationError&&e.code==='time_uncertain'))throw e;}
    }
    return 'paused';
  }
  #ids(view:View){return [...new Set([...Object.keys(view.snapshot.peers),...this.#ports.managed.ids()])].sort();}
  describe(view:View){
    const r=view.rollout;
    if(!r)return null;
    const peers=this.#ids(view).map(issuer=>{
      const state=this.state(view,issuer);
      const attempt=this.#attempts.get(issuer);
      return {issuer,state,lastAttemptWallMs:attempt?.lastAttemptWallMs??null,
        nextAttemptWallMs:state==='waiting'||state==='paused'?attempt?.nextAttemptWallMs??null:null};
    });
    return {operationId:r.operationId,kid:r.kid,startedAtWallMs:r.startedAtWallMs,deadlineWallMs:r.deadlineWallMs,
      emergencyKid:r.emergencyKid,complete:r.complete,peers};
  }
  /** Compatibility DTO for the pinned operator protocol. The local admin
   * response carries the complete list separately and never truncates it. */
  status(view:View):RotationStatus{
    const r=view.rollout!;
    const peers=Object.keys(view.snapshot.peers).sort().map(issuer=>{
      const switched=this.state(view,issuer)==='current';
      return {issuer,staged:false,active:switched,switched};
    });
    return {operationId:r.operationId,kid:r.kid,phase:r.complete?'complete':'active',
      pendingStep:null,peers,retryable:!r.complete,reason:r.complete?null:'pending',previous:null};
  }
  async #expire(view:View){
    const {managed,clock}=this.#ports;
    const r=view.rollout!,expired=r.complete||rolloutExpired(r,clock);
    for(const id of managed.ids()){
      const row=managed.read(id).value,old=row.signingKid;
      if(old&&old!==r.kid&&(expired||!r.previousKids.includes(old))){
        if(await managed.expire(id,old))await this.#ports.forget(id);
      }
    }
  }
  async #finish(operation:string){
    await this.#serial(async()=>{
      const view=await this.view(),r=view.rollout;
      if(!r||r.operationId!==operation||r.complete)return;
      const settled=this.#ids(view).every(id=>{
        const state=this.state(view,id);
        return state!=='waiting';
      });
      if(!settled&&!rolloutExpired(r,this.#ports.clock))return;
      await this.#ports.publisher.finishRollout({...mutation(view),rolloutId:r.operationId,
        managedSettled:settled,guard:this.#ports.open});
    });
  }
  async accept(id:string,proof:ReadinessProofRecord,guard:()=>void,authorize:()=>Promise<void>){
    return this.#serial(async()=>{
      const v=await this.view();
      const r=v.rollout;
      const {publisher,managed}=this.#ports;
      requirePqc(r&&r.kid===proof.binding.kid,'rollout_obsolete');
      const current=()=>{this.#ports.open();guard();this.#ports.check(proof);};
      current();
      if(managed.has(id)){
        const row=managed.active(id).value;
        requirePqc(!row.suspendedBy&&directoryDigest(viewFor(v.snapshot,id))===proof.binding.digest,'managed_issuance_invalid');
        if(row.signingKid===r.kid)return;
        await managed.record(id,proof,row.signingKid?'switch':'enroll',current,authorize,
          row.pin.anchor.publicKey.kid,row.accessGeneration??'0');
      }else{
        await authorize();current();
        if(this.state(v,id)==='current')return;
        await publisher.acceptRollout({...mutation(v),peer:id,proof,guard:current});
      }
    });
  }
  /** Coalesce automatic requests. Explicit admin refresh runs its own
   * authorization checks and does not borrow a background proof. */
  async contact(id:string,operation?:string):Promise<void>{
    this.#ports.open();
    const key=JSON.stringify([operation,id]);
    const pending=this.#probes.get(key);
    if(pending)return pending;
    const attempts=this.#attempts;
    const last=attempts.get(id);
    if(operation&&last&&last.due>this.#ports.clock.read().monotonicMs)
      throw new DirectoryUnavailable('rollout_backoff');
    const task=Promise.resolve().then(()=>this.#ports.prove(id)).then(()=>{
      attempts.delete(id);
    },error=>{
      if(operation&&!isStateIoFault(error)){
        const sample=this.#ports.clock.read(),attempt=(last?.attempt??0)+1;
        const delay=Math.min(60_000,5000*2**Math.min(4,attempt-1));
        attempts.set(id,{attempt,lastAttemptWallMs:sample.wallTimeMs,nextAttemptWallMs:sample.wallTimeMs+delay,due:sample.monotonicMs+delay});
      }
      throw error;
    }).finally(()=>this.#probes.delete(key));
    this.#probes.set(key,task);
    return task;
  }
  async #advance(){
    const {clock,managed}=this.#ports;
    managed.scan();
    const v=await this.view(), r=v.rollout;
    if(!r)return;
    // A crash between persisting a static suspension and clearing its original
    // pointer must not leave that pointer blocking retirement on restart.
    for(const id of Object.keys(v.snapshot.peers)){
      if(managed.has(id)&&this.#ports.purposes.some(p=>v.issuance[id]?.[p]!=null))await this.clearStatic(id);
    }
    // Expiry and retirement must not depend on the outcome of a network call.
    await this.#serial(async()=>{
      const latest=await this.view();
      if(latest.rollout?.operationId===r.operationId)await this.#expire(latest);
    });
    if(!r.complete&&rolloutExpired(r,clock))await this.#finish(r.operationId);
    const view=await this.view();
    if(view.rollout?.operationId!==r.operationId)return;
    const now=clock.read();
    const ids=this.#ids(view).filter(id=>{
      const state=this.state(view,id);
      return (state==='waiting'||state==='paused') && (this.#attempts.get(id)?.due??0)<=now.monotonicMs;
    });
    if(ids.length){
      const start=this.#cursor%ids.length;
      const work=[...ids.slice(start),...ids.slice(0,start)].slice(0,4);
      this.#cursor=start+work.length;
      const result=await Promise.allSettled(work.map(id=>this.contact(id,r.operationId)));
      for(const item of result)if(item.status==='rejected'&&isStateIoFault(item.reason))throw item.reason;
    }
    await this.#finish(r.operationId);
  }
  async advance(){
    if(this.#pending)return this.#pending;
    this.#pending=this.#advance().finally(()=>{this.#pending=undefined;});
    return this.#pending;
  }
}
