import { DirectoryClient, type DirectoryClientOptions } from './client.js';
import { requirePqc } from './errors.js';
import { advanceReceiverFloor, persistReceiverFloor, upgradeReceiverFloor, validateTrustFloor } from './policy.js';
import { RequestVerifier, candidateIssuer } from './scopedChallenge.js';
import { SCOPED_DIRECTORY_CHALLENGE_PATH, validateAnchor } from './schema.js';
import type { ManagedPeers } from './managedPeers.js';
import type { LocalPublisher } from './localPublisher.js';
import type { PeerPin, RuntimeTrustConfig } from './runtimeConfig.js';
import type { ClockGuard, TrustFloorStore, TrustFloor, VerifiedDirectory } from './types.js';

export type ScopedTransport = (origin:string)=>DirectoryClientOptions['transport'];
export interface LinkOptions {
  config:RuntimeTrustConfig; clock:ClockGuard; publisher:LocalPublisher; managed?:ManagedPeers;
  floors:TrustFloorStore; transport:DirectoryClientOptions['transport']; registration?:ScopedTransport;
  confirmClock:DirectoryClientOptions['confirmClock']; wait?:DirectoryClientOptions['wait'];
}

export const RP_PURPOSES=['client-assertion','event-envelope','event-receipt','access-state-query'] as const;

/** The v1 client remains isolated. Each approved relationship owns one cache,
 * one cooldown and one monotonic receiver record shared with the operator. */
export class ScopedLinks {
  readonly #clients = new Map<string,DirectoryClient>();
  readonly #active = new Set<string>();
  readonly #bindings = new Map<string,string>();
  readonly #verifier=new RequestVerifier();
  readonly #options:LinkOptions;
  #closed=false;
  constructor(options:LinkOptions){this.#options=options;}
  get managed(){return this.#options.managed;}
  has(id:string){return !!this.managed?.has(id)||this.#active.has(id);}
  pin(id:string):PeerPin {
    const peer=this.managed?.has(id)?this.managed.active(id).value.pin:this.#options.config.peers.find(p=>p.issuer===id);
    requirePqc(peer,'runtime_peer_unknown');
    return peer;
  }
  restore(id:string,floor:TrustFloor){
    if(floor.version===2){
      requirePqc(floor.peers[this.#options.config.issuer]?.policy==='pq_only','directory_scope_mismatch');
      this.#active.add(id);
    }else requirePqc(!this.#active.has(id),'directory_profile_rollback');
  }
  #client(pin:PeerPin,floors:TrustFloorStore,managed:boolean){
    const options=this.#options;
    const transport=managed?options.registration?.(pin.origin):options.transport;
    requirePqc(transport&&!this.#closed,'directory_transport_unavailable');
    return new DirectoryClient({requester:options.config.issuer,clock:options.clock,floors,
      issuers:[{issuer:pin.issuer,anchor:pin.anchor,challengeUrl:pin.origin+SCOPED_DIRECTORY_CHALLENGE_PATH,version:2,
        signChallenge:challenge=>options.publisher.signRequest(challenge)}],transport,
      confirmClock:options.confirmClock,...(options.wait?{wait:options.wait}:{}),
      ...(!managed?{persistVerified:(value:VerifiedDirectory)=>this.#acceptStatic(value)}:{})});
  }
  async #acceptStatic(value:VerifiedDirectory) {
    const {floor,generation}=await this.#options.floors.read(value.snapshot.issuer);
    const current=validateTrustFloor(floor);
    if(current.version===2){
      await persistReceiverFloor(value,this.#options.floors,this.#options.clock);
    }else{
      const local=this.#options.config.issuer, id=value.snapshot.issuer;
      if(current.revision!=='0'){
        const stable=(keys:VerifiedDirectory['snapshot']['keys'])=>
          !keys.some(k=>k.state==='staged')&&keys.filter(k=>k.state==='active').length===1;
        requirePqc(stable(value.snapshot.keys)&&stable((await this.#options.publisher.readPublic()).keys),
          'directory_rotation_pending');
      }
      requirePqc(current.peers[local]?.policy==='pq_only'&&
        (await this.#options.publisher.readPublic()).peers[id]?.policy==='pq_only','directory_upgrade_denied');
      const next=current.revision==='0'
        ?advanceReceiverFloor({...current,version:2,peers:{[local]:{policy:'pq_only'}}},value.snapshot)
        :upgradeReceiverFloor(current,local,value,this.#options.clock);
      requirePqc(await this.#options.floors.compareAndSwap(id,generation,next),'directory_upgrade_conflict');
    }
    this.#active.add(value.snapshot.issuer);
  }
  binding(id:string) {
    if(!this.managed?.has(id))return 'static';
    const row=this.managed.active(id).value;
    requirePqc(!row.suspendedBy,'managed_suspended');
    return row.pin.anchor.publicKey.kid+'.'+(row.accessGeneration??'0');
  }
  client(id:string) {
    const pin=this.pin(id),binding=this.binding(id);
    let client=this.#clients.get(id);
    if(client&&this.#bindings.get(id)!==binding){
      this.#clients.delete(id);void client.close().catch(()=>{});client=undefined;
    }
    if(!client){
      const managed=this.managed?.has(id)?this.managed:null;
      client=this.#client(pin,managed?managed.boundFloors(pin):this.#options.floors,!!managed);
      this.#bindings.set(id,binding);
      this.#clients.set(id,client);
    }
    return client;
  }
  async upgrade(id:string){
    const floor=validateTrustFloor((await this.#options.floors.read(id)).floor);
    if(floor.version===2){this.restore(id,floor);return;}
    requirePqc(!this.managed?.has(id)&&floor.peers[this.#options.config.issuer]?.policy==='pq_only','directory_upgrade_denied');
    await this.client(id).getVerified(id);
    requirePqc(this.has(id),'directory_upgrade_unconfirmed');
  }
  transport(origin:string){
    const transport=this.#options.registration?.(origin);
    requirePqc(transport,'directory_transport_unavailable');return transport;
  }
  async answer(token:string, admit?: (verifiedPeer: string) => void){
    const id=candidateIssuer(token),{config,clock,publisher}=this.#options;
    const binding=this.binding(id);
    const request=await this.#verifier.verify(token,validateAnchor(this.pin(id).anchor),config.issuer,()=>clock.read());
    admit?.(request.requester);
    const state=await publisher.readPublic();
    requirePqc(this.managed?.has(id)||state.peers[id]?.policy==='pq_only','directory_scope_mismatch');
    const result=await publisher.answerScoped(request);
    requirePqc(this.binding(id)===binding,'managed_access_changed');
    return result;
  }
  async forget(id:string){
    const client=this.#clients.get(id);this.#clients.delete(id);this.#bindings.delete(id);
    if(client)await client.close();
  }
  async close(){
    this.#closed=true;
    await Promise.allSettled([...this.#clients.values()].map(client=>client.close()));
    await this.managed?.close();
  }
}
