/** Match the existing RP flow-start limits. Counters are process-local and
 * caller identities never leave memory; the global cap does not trust them. */
export class FlowAdmission {
  private readonly callers = new Map<string, {until:number;count:number}>();
  private global = {until:0,count:0};
  private last = -Infinity;
  allow(caller:unknown, now:number):boolean {
    if(!Number.isFinite(now)||now<0||now<this.last)return false;
    this.last=now;
    if(this.global.until<=now){
      this.global={until:now+60_000,count:0};
      for(const [key,value] of this.callers)if(value.until<=now)this.callers.delete(key);
    }
    if(this.global.count>=600)return false;
    const key=typeof caller==='string'&&caller.length>0&&caller.length<=128?caller:'unavailable';
    let entry=this.callers.get(key);
    if(!entry||entry.until<=now){
      if(!entry&&this.callers.size>=4096)return false;
      entry={until:now+60_000,count:0};this.callers.set(key,entry);
    }
    if(entry.count>=30)return false;
    entry.count++;this.global.count++;return true;
  }
}

/** Admission is synchronous and precedes the first storage call. Failures still
 * consume an attempt; denial neither allocates nor deletes a stored flow. */
export function createAdmittedFlowCreator<T>(save:(input:T)=>Promise<string>,now=()=>performance.now()) {
  const admission=new FlowAdmission();
  return async(input:T,caller?:unknown):Promise<string|null> =>
    admission.allow(caller,now())?save(input):null;
}
