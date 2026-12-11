import {uuid} from './attestation.js';
export type Service='sso'|'account'|'videosite'|'dreamproxy';
export interface MigrationGateState {operationId:string;phase:'drain'|'attest'|'failed'|'released';release?:{operationId:string;receiptDigest:string;complete:true;hasFailure:false}}
const BASE=new Set(['GET /healthz','GET /readyz','POST /pq-directory/v1/challenge','POST /pq-directory/v1/readiness','GET /pq-directory/v1/jwks']);
const DRAIN:Record<Service,readonly string[]>={
 sso:['GET /jwks','POST /backchannel/events','GET /backchannel/access-state','POST /backchannel/access-state/v2'],
 account:['GET /.well-known/jwks.json','POST /backchannel/events'],
 videosite:['GET /.well-known/jwks.json','POST /backchannel/events'],
 dreamproxy:['GET /api/sso/jwks','POST /api/sso/events'],
};
/** Pure contract only; not installed in any server here. State must come from a
 * root-controlled operation record, never an HTTP header/cookie/app DB setting.
 * The coordinator validates the complete private receipt before setting release. */
export function migrationDecision(service:Service,state:MigrationGateState|unknown,method:string,rawTarget:string):{allow:boolean;status?:503;code?:'migration_hold'}{
 const deny=()=>({allow:false,status:503 as const,code:'migration_hold' as const});
 if(!Object.hasOwn(DRAIN,service)||!state||typeof state!=='object')return deny();
 const value=state as MigrationGateState;if(!uuid(value.operationId)||!['drain','attest','failed','released'].includes(value.phase))return deny();
 if(value.phase==='released')return value.release?.operationId===value.operationId&&value.release.complete===true&&value.release.hasFailure===false
  &&/^[a-f0-9]{64}$/.test(value.release.receiptDigest)?{allow:true}:deny();
 const route=method+' '+rawTarget;if(BASE.has(route))return{allow:true};
 if(value.phase==='drain'&&DRAIN[service].includes(route))return{allow:true};
 if(value.phase==='attest'&&service==='sso'&&route==='POST /backchannel/access-state/v2')return{allow:true};
 return deny();
}
