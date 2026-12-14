import type {AccountSigner,AccountVerificationPolicy,AccountVerificationPurpose} from './signature-policy.js';
import type {PqRuntime} from './pqc/runtime.js';
import type {SignaturePurpose} from './pqc/types.js';
export interface AccountApplicationTrust {
 signer(purpose:'client-assertion'|'event-receipt'|'key-control'):Promise<AccountSigner>;
 verification(purpose:AccountVerificationPurpose):Promise<AccountVerificationPolicy>;
}
let installed:AccountApplicationTrust|undefined,consumed=false;
export function installAccountApplicationTrust(value:AccountApplicationTrust):void {
 if(installed||consumed||typeof value?.signer!=='function'||typeof value.verification!=='function')throw Error('account_trust_sealed');
 installed=value;
}
export function accountApplicationTrust(legacy:AccountApplicationTrust):AccountApplicationTrust {consumed=true;return installed??legacy;}
const purposeMap:Record<AccountVerificationPurpose,SignaturePurpose>={id_token:'oidc-id-token','events-v1':'event-envelope','events-v2':'event-envelope','client-key-status':'key-control','client-key-rotate':'key-control'};
/** The trusted manager decides whether the old key source is still permitted.
 * An unavailable or rejected PQ selection never invokes the legacy callback. */
export function createAccountPqTrust(runtime:Pick<PqRuntime,'signer'|'verification'>,issuer:string,legacy:AccountApplicationTrust,directoryOnly=false):AccountApplicationTrust {
 return {
  async signer(purpose){
   const selection=await runtime.signer(issuer,purpose);
   if(selection.kind==='pq')return{algorithm:selection.algorithm,kid:selection.kid,key:selection.key,assertCurrent:selection.assertCurrent};
   if(directoryOnly)throw Error('legacy_signer_disabled');
   const old=await legacy.signer(purpose);if(old.algorithm!=='EdDSA')throw Error('legacy_signer_invalid');
   return{...old,assertCurrent:async()=>{await old.assertCurrent();await selection.assertCurrent();}};
  },
  async verification(purpose){
   if(directoryOnly){
    if(purpose==='events-v1')throw Error('legacy_channel_disabled');
    return{...await runtime.verification(issuer,purposeMap[purpose]),artifactRequired:true};
   }
   const old=await legacy.verification(purpose);
   return{...await runtime.verification(issuer,purposeMap[purpose],{legacyKeys:old.keys,
    ...(purpose==='events-v1'?{channel:'backchannel-v1' as const}:{})}),artifactRequired:true};
  },
 };
}
