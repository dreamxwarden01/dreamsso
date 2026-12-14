import {createDecipheriv,createPrivateKey,X509Certificate} from 'node:crypto';
import {requirePqc} from '../pqc/errors.js';

// The settings query and deployment binding are checked by the caller. Never
// fall back to certificate-less HTTPS on a read or decryption failure.
export function operatorIdentity(values:Record<string,string>,kek:Uint8Array,origins:readonly string[]){
  if(values.mtls_enforce===undefined||values.mtls_enforce==='false')
    return {mtls:false as const,origins,dispose(){}};
  requirePqc(values.mtls_enforce==='true'&&typeof values.mtls_cert==='string'&&
    values.mtls_private_key?.startsWith('enc:v1:'),'operator_mtls_unavailable');
  const sealed=Buffer.from(values.mtls_private_key.slice(7),'base64');
  let head:Buffer|undefined,secret:Buffer|undefined;
  try{
    requirePqc(sealed.length>28&&sealed.length<=16384,'operator_mtls_unavailable');
    const decipher=createDecipheriv('aes-256-gcm',kek,sealed.subarray(0,12));
    decipher.setAuthTag(sealed.subarray(12,28));
    head=decipher.update(sealed.subarray(28));
    secret=Buffer.concat([head,decipher.final()]);
    const leaf=new X509Certificate(values.mtls_cert);
    requirePqc(Date.now()>=Date.parse(leaf.validFrom)&&Date.now()<Date.parse(leaf.validTo)&&
      leaf.checkPrivateKey(createPrivateKey(secret)),'operator_mtls_unavailable');
    return {mtls:true as const,cert:values.mtls_cert,key:secret,origins,dispose:()=>secret!.fill(0)};
  }catch{secret?.fill(0);throw Error('operator_mtls_unavailable');}
  finally{head?.fill(0);sealed.fill(0);}
}
