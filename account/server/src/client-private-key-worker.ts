import {applyClientPrivateOperationLocked,applyClientPrivateProvisionLocked} from './client-private-key-state.js';
import {PRIVATE_STORE_MAX_BYTES} from './client-private-codec.js';
import {ClientKeyStateError} from './client-key-state.js';

try{
  const [operation,file,bindingFile,...extra]=process.argv.slice(2);
  if(process.platform!=='linux'||extra.length||!file||!bindingFile||!['schedule','reconcile','provision'].includes(operation))throw Error();
  if(operation==='provision'){
    const parts:Buffer[]=[];let size=0;let bytes:Buffer|undefined;
    try{
      for await(const part of process.stdin){const b=Buffer.from(part);size+=b.length;if(size>PRIVATE_STORE_MAX_BYTES){b.fill(0);throw Error();}parts.push(b);}
      bytes=Buffer.concat(parts);await applyClientPrivateProvisionLocked(file,bindingFile,bytes);
    }finally{bytes?.fill(0);for(const part of parts)part.fill(0);}
  }else await applyClientPrivateOperationLocked(file,operation as 'schedule'|'reconcile',bindingFile);
  process.stdout.write('{"ok":true}\n');
}catch(error){
  const allowed=['client_key_state_invalid','client_key_storage_unavailable','client_key_rotation_unavailable','client_key_legacy_rotation_pending','client_key_legacy_overlap_unstable','client_key_provision_conflict'];
  const code=error instanceof ClientKeyStateError&&allowed.includes(error.code)?error.code:'client_key_storage_unavailable';
  process.stdout.write(JSON.stringify({ok:false,code})+'\n');process.exitCode=1;
}
