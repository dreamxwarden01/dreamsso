import path from 'node:path';
import * as legacy from './client-key-state.js';
import * as separate from './client-private-key-state.js';

/** Explicit opt-in only. The new private directory must not be reachable inside
 * the legacy directory mount, nor contain that legacy directory. */
export function selectedClientKeyFile(legacyFile:string,privateFile?:string):string {
  if(privateFile===undefined)return legacyFile;
  const fail=():never=>{throw new legacy.ClientKeyStateError('client_key_storage_unavailable');};
  if(!privateFile||!path.isAbsolute(privateFile)||path.normalize(privateFile)!==privateFile)return fail();
  const oldParent=path.dirname(path.resolve(legacyFile)),newParent=path.dirname(privateFile);
  const contains=(parent:string,child:string)=>{const relative=path.relative(parent,child);return relative===''||!relative.startsWith('..'+path.sep)&&relative!=='..'&&!path.isAbsolute(relative);};
  if(newParent===path.parse(newParent).root||contains(oldParent,newParent)||contains(newParent,oldParent))return fail();
  return privateFile;
}
export async function selectClientSigningKey(legacyFile:string,privateFile?:string) {
  const file=selectedClientKeyFile(legacyFile,privateFile);
  return privateFile===undefined?legacy.selectClientSigningKey(file):separate.selectPrivateClientSigningKey(file,path.resolve(legacyFile));
}
export async function getClientPublicJwks(legacyFile:string,privateFile?:string) {
  const file=selectedClientKeyFile(legacyFile,privateFile);
  return privateFile===undefined?legacy.getClientPublicJwks(file):separate.getPrivateClientPublicJwks(file,path.resolve(legacyFile),'EdDSA');
}
export async function getClientKeyStatus(legacyFile:string,privateFile?:string) {
  const file=selectedClientKeyFile(legacyFile,privateFile);
  const value=await(privateFile===undefined?legacy.getClientKeyStatus(file):separate.getPrivateClientKeyStatus(file,path.resolve(legacyFile)));
  return{...value,key_source:privateFile===undefined?'legacy_file':'private_store',signing_algorithm:'EdDSA'};
}
export async function scheduleClientKeyRotation(legacyFile:string,privateFile?:string) {
  const file=selectedClientKeyFile(legacyFile,privateFile);
  return privateFile===undefined?legacy.scheduleClientKeyRotation(file):separate.schedulePrivateClientKeyRotation(file,path.resolve(legacyFile));
}
