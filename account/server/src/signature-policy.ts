import type {JWTVerifyGetKey,SignJWT} from 'jose';
import {createHash} from 'node:crypto';
import type {SignatureAlgorithm} from './backchannel-v2.js';
import {requireVerifiedJwtArtifact,type RuntimeVerificationPolicy,type VerifiedJwtArtifact} from './pqc/runtime.js';

export type AccountSignatureAlgorithm=SignatureAlgorithm;
export type AccountVerificationPurpose='id_token'|'events-v1'|'events-v2'|'client-key-status'|'client-key-rotate';
export type VerifiedSignatureHeader={alg?:string;kid?:string};
export interface VerificationMetadata {revision:string;policy:string}
export interface VerificationEvidence extends VerificationMetadata {algorithm:AccountSignatureAlgorithm;kid:string;issuer:string}
export interface AccountSigner {
  kid:string;
  key:Parameters<SignJWT['sign']>[0];
  algorithm:AccountSignatureAlgorithm;
  assertCurrent:()=>void|Promise<void>;
}
/** A trusted adapter selects both fields as one policy snapshot. Token headers
 * may identify a key inside that resolver; they never choose this allowlist. */
export interface AccountVerificationPolicy {
  artifactRequired?:true;
  keys:JWTVerifyGetKey;
  algorithms:readonly AccountSignatureAlgorithm[];
  assertCurrent:(header:VerifiedSignatureHeader)=>void|Promise<void>;
  metadata?:Readonly<VerificationMetadata>;
  metadataFor?:(header:VerifiedSignatureHeader)=>Readonly<VerificationMetadata>|null|Promise<Readonly<VerificationMetadata>|null>;
  verifyArtifact?:RuntimeVerificationPolicy['verifyArtifact'];
}
export type AccountVerificationProvider=(purpose:AccountVerificationPurpose)=>AccountVerificationPolicy|Promise<AccountVerificationPolicy>;
export const LEGACY_ACCOUNT_ALGORITHMS:readonly AccountSignatureAlgorithm[]=Object.freeze(['EdDSA']);
export const legacyNoopAssertCurrent=():void=>{};
export function selectedAlgorithm(value:unknown):AccountSignatureAlgorithm {
  if(value!=='EdDSA'&&value!=='ML-DSA-65')throw new Error('invalid_algorithm_policy');
  return value;
}
export function verificationPolicy(value:AccountVerificationPolicy):{keys:JWTVerifyGetKey;algorithms:AccountSignatureAlgorithm[];assertCurrent:(header:VerifiedSignatureHeader)=>void|Promise<void>;metadata?:Readonly<VerificationMetadata>;metadataFor?:AccountVerificationPolicy['metadataFor'];verifyArtifact?:RuntimeVerificationPolicy['verifyArtifact'];artifactRequired?:true} {
  const keys=value?.keys,input=value?.algorithms;
  const current=value?.assertCurrent;
  if(typeof keys!=='function'||!Array.isArray(input)||typeof current!=='function')throw new Error('invalid_algorithm_policy');
  const algorithms=[...input];
  if(!algorithms.length||algorithms.length>2||new Set(algorithms).size!==algorithms.length)throw new Error('invalid_algorithm_policy');
  const metadata=value.metadata===undefined?undefined:{revision:value.metadata.revision,policy:value.metadata.policy};
  if(metadata&&Object.values(metadata).some(x=>typeof x!=='string'||!x||x.length>200||/[\x00-\x1f\x7f]/.test(x)))throw Error('invalid_algorithm_policy');
  const metadataFor=value.metadataFor;
  const verifyArtifact=value.verifyArtifact;
  if(value.artifactRequired!==undefined&&value.artifactRequired!==true||value.artifactRequired===true&&typeof verifyArtifact!=='function')throw Error('invalid_algorithm_policy');
  if(verifyArtifact!==undefined&&typeof verifyArtifact!=='function')throw Error('invalid_algorithm_policy');
  if(metadataFor!==undefined&&typeof metadataFor!=='function')throw Error('invalid_algorithm_policy');
  return{keys,algorithms:algorithms.map(selectedAlgorithm),assertCurrent:header=>current.call(value,header),...(metadata?{metadata}: {}),
    ...(value.artifactRequired?{artifactRequired:true as const}:{}),
    ...(verifyArtifact?{verifyArtifact:async(token,options,validateClaims)=>{
      const artifact=await verifyArtifact.call(value,token,options,validateClaims);requireVerifiedJwtArtifact(artifact);
      if(artifact.tokenDigest!==createHash('sha256').update(token).digest('hex'))throw Error('invalid_verified_provenance');return artifact;
    }}:{}),
    ...(metadataFor?{metadataFor:async(header:VerifiedSignatureHeader)=>{
      const result=await metadataFor.call(value,header);if(result===null)return null;
      if(!result||[result.revision,result.policy].some(x=>typeof x!=='string'||!x||x.length>200||/[\x00-\x1f\x7f]/.test(x)))throw Error('invalid_algorithm_policy');
      return{revision:result.revision,policy:result.policy};
    }}:{})};
}
export function verifiedArtifactEvidence(value:VerifiedJwtArtifact,issuer:string,clientId:string):VerificationEvidence {
  requireVerifiedJwtArtifact(value);
  if(value.metadata.issuer!==issuer||value.metadata.peer!==clientId||value.metadata.purpose!=='oidc-id-token'
    ||value.metadata.kid!==value.protectedHeader.kid||value.metadata.algorithm!==value.protectedHeader.alg)
    throw Error('invalid_verified_provenance');
  return{issuer,algorithm:value.metadata.algorithm,kid:value.metadata.kid,revision:value.metadata.revision,policy:value.metadata.policy};
}
/** Caller must invoke only after verification, current-policy and flow checks. */
export function verificationEvidence(policy:{metadata?:Readonly<VerificationMetadata>},header:VerifiedSignatureHeader,issuer:string):VerificationEvidence|null {
  if(!policy.metadata)return null;
  if(typeof header.kid!=='string'||!header.kid||header.kid.length>200)throw Error('invalid_verified_provenance');
  return{algorithm:selectedAlgorithm(header.alg),kid:header.kid,issuer,revision:policy.metadata.revision,policy:policy.metadata.policy};
}
