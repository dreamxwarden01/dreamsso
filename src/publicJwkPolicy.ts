import {errors,type JWK,type JSONWebKeySet} from 'jose';
import {SigningKeyStateError} from './signingKeyRotation.js';

export const PRIVATE_JWK_MEMBERS=['d','p','q','dp','dq','qi','oth','k','priv'] as const;

/** Shared by registration/runtime admission and the read-only deployment audit. */
export function publicKeySet(value:unknown):JSONWebKeySet {
  if(!value||typeof value!=='object'||Array.isArray(value)||!Array.isArray((value as JSONWebKeySet).keys))
    throw new errors.JWKSInvalid('Invalid public key set.');
  const keys=(value as JSONWebKeySet).keys;
  for(const key of keys){
    if(!key||typeof key!=='object'||Array.isArray(key)||PRIVATE_JWK_MEMBERS.some(name=>name in key))
      throw new errors.JWKInvalid('Private key material is not allowed.');
  }
  return value as JSONWebKeySet;
}

/** Public SSO signing-key projection, without booting key storage or a signer. */
export function publicSigningJwk(value:Record<string,unknown>):JWK {
  if(!value||typeof value!=='object'||Array.isArray(value)||value.kty!=='OKP'||value.crv!=='Ed25519'||typeof value.x!=='string'||!/^[A-Za-z0-9_-]{43}$/.test(value.x)
    ||typeof value.kid!=='string'||!/^[A-Za-z0-9_-]{1,200}$/.test(value.kid)||(value.alg!==undefined&&value.alg!=='EdDSA')
    ||(value.use!==undefined&&value.use!=='sig')||PRIVATE_JWK_MEMBERS.some(name=>name in value))throw new SigningKeyStateError();
  return{kty:'OKP',crv:'Ed25519',x:value.x,kid:value.kid,alg:'EdDSA',use:'sig'};
}
