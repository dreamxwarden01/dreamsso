import test from 'node:test';
import assert from 'node:assert/strict';
import {randomUUID} from 'node:crypto';
import {generateKeyPair,exportJWK,createLocalJWKSet,SignJWT} from 'jose';
import type {Request} from 'express';
import {createClientAssertionVerifier,CLIENT_ASSERTION_TYPE,ClientAssertionUnavailable} from '../../src/oidc/clientAssertionValidation.js';
import {createAccountResourceAuth} from '../../src/accountResourceAuth.js';
import {legacyVerificationPolicy,signSelected,type VerificationPolicy} from '../../src/signaturePolicy.js';
const issuer='https://sso.invalid',client='account';
async function fixture(algorithm:'EdDSA'|'ML-DSA-65'){
 const pair=await generateKeyPair(algorithm),kid=randomUUID();
 const keys=createLocalJWKSet({keys:[{...await exportJWK(pair.publicKey),kid,alg:algorithm}]});
 const policy:VerificationPolicy={keys,algorithms:[algorithm],assertCurrent:()=>{}};
 return{pair,kid,policy,algorithm};
}
async function assertion(f:Awaited<ReturnType<typeof fixture>>,typ:string|undefined='client-assertion+jwt'){
 return{client_assertion_type:CLIENT_ASSERTION_TYPE,client_assertion:await new SignJWT({method:'POST',path:'/token'})
 .setProtectedHeader({alg:f.algorithm,kid:f.kid,...(typ?{typ}:{})}).setIssuer(client).setSubject(client).setAudience(issuer+'/token')
 .setIssuedAt().setExpirationTime('60s').setJti(randomUUID()).sign(f.pair.privateKey)};
}

test('SSO accepts explicit ML-DSA client assertions only with the bound purpose and current policy',async()=>{
 const f=await fixture('ML-DSA-65');let claims=0;
 const verify=createClientAssertionVerifier({issuer:()=>issuer,loadClient:async()=>({client_id:client,disabled_at:null}),
 verification:()=>f.policy,claimNonce:async()=>{claims++;return true;}});
 assert.equal(await verify(await assertion(f),{method:'POST',path:'/token'}),client);
 assert.equal(await verify(await assertion(f,''),{method:'POST',path:'/token'}),null);
 assert.equal(await verify(await assertion(f,'events-v2+jwt'),{method:'POST',path:'/token'}),null);
 assert.equal(claims,1);
 const old=await fixture('EdDSA');assert.equal(await verify(await assertion(old),{method:'POST',path:'/token'}),null);
});

test('policy is rechecked after verification and after nonce persistence',async()=>{
 const f=await fixture('ML-DSA-65');let current=true,claimed=false;
 const verify=createClientAssertionVerifier({issuer:()=>issuer,loadClient:async()=>({client_id:client,disabled_at:null}),
 verification:()=>({...f.policy,assertCurrent:()=>{if(!current)throw Error('policy_changed');}}),
 claimNonce:async()=>{claimed=true;current=false;return true;}});
 await assert.rejects(verify(await assertion(f),{method:'POST',path:'/token'}),ClientAssertionUnavailable);
 assert.equal(claimed,true);
});

test('Account bearer gate selects Account policy before trusting a claimed weaker client',async()=>{
 const old=await fixture('EdDSA'),pq=await fixture('ML-DSA-65'),selected:string[]=[];
 const sub=randomUUID(),sid=randomUUID();
 const token=await new SignJWT({client_id:'legacy-rp',sid,scope:'profile'}).setProtectedHeader({alg:'EdDSA',kid:old.kid,typ:'at+jwt'})
 .setIssuer(issuer).setAudience(issuer).setSubject(sub).setIssuedAt().setExpirationTime('15m').sign(old.pair.privateKey);
 const gate=createAccountResourceAuth({issuer:()=>issuer,accountClientId:()=>client,
 verification:async peer=>{selected.push(peer);return peer===client?pq.policy:legacyVerificationPolicy(old.policy.keys);},readState:async()=> 'active'});
 const request={headers:{authorization:'Bearer '+token}} as Request;
 assert.equal((await gate.verifyAccessToken(request))?.clientId,'legacy-rp');
 assert.equal(await gate.verifyAccessToken(request,undefined,client),null);
 assert.deepEqual(selected,['legacy-rp',client]);
});

test('a completed signature is not returned after its selected key is revoked',async()=>{
 const f=await fixture('ML-DSA-65');
 await assert.rejects(signSelected(new SignJWT({fixture:true}).setProtectedHeader({alg:f.algorithm,kid:f.kid}),
 {algorithm:f.algorithm,kid:f.kid,key:f.pair.privateKey,assertCurrent:()=>{throw Error('key_revoked');}}));
});
