import test from 'node:test';import assert from 'node:assert/strict';import {randomUUID} from 'node:crypto';
import {generateKeyPair,SignJWT} from 'jose';
import {createLoginFlowStore,LoginFlowUnavailable} from '../../account/server/src/login-flow-store.js';
import {createAccountOidcCrypto} from '../../account/server/src/oidc-crypto.js';
function fixture(){
 const rows=new Map<string,string>();let failure=false,gets=0,evaluations=0;
 const store=createLoginFlowStore({get:async key=>{gets++;if(failure)throw Error('private store details');return rows.get(key)??null;},
 set:async(key,value,ex,ttl,nx)=>{if(failure)throw Error('private store details');assert.equal(ex,'EX');assert.equal(ttl,600);assert.equal(nx,'NX');if(rows.has(key))return null;rows.set(key,value);return'OK';},
 eval:async(_script,_count,key,expected)=>{evaluations++;if(failure)throw Error('private store details');if(rows.get(String(key))!==expected)return null;rows.delete(String(key));return 1;}});
 return{store,rows,fail:()=>{failure=true;},counts:()=>({gets,evaluations})};
}
const flow=()=>({verifier:'v'.repeat(43),state:'s'.repeat(22),nonce:'n'.repeat(22),returnTo:'/security'});
test('the cookie is only an opaque handle; matching state atomically consumes one server-owned flow',async()=>{
 const f=fixture(),data=flow(),id=await f.store.create(data);assert.match(id,/^[A-Za-z0-9_-]{43}$/);assert.equal(id.includes(data.nonce),false);
 assert.equal(await f.store.consume(id,'x'.repeat(22)),null);assert.equal(f.rows.size,1);
 const results=await Promise.all(Array.from({length:12},()=>f.store.consume(id,data.state)));
 assert.equal(results.filter(Boolean).length,1);assert.equal(f.rows.size,0);
 assert.equal(JSON.stringify(results.find(Boolean))===JSON.stringify(data),true);
});
test('browser-supplied JSON never chooses the expected nonce or verifier',async()=>{
 const f=fixture(),data=flow();assert.equal(await f.store.consume(JSON.stringify(data),data.state),null);assert.equal(f.counts().gets,0);
 const id=await f.store.create(data);assert.equal(await f.store.consume(JSON.stringify({id,...data,nonce:'attacker'}),data.state),null);
 assert.equal(f.rows.size,1);
});
test('store uncertainty and corrupt records are not consumed or reported as successful login',async()=>{
 const f=fixture(),data=flow(),id=await f.store.create(data),key='acct:login-flow:'+id;
 f.rows.set(key,JSON.stringify({...data,verifier:'broken'}));await assert.rejects(f.store.consume(id,data.state),LoginFlowUnavailable);assert.equal(f.rows.has(key),true);assert.equal(f.counts().evaluations,0);
 f.fail();await assert.rejects(f.store.create(data),LoginFlowUnavailable);await assert.rejects(f.store.consume(id,data.state),LoginFlowUnavailable);
});
test('a captured valid PQ ID token cannot be fitted to a different server-owned flow',async()=>{
 const f=fixture(),data=flow(),id=await f.store.create(data),owned=await f.store.consume(id,data.state);assert.ok(owned);
 const pair=await generateKeyPair('ML-DSA-65'),issuer='https://sso.invalid',clientId='account',now=Math.floor(Date.now()/1000);
 const captured=await new SignJWT({nonce:'victim-nonce',sid:randomUUID(),azp:clientId}).setProtectedHeader({alg:'ML-DSA-65',kid:'fixture',typ:'JWT'})
 .setIssuer(issuer).setSubject(randomUUID()).setAudience(clientId).setIssuedAt(now).setExpirationTime(now+60).sign(pair.privateKey);
 const api=createAccountOidcCrypto({context:()=>({issuer,clientId}),selectSigner:()=>{throw Error('not used');},
 verification:()=>({keys:async()=>pair.publicKey,algorithms:['ML-DSA-65'],assertCurrent:()=>{}})});
 await assert.rejects(api.verifyIdTokenWithEvidence(captured,owned.nonce),/nonce_mismatch/);
});
