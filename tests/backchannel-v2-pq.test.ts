import test from 'node:test';
import assert from 'node:assert/strict';
import {randomUUID} from 'node:crypto';
import {generateKeyPair,exportJWK,createLocalJWKSet,decodeProtectedHeader} from 'jose';
import {signEventsV2,verifyEventsV2,signReceiptV2,verifyReceiptV2,signAccessQueryV2,verifyAccessQueryV2,
 signAccessReplyV2,verifyAccessReplyV2,ACCESS_V2_PATH,type Signer,type VerifyContext} from '../src/backchannel/protocolV2.js';

const issuer='https://issuer.invalid',client='owned-rp';
async function fixture(algorithm:'EdDSA'|'ML-DSA-65'){
 const pair=await generateKeyPair(algorithm),kid=randomUUID();
 return{signer:{issuer,kid,key:pair.privateKey,algorithm} satisfies Signer,
 keys:createLocalJWKSet({keys:[{...await exportJWK(pair.publicKey),kid,alg:algorithm,use:'sig'}]})};
}

test('ML-DSA event and durable receipt round trip only with explicit peer policy',async()=>{
 const sso=await fixture('ML-DSA-65'),rp=await fixture('ML-DSA-65');rp.signer.issuer=client;
 const events=[{id:randomUUID(),type:'profile_changed',payload:{sub:randomUUID()}}];
 const request=await signEventsV2(events,sso.signer,client);
 assert.equal(decodeProtectedHeader(request).alg,'ML-DSA-65');
 const ctx:VerifyContext={issuer,audience:client,algorithms:['ML-DSA-65']};
 await assert.rejects(verifyEventsV2(request,sso.keys,{issuer,audience:client} as VerifyContext));
 const binding=await verifyEventsV2(request,sso.keys,ctx);
 const receipt=await signReceiptV2(binding,rp.signer,'completed');
 assert.deepEqual(await verifyReceiptV2(receipt,request,rp.keys,{issuer:client,audience:issuer,algorithms:['ML-DSA-65']}),{result:'completed'});
 await assert.rejects(verifyReceiptV2(receipt,request,rp.keys,{issuer:client,audience:issuer} as VerifyContext));
 const retry=await signEventsV2(events,sso.signer,client);
 await assert.rejects(verifyReceiptV2(receipt,retry,rp.keys,{issuer:client,audience:issuer,algorithms:['ML-DSA-65']}));
});

test('ML-DSA access query and reply preserve exact subject and request binding',async()=>{
 const sso=await fixture('ML-DSA-65'),rp=await fixture('ML-DSA-65');rp.signer.issuer=client;
 const sub=randomUUID(),query=await signAccessQueryV2([sub],rp.signer,issuer);
 const request=await verifyAccessQueryV2(query,rp.keys,{issuer:client,audience:issuer+ACCESS_V2_PATH,algorithms:['ML-DSA-65']});
 const snapshot={client_id:client,request_id:request.requestJti,checked_at:new Date().toISOString(),complete:true,authority:null,
 subjects:[{sub,account:{status:'active'},rp:{catalog_synced:false,role_id:null,role_source:'none',access:'unmanaged'},allowed:true}]};
 const reply=await signAccessReplyV2(request,snapshot,sso.signer);
 assert.deepEqual(await verifyAccessReplyV2(reply,query,sso.keys,{issuer,audience:client,algorithms:['ML-DSA-65']}),snapshot);
 await assert.rejects(verifyAccessReplyV2(reply,query,sso.keys,{issuer,audience:'other',algorithms:['ML-DSA-65']}));
 await assert.rejects(verifyAccessQueryV2(query,rp.keys,{issuer:client,audience:issuer,algorithms:['ML-DSA-65']}));
});

test('PQ-only rejects a valid legacy signature even when its verification key is available',async()=>{
 const ed=await fixture('EdDSA'),events=[{id:randomUUID(),type:'fixture',payload:{}}];
 const token=await signEventsV2(events,ed.signer,client);
 await verifyEventsV2(token,ed.keys,{issuer,audience:client,algorithms:['EdDSA']});
 await assert.rejects(verifyEventsV2(token,ed.keys,{issuer,audience:client} as VerifyContext));
 await verifyEventsV2(token,ed.keys,{issuer,audience:client,algorithms:['EdDSA','ML-DSA-65']});
 let keyCalls=0;
 await assert.rejects(verifyEventsV2(token,async(...args)=>{keyCalls++;return ed.keys(...args);},{issuer,audience:client,algorithms:['ML-DSA-65']}));
 assert.equal(keyCalls,0);
 for(const algorithms of [[],['EdDSA','EdDSA'],['none'],['ML-DSA-87'],['RS256']] as unknown as VerifyContext['algorithms'][])
  await assert.rejects(verifyEventsV2(token,ed.keys,{issuer,audience:client,algorithms}));
 await assert.rejects(signEventsV2(events,{...ed.signer,algorithm:'ML-DSA-87' as Signer['algorithm']},client));
});
