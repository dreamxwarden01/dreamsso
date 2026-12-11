import test from 'node:test';import assert from 'node:assert/strict';
import {createSessionSignatureGate,type SessionSignaturePolicy} from '../../account/server/src/session-signature-policy.js';
const issuer='https://issuer.invalid';
const evidence={algorithm:'ML-DSA-65',kid:'fixture-key',issuer,revision:'2',policy:'both'};
function fixture(algorithms:SessionSignaturePolicy['algorithms']=['ML-DSA-65']){
 let current=true;const policy:SessionSignaturePolicy={issuer,algorithms,revokedKids:[],assertCurrent:()=>{if(!current)throw Error('floor_unavailable');}};
 return{policy,gate:createSessionSignatureGate(async()=>policy),change:()=>{current=false;}};
}
test('PQ-only legacy sessions request an ordinary new login; valid stored PQ proof survives normal rotation',async()=>{
 const f=fixture();for(const value of [null,undefined,{...evidence,algorithm:'EdDSA'}])assert.equal(await f.gate(value),'fresh-login');
 assert.equal(await f.gate(evidence),'allow');assert.equal(await f.gate({...evidence,kid:'previous-unrevoked-key'}),'allow');
 assert.equal(await f.gate({...evidence,issuer:'https://different.invalid'}),'fresh-login');
 f.policy.revokedKids=['fixture-key'];assert.equal(await f.gate(evidence),'fresh-login');
});
test('compatibility policy is explicit and does not promote or mutate old evidence',async()=>{
 const f=fixture(['EdDSA','ML-DSA-65']),old={...evidence,algorithm:'EdDSA'};
 assert.equal(await f.gate(null),'allow');assert.equal(await f.gate(old),'allow');assert.equal(old.algorithm,'EdDSA');
 assert.equal(await fixture(['EdDSA']).gate(evidence),'fresh-login');
});
test('malformed evidence and uncertain policy fail before a cleanup decision',async()=>{
 const f=fixture();for(const value of ['',{},true,{...evidence,revision:'0'},{...evidence,private:'extra'},{...evidence,policy:'legacy'}])await assert.rejects(f.gate(value));
 f.change();await assert.rejects(f.gate(null));await assert.rejects(f.gate(evidence));
 for(const algorithms of [[],['none'],['ML-DSA-65','ML-DSA-65']] as unknown as SessionSignaturePolicy['algorithms'][])
  await assert.rejects(fixture(algorithms).gate(evidence));
});
