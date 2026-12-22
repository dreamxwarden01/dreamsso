import test from 'node:test';
import assert from 'node:assert/strict';
import {randomUUID} from 'node:crypto';
import {generateKeyPair,exportJWK} from 'jose';
import {publicKeyFromMaterial} from '../../src/pqc/publicKey.js';
import {validateRuntimeTrustConfig,configuredTrustPaths} from '../../src/pqc/runtimeConfig.js';
import {instanceIdentifier} from '../../src/pqc/servingInstance.js';

async function anchor(issuer:string){const pair=await generateKeyPair('ML-DSA-87');const raw=await exportJWK(pair.publicKey);
 return{issuer,epoch:'1',publicKey:publicKeyFromMaterial({kty:raw.kty,alg:'ML-DSA-87',pub:raw.pub},'directory')};}

test('only an explicit bounded operator trust map defines peer identities and origins',async()=>{
 const own=await anchor('account'),other=await anchor('https://sso.invalid');
 const value={version:1,issuer:'account',storeId:randomUUID(),ownAnchor:own,
 peers:[{issuer:other.issuer,anchor:other,origin:'https://sso.invalid'}],privateSealing:'os-protected',bootstrapAssurance:'local-filesystem'};
 assert.deepEqual(validateRuntimeTrustConfig(value),value);
 for(const origin of ['http://sso.invalid','https://user:pass@sso.invalid','https://sso.invalid/path','https://sso.invalid?key=1','https://sso.invalid/'])
  assert.throws(()=>validateRuntimeTrustConfig({...value,peers:[{...value.peers[0],origin}]}));
 assert.throws(()=>validateRuntimeTrustConfig({...value,peers:[...value.peers,...value.peers]}));
 assert.throws(()=>validateRuntimeTrustConfig({...value,issuer:'other-account'}));
 assert.throws(()=>validateRuntimeTrustConfig({...value,bootstrapAssurance:'https-is-pq-trust'}));
 assert.throws(()=>validateRuntimeTrustConfig({...value,privateSealing:'auto'}));
 assert.throws(()=>validateRuntimeTrustConfig({...value,ownAnchor:{...own,publicKey:{...own.publicKey,priv:'not-public'}}}));
});

test('declaring PQ configuration requires it even if files do not exist; an explicit off flag is invalid',()=>{
 assert.deepEqual(configuredTrustPaths({PQC_REQUIRED:'1'}),{file:'/pq-trust/anchors.json',stateDirectory:'/private-pq'});
 assert.deepEqual(configuredTrustPaths({PQC_TRUST_FILE:'/not-created/pins.json'}),{file:'/not-created/pins.json',stateDirectory:'/private-pq'});
 assert.throws(()=>configuredTrustPaths({PQC_REQUIRED:'0'}));
 assert.throws(()=>configuredTrustPaths({PQC_STATE_DIRECTORY:'relative'}));
});

test('serving instance identifier binds container hostname, kernel boot and PID1 start',()=>{
 const input={hostname:'container-a',bootId:randomUUID(),processOneStartTicks:'123456'};
 const identifier=instanceIdentifier(input);assert.match(identifier,/^[a-f0-9]{64}$/);
 assert.equal(instanceIdentifier({...input}),identifier);
 assert.notEqual(instanceIdentifier({...input,hostname:'container-b'}),identifier);
 assert.notEqual(instanceIdentifier({...input,bootId:randomUUID()}),identifier);
 assert.notEqual(instanceIdentifier({...input,processOneStartTicks:'123457'}),identifier);
 const first=instanceIdentifier({...input,processOneStartTicks:'0'});
 assert.match(first,/^[0-9a-f]{64}$/);
 assert.notEqual(first,instanceIdentifier({...input,processOneStartTicks:'1'}));
 assert.notEqual(first,instanceIdentifier({...input,processOneStartTicks:'0',bootId:randomUUID()}));
 for(const processOneStartTicks of ['', '00', '01', '-1', '+1', '0.0', ' 0', '0\n', '1'.repeat(31)])
  assert.throws(()=>instanceIdentifier({...input,processOneStartTicks}),{code:'serving_instance_invalid'});
});

test('bootstrap confirmation binds principal, role profile and epoch without suggesting a replacement fingerprint',async()=>{
 const {bootstrapFingerprint,confirmBootstrapFingerprint}=await import('../../src/pqc/bootstrap.js');
 const value=await anchor('https://issuer.invalid'),fingerprint=bootstrapFingerprint(value);
 assert.equal(confirmBootstrapFingerprint(value,fingerprint),true);
 assert.equal(confirmBootstrapFingerprint({...value,issuer:'https://other.invalid'},fingerprint),false);
 assert.equal(confirmBootstrapFingerprint({...value,epoch:'2'},fingerprint),false);
 assert.equal(confirmBootstrapFingerprint(value,'0'.repeat(64)),false);
 assert.equal(confirmBootstrapFingerprint(value,'invalid'),false);
});
