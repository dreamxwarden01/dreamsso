import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {SignJWT,jwtVerify} from 'jose';
import {readStateFile,stateIoFaulted,StateFileError} from '../../src/pqc/stateFile.js';
import {runtimePair} from './runtime-fixtures.js';
// Separate test process: a real storage alarm deliberately has no reset hook.
test('process I/O alarm rejects cached runtime verification, signing and session policy',async()=>{
 const f=await runtimePair(),parent=fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()),'pq-io-fault-'));fs.chmodSync(parent,0o700);
 const file=path.join(parent,'floor');fs.writeFileSync(file,'synthetic',{mode:0o600});
 try{
  const policy=await f.a.runtime.verification(f.b.issuer,'oidc-id-token',{legacyKeys:async()=>{throw Error('unused');}}),now=Math.floor(f.clock.value.wallTimeMs/1000);
  const token=await new SignJWT({fixture:true}).setProtectedHeader({alg:'ML-DSA-65',kid:f.b.keys.operationalPublic.kid,typ:'JWT'}).setIssuer(f.b.issuer).setAudience(f.a.issuer).setIssuedAt(now).setExpirationTime(now+600).sign(f.b.keys.operational.privateKey);
  const verified=await jwtVerify(token,policy.keys,{algorithms:['ML-DSA-65'],currentDate:new Date(f.clock.value.wallTimeMs)});await policy.assertCurrent(verified.protectedHeader);
  const original=fs.fsyncSync;try{fs.fsyncSync=()=>{throw Object.assign(Error('synthetic storage fault'),{code:'EIO'});};assert.throws(()=>readStateFile(file),error=>error instanceof StateFileError&&error.code==='state_io_fault');}finally{fs.fsyncSync=original;}
  assert.equal(stateIoFaulted(),true);assert.equal(f.a.runtime.operatorRequired(),true);
  const alarm=(error:unknown)=>error instanceof StateFileError&&error.code==='state_io_fault';
  await assert.rejects(policy.assertCurrent(verified.protectedHeader),alarm);await assert.rejects(policy.metadataFor(verified.protectedHeader),alarm);
  await assert.rejects(jwtVerify(token,policy.keys,{algorithms:['ML-DSA-65'],currentDate:new Date(f.clock.value.wallTimeMs)}),alarm);
  await assert.rejects(f.a.runtime.signer(f.b.issuer,'oidc-id-token'),alarm);await assert.rejects(f.a.runtime.sessionPolicy(f.b.issuer),alarm);
 }finally{await f.close();fs.rmSync(parent,{recursive:true,force:true});}
});
