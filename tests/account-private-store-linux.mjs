import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {fileURLToPath,pathToFileURL} from 'node:url';
import {spawn} from 'node:child_process';
import {calculateJwkThumbprint} from 'jose';

const directory=process.env.ACCOUNT_KEY_DIST??fileURLToPath(new URL('../account/server/dist',import.meta.url));
const moduleUrl=pathToFileURL(path.join(directory,'client-private-key-state.js')).href;
const legacyUrl=pathToFileURL(path.join(directory,'client-key-state.js')).href;
const codecUrl=pathToFileURL(path.join(directory,'client-private-codec.js')).href;
const store=await import(moduleUrl),codec=await import(codecUrl);
const linux={skip:process.platform!=='linux'};
function completed(child){return new Promise((resolve,reject)=>{child.once('error',reject);child.once('close',(code,signal)=>resolve({code,signal}));});}
async function fixture(initialize=true){
  const root=fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(),'account-private-linux-'))),old=path.join(root,'legacy'),fresh=path.join(root,'private');
  for(const dir of [old,fresh])fs.mkdirSync(dir,{mode:0o700});const legacy=path.join(old,'key.json'),file=path.join(fresh,'store.bin');
  const pair=crypto.generateKeyPairSync('ed25519'),jwk=pair.privateKey.export({format:'jwk'}),kid=await calculateJwkThumbprint(jwk);
  fs.writeFileSync(legacy,JSON.stringify({...jwk,kid}),{mode:0o600});
  const der=pair.privateKey.export({format:'der',type:'pkcs8'}),slot=await codec.privateSlotFromPkcs8(der,'EdDSA');der.fill(0);
  const pqDer=crypto.generateKeyPairSync('ml-dsa-65').privateKey.export({format:'der',type:'pkcs8'}),pq=await codec.privateSlotFromPkcs8(pqDer,'ML-DSA-65');pqDer.fill(0);
  const value={version:1,generation:'0',legacyBinding:{path:legacy,kid,thumbprint:kid},rings:{EdDSA:{current:slot,rotated_at:null,pending:null,retired:[]},'ML-DSA-65':{current:pq,rotated_at:null,pending:null,retired:[]}}};
  const initial=await codec.encodePrivateStore(value);
  try{if(initialize)await store.provisionClientPrivateStore(file,value,legacy);}finally{codec.clearPrivateStore(value);}
  return{root,fresh,file,legacy,kid,initial,close(){initial.fill(0);fs.rmSync(root,{recursive:true,force:true});}};
}

test('Linux initial provisioning uses flock and accepts only an exact stable retry',linux,async()=>{
  const f=await fixture(false);let state;
  try{
    state=await codec.decodePrivateStore(f.initial);
    await Promise.all(Array.from({length:4},()=>store.provisionClientPrivateStore(f.file,state,f.legacy)));
    const first=fs.readFileSync(f.file);assert.equal(fs.statSync(f.file).nlink,1);
    const der=crypto.generateKeyPairSync('ml-dsa-65').privateKey.export({format:'der',type:'pkcs8'});
    state.rings['ML-DSA-65'].current.privateDer.fill(0);state.rings['ML-DSA-65'].current=await codec.privateSlotFromPkcs8(der,'ML-DSA-65');der.fill(0);
    await assert.rejects(store.provisionClientPrivateStore(f.file,state,f.legacy),error=>error.code==='client_key_provision_conflict');assert.deepEqual(fs.readFileSync(f.file),first);first.fill(0);
  }finally{if(state)codec.clearPrivateStore(state);f.close();}
});

test('SIGKILL between initial link and unlink is repaired only by the matching locked provisioning retry',linux,async()=>{
  const f=await fixture(false);let input;
  try{
    const lock=f.file+'.rotation.lock';fs.writeFileSync(lock,'',{mode:0o600});
    const script="import fs from 'node:fs';import path from 'node:path';const m=await import(process.argv[1]),legacy=await import(process.argv[2]),file=process.argv[3],binding=process.argv[4],prefix=path.join(path.dirname(file),legacy.clientKeyTemporaryPrefix(file));const unlink=fs.unlinkSync;fs.unlinkSync=p=>{if(String(p).startsWith(prefix))process.kill(process.pid,'SIGKILL');return unlink(p);};const chunks=[];for await(const chunk of process.stdin)chunks.push(chunk);const bytes=Buffer.concat(chunks);await m.applyClientPrivateProvisionLocked(file,binding,bytes);";
    const child=spawn('/usr/bin/flock',['--exclusive','--no-fork',lock,process.execPath,'--input-type=module','-e',script,moduleUrl,legacyUrl,f.file,f.legacy],{stdio:['pipe','ignore','ignore']});
    const done=completed(child);child.stdin.end(f.initial);assert.equal((await done).signal,'SIGKILL');
    assert.equal(fs.statSync(f.file).nlink,2);assert.equal(fs.readdirSync(f.fresh).filter(name=>name.endsWith('.tmp')).length,1);
    await assert.rejects(store.getPrivateClientPublicJwks(f.file,f.legacy));
    input=await codec.decodePrivateStore(f.initial);await store.provisionClientPrivateStore(f.file,input,f.legacy);
    assert.equal(fs.statSync(f.file).nlink,1);assert.equal(fs.readdirSync(f.fresh).filter(name=>name.endsWith('.tmp')).length,0);
    assert.equal((await store.selectPrivateClientSigningKey(f.file,f.legacy)).kid,f.kid);
  }finally{if(input)codec.clearPrivateStore(input);f.close();}
});

test('private worker refuses a mismatched configured legacy path without changing the store',linux,async()=>{
  const f=await fixture();try{
    const before=fs.readFileSync(f.file),worker=path.join(directory,'client-private-key-worker.js');
    const child=spawn('/usr/bin/flock',['--exclusive','--no-fork',f.file+'.rotation.lock',process.execPath,worker,'schedule',f.file,f.legacy+'.wrong'],{stdio:['ignore','pipe','ignore']});
    let output='';child.stdout.on('data',chunk=>{output+=chunk;});assert.equal((await completed(child)).code,1);assert.deepEqual(JSON.parse(output),{ok:false,code:'client_key_storage_unavailable'});
    assert.deepEqual(fs.readFileSync(f.file),before);before.fill(0);
  }finally{f.close();}
});

test('Linux private-store schedules serialize into one durable pending operation',linux,async()=>{
  const f=await fixture();try{
    const result=await Promise.all(Array.from({length:6},()=>store.schedulePrivateClientKeyRotation(f.file,f.legacy)));
    assert.equal(new Set(result.map(row=>row.rotation.id)).size,1);assert.ok(result.every(row=>row.kid===f.kid));
    const bytes=fs.readFileSync(f.file),state=await codec.decodePrivateStore(bytes);try{assert.equal(state.generation,'2');assert.ok(state.rings.EdDSA.pending);}finally{codec.clearPrivateStore(state);bytes.fill(0);}
    assert.equal((await store.getPrivateClientPublicJwks(f.file,f.legacy)).keys.length,2);
    assert.equal(fs.statSync(f.file+'.rotation.lock').mode&0o777,0o600);
  }finally{f.close();}
});

test('SIGKILL after opaque stage publication recovers the same pending key with a full delay',linux,async()=>{
  const f=await fixture();try{
    const lock=f.file+'.rotation.lock';fs.writeFileSync(lock,'',{mode:0o600});
    const code="const m=await import(process.argv[1]);await m.applyClientPrivateOperationLocked(process.argv[2],'schedule',process.argv[3],Date.now,phase=>{if(phase==='stage')process.kill(process.pid,'SIGKILL')});";
    const child=spawn('/usr/bin/flock',['--exclusive','--no-fork',lock,process.execPath,'--input-type=module','-e',code,moduleUrl,f.file,f.legacy],{stdio:'ignore'});
    assert.equal((await completed(child)).signal,'SIGKILL');
    const bytes=fs.readFileSync(f.file),state=await codec.decodePrivateStore(bytes);let id,kid;
    try{id=state.rings.EdDSA.pending.id;kid=state.rings.EdDSA.pending.key.publicJwk.kid;assert.equal(state.rings.EdDSA.pending.published_at,null);}finally{codec.clearPrivateStore(state);bytes.fill(0);}
    const before=Date.now(),recovered=await store.getPrivateClientKeyStatus(f.file,f.legacy);
    assert.equal(recovered.rotation.id,id);assert.equal(recovered.rotation.kid,kid);assert.equal(recovered.kid,f.kid);
    assert.ok(Date.parse(recovered.rotation.activate_after)>=before+300000);assert.equal(fs.readdirSync(f.fresh).filter(name=>name.endsWith('.tmp')).length,0);
  }finally{f.close();}
});

test('held private-store lock preserves signing availability and status later reconciles after release',linux,async()=>{
  const f=await fixture();let holder;
  try{
    const staged=await store.applyClientPrivateOperationLocked(f.file,'schedule',f.legacy,()=>Date.now()-400000);
    const lock=f.file+'.rotation.lock';fs.writeFileSync(lock,'',{mode:0o600});
    holder=spawn('/usr/bin/flock',['--exclusive','--no-fork',lock,process.execPath,'-e',"process.stdout.write('LOCKED\\n');setInterval(()=>{},1000)"],{stdio:['ignore','pipe','ignore']});
    const done=completed(holder);await new Promise((resolve,reject)=>{holder.once('error',reject);holder.stdout.once('data',resolve);});
    const start=performance.now(),selected=await store.selectPrivateClientSigningKey(f.file,f.legacy);assert.equal(selected.kid,f.kid);assert.ok(performance.now()-start<2000);
    await assert.rejects(store.getPrivateClientKeyStatus(f.file,f.legacy),error=>error.code==='client_key_rotation_unavailable');holder.kill('SIGTERM');await done;holder=undefined;
    assert.equal((await store.getPrivateClientKeyStatus(f.file,f.legacy)).kid,staged.rotation.kid);
  }finally{holder?.kill('SIGKILL');f.close();}
});

test('shared shutdown joins the admitted private-store worker and seals new mutation admission',linux,async()=>{
  const f=await fixture();let holder,service;
  try{
    const lock=f.file+'.rotation.lock';fs.writeFileSync(lock,'',{mode:0o600});
    holder=spawn('/usr/bin/flock',['--exclusive','--no-fork',lock,process.execPath,'-e',"process.stdout.write('LOCKED\\n');setInterval(()=>{},1000)"],{stdio:['ignore','pipe','ignore']});
    const holderDone=completed(holder);await new Promise((resolve,reject)=>{holder.once('error',reject);holder.stdout.once('data',resolve);});
    const script="import assert from 'node:assert/strict';const m=await import(process.argv[1]),legacy=await import(process.argv[2]);const running=m.schedulePrivateClientKeyRotation(process.argv[3],process.argv[4]);running.catch(()=>{});let settled=false;const stop=legacy.stopClientKeyWorkers().then(()=>{settled=true;});setTimeout(()=>{if(settled)process.exit(2);process.stdout.write('WAITING\\n');},80);await stop;await running;await assert.rejects(m.schedulePrivateClientKeyRotation(process.argv[3],process.argv[4]));process.stdout.write('DRAINED\\n');";
    service=spawn(process.execPath,['--input-type=module','-e',script,moduleUrl,legacyUrl,f.file,f.legacy],{stdio:['ignore','pipe','ignore']});
    const serviceDone=completed(service);let output='';service.stdout.on('data',chunk=>{output+=chunk.toString();});
    for(let i=0;i<200&&!output.includes('WAITING');i++){if(service.exitCode!==null)throw Error('Fixture exited early.');await new Promise(resolve=>setTimeout(resolve,10));}
    assert.ok(output.includes('WAITING'));holder.kill('SIGTERM');await holderDone;holder=undefined;
    assert.equal((await serviceDone).code,0);service=undefined;assert.ok(output.includes('DRAINED'));
  }finally{holder?.kill('SIGKILL');service?.kill('SIGKILL');f.close();}
});
