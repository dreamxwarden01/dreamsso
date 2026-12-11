import fs from 'node:fs';
import path from 'node:path';
import {spawn} from 'node:child_process';
import {randomBytes,randomUUID} from 'node:crypto';
import assert from 'node:assert/strict';
import {fileURLToPath} from 'node:url';
import {generatePrivateSlot} from './pqc/privateStore.js';
const root=fs.mkdtempSync('/tmp/pq-provision-native-');fs.chmodSync(root,0o755);
const worker=fileURLToPath(new URL('./provisioning-native-worker.mjs',import.meta.url));
let checks=0,phase='start';
function check(actual,expected){assert.equal(actual,expected);checks++;}
function mode(file,value){const owner=fs.statSync(file);fs.chownSync(file,0,0);fs.chmodSync(file,value);fs.chownSync(file,owner.uid,owner.gid);}
async function fixture(){
 const directory=path.join(root,randomUUID());fs.mkdirSync(directory,{mode:0o700});fs.chownSync(directory,1000,1000);
 const key=randomBytes(32),peer=await generatePrivateSlot('directory');const publicKey=peer.publicJwk;peer.privateDer.fill(0);
 const request={version:1,issuer:'account',storeId:randomUUID(),operationId:randomUUID(),origin:'https://account.synthetic.invalid',peers:[{issuer:'https://sso.synthetic.invalid',origin:'https://sso.synthetic.invalid'}],sealingMode:'aes-256-gcm',clockBaseline:{bootId:'11111111-1111-4111-8111-111111111111',monotonicMs:1000,wallTimeMs:1800000000000,rtcTimeMs:1800000000000}};
 const pinFile=path.join(root,randomUUID()+'.json');
 const run=(action,patch={})=>new Promise((resolve,reject)=>{
  const child=spawn(process.execPath,[worker],{uid:1000,gid:1000,env:{PATH:'/usr/local/bin:/usr/bin:/bin'},stdio:['pipe','pipe','pipe']});let stdout='',stderr='';
  child.stdout.on('data',bytes=>{stdout+=bytes;if(stdout.length>32768)child.kill('SIGKILL');});child.stderr.on('data',bytes=>{stderr+=bytes;if(stderr.length>2048)child.kill('SIGKILL');});
  child.once('error',reject);child.once('close',code=>{check(stderr,'');resolve({code,reply:stdout?JSON.parse(stdout):null});});
  child.stdin.on('error',()=>{});child.stdin.end(JSON.stringify({directory,pinFile,request,key:key.toString('base64'),action,...patch}));
 });
 function pin(anchor){const config={version:1,issuer:request.issuer,storeId:request.storeId,ownAnchor:anchor,peers:[{...request.peers[0],anchor:{issuer:request.peers[0].issuer,epoch:'1',publicKey}}],privateSealing:'aes-256-gcm',bootstrapAssurance:'classical-integrity-at-bootstrap'};fs.writeFileSync(pinFile,JSON.stringify(config),{mode:0o444});}
 const count=()=>{try{return fs.readFileSync(path.join(directory,'generation-count'),'utf8').trim().split('\n').length;}catch(error){if(error.code==='ENOENT')return 0;throw error;}};
 return{directory,key,request,pinFile,run,pin,count,close(){key.fill(0);}};
}
try{
 // Real child processes compete through the actual flock/CAS writer.
 phase='concurrent';const f=await fixture();try{
  const outcomes=await Promise.all([f.run('prepare'),f.run('prepare')]);if(outcomes.filter(value=>value.code===0).length!==1)process.stdout.write(JSON.stringify({probe:'concurrent',outcomes:outcomes.map(value=>({exit:value.code,stage:value.reply?.stage,code:value.reply?.code}))})+'\n');check(outcomes.filter(value=>value.code===0).length,1);check(f.count(),1);
  const ready=await f.run('prepare');check(ready.code,0);f.pin(ready.reply.value.anchor);
  // A service-owned pin file is not allowed to grant itself trust.
  fs.chownSync(f.pinFile,1000,1000);let wrong=await f.run('publish');check(wrong.reply.code,'provision_pins_invalid');check(fs.existsSync(path.join(f.directory,'purpose.bin')),false);
  fs.chownSync(f.pinFile,0,0);
  const published=await f.run('publish');check(published.code,0);check((await f.run('inspect')).reply.value.phase,'published');
  const frames=await f.run('frames');check(frames.reply.value.publisher,'0');check(frames.reply.value.clock,'0');check(frames.reply.value.receiver,'0');check(frames.reply.value.revision,'0');
  check((await f.run('publish')).code,0);check(f.count(),1);
  const changed=await f.run('prepare',{request:{...f.request,origin:'https://different.invalid'}});check(changed.reply.code,'provision_conflict');check(f.count(),1);
 }finally{f.close();}
 for(const crash of ['claim','generated','prepared','clock','purpose']){
  phase='crash-'+crash;
  const f=await fixture();try{
   if(crash==='clock'||crash==='purpose'){
    const ready=await f.run('prepare');f.pin(ready.reply.value.anchor);
    check((await f.run('publish',{crashAfter:crash==='clock'?'clock-floor.json':'purpose.bin'})).code,77);
    check((await f.run('publish')).code,0);check((await f.run('inspect')).reply.value.phase,'published');check(f.count(),1);
   }else{
    const fault=crash==='claim'?{crashAfter:'provision-intent.json'}:crash==='prepared'?{crashAfter:'provision-prepared.bin'}:{crashGenerated:true};
    check((await f.run('prepare',fault)).code,77);
    const retry=await f.run('prepare');check(retry.code,crash==='prepared'?0:1);
    if(crash!=='prepared')check(retry.reply.code,'provision_incomplete');
    check(f.count(),crash==='claim'?0:1);
   }
  }finally{f.close();}
 }
 phase='permissions';const invalid=await fixture();try{
  phase='permissions-mode';mode(invalid.directory,0o750);const modeResult=await invalid.run('prepare');if(modeResult.reply?.code!=='provision_unavailable')process.stdout.write(JSON.stringify({probe:phase,exit:modeResult.code,code:modeResult.reply?.code})+'\n');check(modeResult.reply.code,'provision_unavailable');check(invalid.count(),0);mode(invalid.directory,0o700);
  phase='permissions-owner';fs.chownSync(invalid.directory,0,0);const owner=await invalid.run('prepare');if(owner.reply?.code!=='provision_unavailable')process.stdout.write(JSON.stringify({probe:phase,exit:owner.code,code:owner.reply?.code})+'\n');check(owner.reply.code,'provision_unavailable');check(invalid.count(),0);fs.chownSync(invalid.directory,1000,1000);
  phase='permissions-leaf';const ready=await invalid.run('prepare');if(ready.code!==0)process.stdout.write(JSON.stringify({probe:phase,exit:ready.code,code:ready.reply?.code})+'\n');check(ready.code,0);const file=path.join(invalid.directory,'provision-prepared.bin');mode(file,0o644);check((await invalid.run('inspect')).reply.code,'provision_unavailable');check(invalid.count(),1);
 }finally{invalid.close();}
 process.stdout.write(JSON.stringify({ok:true,checks,node:process.versions.node,serviceUid:1000,synthetic:true})+'\n');
}catch{process.stdout.write(JSON.stringify({ok:false,phase,checks})+'\n');process.exitCode=1;}finally{try{fs.rmSync(root,{recursive:true,force:true});}catch{process.stdout.write(JSON.stringify({ok:false,phase:'cleanup'})+'\n');process.exitCode=1;}}
