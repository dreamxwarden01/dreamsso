import fs from 'node:fs';
import path from 'node:path';
import {InitialProvisioner,ProvisioningError} from './pqc/provisioning.js';
import {generatePrivateSlot} from './pqc/privateStore.js';
import {compareAndSwapStateFile,readStateFile,stateDirectory} from './pqc/stateFile.js';
import {DurableState} from './pqc/durableState.js';
import {validateTrustFloor} from './pqc/policy.js';
import {validateClockFloor} from './pqc/linuxClock.js';
import {runtimeStatePaths} from './pqc/runtime.js';
let key,tool,stage='identity';
try{
 if(process.getuid()!==1000||!/^CapEff:\s+0+$/m.test(fs.readFileSync('/proc/self/status','utf8')))throw Error();
 stage='input';const chunks=[];for await(const part of process.stdin)chunks.push(part);
 const body=Buffer.concat(chunks);const input=JSON.parse(body.toString());body.fill(0);
 stage='construct';key=Buffer.from(input.key,'base64');input.key='';
 const io={read(file){stateDirectory(file);try{fs.lstatSync(file);}catch(error){if(error.code==='ENOENT')return null;throw error;}return readStateFile(file).bytes;},
  async compareAndSwap(file,expected,bytes){await compareAndSwapStateFile(file,expected,bytes);if(path.basename(file)===input.crashAfter)process.exit(77);}};
 tool=new InitialProvisioner({directory:input.directory,sealing:{mode:'aes-256-gcm',key},sample:()=>({...input.request.clockBaseline}),io,
  generateRoot:async()=>{const slot=await generatePrivateSlot('directory');fs.appendFileSync(path.join(input.directory,'generation-count'),'generated\n',{mode:0o600});if(input.crashGenerated)process.exit(77);return slot;}});
 stage='operation';let value;
 if(input.action==='prepare')value=await tool.prepareInitial(input.request);
 else if(input.action==='publish')value=await tool.publishInitial(input.request,input.pinFile,'classical-integrity-at-bootstrap');
 else if(input.action==='inspect')value=await tool.inspectInitial(input.request);
 else if(input.action==='frames'){
  const p=runtimeStatePaths(input.directory,input.request.issuer),binding={issuer:input.request.issuer,storeId:input.request.storeId};
  const publisher=new DurableState(p.publisher,{...binding,kind:'publisher-floor'},validateTrustFloor).read();
  const clock=new DurableState(p.clock,{...binding,kind:'clock-floor'},validateClockFloor).read();
  const receiver=new DurableState(p.receiver(input.request.peers[0].issuer),{issuer:input.request.peers[0].issuer,storeId:input.request.storeId,kind:'receiver-floor'},validateTrustFloor).read();
  value={publisher:publisher.generation,clock:clock.generation,receiver:receiver.generation,revision:publisher.value.revision};
 }else throw Error();
 process.stdout.write(JSON.stringify({ok:true,value})+'\n');
}catch(error){process.stdout.write(JSON.stringify({ok:false,stage,code:error instanceof ProvisioningError?error.code:'fixture_failed'})+'\n');process.exitCode=1;}
finally{tool?.close();key?.fill(0);}
