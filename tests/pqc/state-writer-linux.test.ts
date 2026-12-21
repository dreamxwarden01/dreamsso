import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {spawn} from 'node:child_process';
import {tracingChannel} from 'node:diagnostics_channel';
import {once} from 'node:events';
import {compareAndSwapStateFile,readStateFile,stopStateWriters} from '../../src/pqc/stateFile.js';
import {DurableState} from '../../src/pqc/durableState.js';

async function fixture(run:(file:string)=>Promise<void>){
 const parent=fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()),'pq-worker-test-'));fs.chmodSync(parent,0o700);
 try{await run(path.join(parent,'state.bin'));}finally{fs.rmSync(parent,{recursive:true,force:true});}
}
const linux=process.platform==='linux';
test('flock and its worker receive an empty environment even with parent coverage enabled',{skip:!linux},()=>fixture(async file=>{
 const channel=tracingChannel('child_process.spawn').start;
 const counts:number[]=[];
 // Count the final entries after Node normalizes spawn options. Never record their contents.
 function observe(message:unknown){
  const {options}=message as {options:{file:string,envPairs:string[]}};
  if(options.file==='/usr/bin/flock')counts.push(options.envPairs.length);
 }
 const previous=process.env.NODE_V8_COVERAGE;
 channel.subscribe(observe);
 try{
  process.env.NODE_V8_COVERAGE=path.join(path.dirname(file),'synthetic-coverage');
  await compareAndSwapStateFile(file,null,Buffer.from('initial'));
  assert.deepEqual(counts,[0]);
  assert.equal(readStateFile(file).bytes.toString(),'initial');
 }finally{
  channel.unsubscribe(observe);
  if(previous===undefined)delete process.env.NODE_V8_COVERAGE;
  else process.env.NODE_V8_COVERAGE=previous;
 }
}));

test('actual flock worker serializes competing CAS updates without dropping or replacing another writer',{skip:!linux},()=>fixture(async file=>{
 await compareAndSwapStateFile(file,null,Buffer.from('initial'));
 const first=readStateFile(file);
 const results=await Promise.allSettled(Array.from({length:8},(_,i)=>compareAndSwapStateFile(file,first.digest,Buffer.from('next-'+i))));
 assert.equal(results.filter(r=>r.status==='fulfilled').length,1);
 for(const result of results)if(result.status==='rejected')assert.equal(result.reason.code,'state_conflict');
 const current=readStateFile(file);
 await Promise.all(Array.from({length:4},()=>compareAndSwapStateFile(file,first.digest,current.bytes)));
 assert.equal(readStateFile(file).digest,current.digest);
 assert.equal(fs.statSync(file+'.lock').mode&0o777,0o600);
}));

test('lock contention is unavailable; releasing the same persistent lock permits an exact retry',{skip:!linux},()=>fixture(async file=>{
 await compareAndSwapStateFile(file,null,Buffer.from('initial'));const before=readStateFile(file);
 const holder=spawn('/usr/bin/flock',['--exclusive','--no-fork',file+'.lock',process.execPath,'-e',"process.stdout.write('ready');setInterval(()=>{},1000)"],{stdio:['ignore','pipe','pipe']});
 try{
  await once(holder.stdout!,'data');
  await assert.rejects(compareAndSwapStateFile(file,before.digest,Buffer.from('updated')),error=>(error as any).code==='state_unavailable');
  assert.equal(readStateFile(file).digest,before.digest);
 }finally{const closed=once(holder,'close');holder.kill('SIGTERM');await closed;}
 await compareAndSwapStateFile(file,before.digest,Buffer.from('updated'));
 assert.equal(readStateFile(file).bytes.toString(),'updated');
}));

test('durable floor records bind purpose and issuer, and missing floors never become generation zero',{skip:!linux},()=>fixture(async file=>{
 const validate=(v:unknown)=>{if(!v||typeof v!=='object'||Object.keys(v).length!==1||typeof (v as any).revision!=='string')throw Error();return{revision:(v as any).revision as string};};
 const binding={issuer:'synthetic-issuer',storeId:'synthetic-store',kind:'receiver-floor' as const};
 const state=new DurableState(file,binding,validate);
 assert.throws(()=>state.read());await state.provision({revision:'0'});
 assert.equal(await state.compareAndSwap('0',{revision:'1'}),true);
 assert.equal(await state.compareAndSwap('0',{revision:'2'}),false);
 assert.deepEqual(state.read().value,{revision:'1'});
 assert.throws(()=>new DurableState(file,{...binding,issuer:'other'},validate).read());
 assert.throws(()=>new DurableState(file,{...binding,kind:'publisher-floor'},validate).read());
 await assert.rejects(state.provision({revision:'0'}));
 fs.unlinkSync(file);assert.throws(()=>state.read());
}));

test('shutdown seals admission after all real child writers settle',{skip:!linux},()=>fixture(async file=>{
 const pending=compareAndSwapStateFile(file,null,Buffer.from('last'));
 await stopStateWriters();await pending;
 await assert.rejects(compareAndSwapStateFile(file,null,Buffer.from('last')));
 assert.equal(readStateFile(file).bytes.toString(),'last');
}));
