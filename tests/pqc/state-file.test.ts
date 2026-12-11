import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {createHash,randomUUID} from 'node:crypto';
import {readStateFile,replaceStateFileLocked,StateFileError,encodeStateUpdate,decodeStateUpdate} from '../../src/pqc/stateFile.js';

function fixture(run:(file:string)=>void){
 const parent=fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()),'pq-state-test-'));fs.chmodSync(parent,0o700);
 try{run(path.join(parent,'state.bin'));}finally{fs.rmSync(parent,{recursive:true,force:true});}
}
const rejected=(fn:()=>unknown)=>assert.throws(fn,error=>error instanceof StateFileError);

test('IPC input commits to exact payload length and digest before any publication',()=>{
 const bytes=Buffer.from('synthetic private input'),frame=encodeStateUpdate(null,bytes);
 assert.deepEqual(decodeStateUpdate(frame),{expected:null,bytes});
 for(let length=0;length<frame.length;length++)rejected(()=>decodeStateUpdate(frame.subarray(0,length)));
 rejected(()=>decodeStateUpdate(Buffer.concat([frame,Buffer.from('x')])));
 const changed=Buffer.from(frame);changed[changed.length-1]^=1;rejected(()=>decodeStateUpdate(changed));
 const replacement=encodeStateUpdate('a'.repeat(64),bytes);assert.equal(decodeStateUpdate(replacement).expected,'a'.repeat(64));
});

test('exclusive publication, exact retry and compare-and-swap preserve concurrent updates',()=>fixture(file=>{
 const a=Buffer.from('fixture A'),b=Buffer.from('fixture B'),c=Buffer.from('fixture C');
 replaceStateFileLocked(file,null,a);const first=readStateFile(file);
 assert.equal(first.bytes.toString(),'fixture A');assert.equal(fs.statSync(file).mode&0o777,0o600);
 replaceStateFileLocked(file,null,a);assert.equal(readStateFile(file).witness.ino,first.witness.ino);
 rejected(()=>replaceStateFileLocked(file,null,b));
 replaceStateFileLocked(file,first.digest,b);
 rejected(()=>replaceStateFileLocked(file,first.digest,c));assert.equal(readStateFile(file).bytes.toString(),'fixture B');
 replaceStateFileLocked(file,first.digest,b);assert.equal(readStateFile(file).bytes.toString(),'fixture B');
}));

test('unsafe file, parent, links and missing state never fall back',()=>fixture(file=>{
 const value=Buffer.from('fixture');rejected(()=>readStateFile(file));
 replaceStateFileLocked(file,null,value);fs.chmodSync(file,0o644);rejected(()=>readStateFile(file));
 fs.chmodSync(file,0o600);fs.linkSync(file,file+'.other');rejected(()=>readStateFile(file));
 fs.unlinkSync(file+'.other');fs.chmodSync(path.dirname(file),0o755);rejected(()=>readStateFile(file));
 fs.chmodSync(path.dirname(file),0o700);fs.renameSync(file,file+'.actual');fs.symlinkSync(file+'.actual',file);rejected(()=>readStateFile(file));
}));

test('an interrupted first hard-link publish is repaired only for exact bytes and owned temporary name',()=>fixture(file=>{
 const prefix='.pq-state-'+createHash('sha256').update(file).digest('hex').slice(0,24)+'-';
 const temporary=path.join(path.dirname(file),prefix+randomUUID()+'.tmp');
 fs.writeFileSync(temporary,'same',{mode:0o600});fs.linkSync(temporary,file);
 rejected(()=>readStateFile(file));rejected(()=>replaceStateFileLocked(file,null,Buffer.from('different')));
 assert.equal(fs.statSync(file).nlink,2);
 replaceStateFileLocked(file,null,Buffer.from('same'));
 assert.equal(fs.statSync(file).nlink,1);assert.equal(fs.existsSync(temporary),false);assert.equal(readStateFile(file).bytes.toString(),'same');
}));

test('unattributable hard links are left untouched',()=>fixture(file=>{
 const other=file+'.unrelated';fs.writeFileSync(other,'same',{mode:0o600});fs.linkSync(other,file);
 rejected(()=>replaceStateFileLocked(file,null,Buffer.from('same')));
 assert.equal(fs.statSync(file).nlink,2);assert.equal(fs.existsSync(other),true);
}));

test('read-side fsync failure latches this process and cannot be cleared by a later successful flush',async()=>{
 const isolated=await import(new URL('../../src/pqc/stateFile.ts?fault='+randomUUID(),import.meta.url).href);
 fixture(file=>{
  isolated.replaceStateFileLocked(file,null,Buffer.from('visible floor'));
  const original=fs.fsyncSync;let directoryFlushes=0;
  try{
   fs.fsyncSync=(fd:number)=>{if(fs.fstatSync(fd).isDirectory()){directoryFlushes++;throw Error('synthetic fsync uncertainty');}original(fd);};
   assert.throws(()=>isolated.readStateFile(file),(error:any)=>error.code==='state_io_fault');assert.equal(directoryFlushes,1);
  }finally{fs.fsyncSync=original;}
  assert.equal(isolated.stateIoFaulted(),true);
  assert.throws(()=>isolated.readStateFile(file),(error:any)=>error.code==='state_io_fault');
  assert.throws(()=>isolated.replaceStateFileLocked(file,null,Buffer.from('visible floor')),(error:any)=>error.code==='state_io_fault');
 });
});

test('unchanged durable bytes avoid repeat flushes; a changed inode or content must flush again',()=>fixture(file=>{
 replaceStateFileLocked(file,null,Buffer.from('first'));
 const original=fs.fsyncSync;let flushes=0;
 try{
  fs.fsyncSync=(fd:number)=>{flushes++;original(fd);};
  readStateFile(file);assert.equal(flushes,2);
  readStateFile(file);readStateFile(file);assert.equal(flushes,2);
  fs.writeFileSync(file,'other');readStateFile(file);assert.equal(flushes,4);
  const replacement=file+'.replacement';fs.writeFileSync(replacement,'other',{mode:0o600});fs.renameSync(replacement,file);
  readStateFile(file);assert.equal(flushes,6);
  fs.chmodSync(file,0o644);rejected(()=>readStateFile(file));
 }finally{fs.fsyncSync=original;}
}));

test('locked writes remove only their own abandoned single-link temporary files',()=>fixture(file=>{
 replaceStateFileLocked(file,null,Buffer.from('initial'));const before=readStateFile(file);
 const marker='.pq-state-'+createHash('sha256').update(file).digest('hex').slice(0,24)+'-';
 const name=()=>path.join(path.dirname(file),marker+randomUUID()+'.tmp');
 const abandoned=name(),wrongMode=name(),linked=name(),symlink=name(),foreign=file+'.foreign';
 fs.writeFileSync(abandoned,'discarded synthetic input',{mode:0o600});
 fs.writeFileSync(wrongMode,'leave',{mode:0o644});fs.writeFileSync(linked,'leave',{mode:0o600});fs.linkSync(linked,linked+'.second');
 fs.writeFileSync(foreign,'leave',{mode:0o600});fs.symlinkSync(foreign,symlink);
 readStateFile(file);assert.equal(fs.existsSync(abandoned),true,'read paths must not clean');
 replaceStateFileLocked(file,before.digest,Buffer.from('next'));
 assert.equal(fs.existsSync(abandoned),false);for(const remaining of [wrongMode,linked,symlink,foreign])assert.equal(fs.lstatSync(remaining).isSymbolicLink()||fs.existsSync(remaining),true);
 assert.equal(readStateFile(file).bytes.toString(),'next');
}));


test('ordinary unsafe mode and stale CAS failures do not create an I/O alarm',async()=>{
 const isolated=await import(new URL('../../src/pqc/stateFile.ts?ordinary='+randomUUID(),import.meta.url).href);
 fixture(file=>{
  isolated.replaceStateFileLocked(file,null,Buffer.from('old'));const current=isolated.readStateFile(file);
  assert.throws(()=>isolated.replaceStateFileLocked(file,'a'.repeat(64),Buffer.from('new')),(error:any)=>error.code==='state_conflict');
  assert.equal(isolated.stateIoFaulted(),false);fs.chmodSync(file,0o644);
  assert.throws(()=>isolated.readStateFile(file),(error:any)=>error.code==='state_unavailable');assert.equal(isolated.stateIoFaulted(),false);
  fs.chmodSync(file,0o600);assert.equal(isolated.readStateFile(file).digest,current.digest);
 });
});

test('EIO during a read becomes only the fixed alarm code and forbids later cached reads',async()=>{
 const isolated=await import(new URL('../../src/pqc/stateFile.ts?readfault='+randomUUID(),import.meta.url).href);
 fixture(file=>{
  isolated.replaceStateFileLocked(file,null,Buffer.from('old'));isolated.readStateFile(file);
  const original=fs.readSync;
  try{fs.readSync=(()=>{throw Object.assign(Error('private path must not escape'),{code:'EIO'});}) as typeof fs.readSync;
   assert.throws(()=>isolated.readStateFile(file),(error:any)=>error.code==='state_io_fault'&&error.message==='state_io_fault');
  }finally{fs.readSync=original;}
  assert.equal(isolated.stateIoFaulted(),true);assert.throws(()=>isolated.readStateFile(file),(error:any)=>error.code==='state_io_fault');
 });
});
