import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import ts from 'typescript';
import {canonicalJson} from '../../src/pqc/canonical.js';
const operationId='2a7b0df7-9e55-4eb1-b052-a3f5f1737373',file='/root-fixture/admission.json',parent=path.dirname(file);
const record=(phase='attest')=>({version:1,operationId,phase});
function fixture(){
 let nextInode=1,opens=0,closes=0,swap:(()=>void)|undefined;
 const stat=(ino:number,size:number)=>({dev:1,ino,uid:0,gid:0,mode:0o100444,nlink:1,size,mtimeMs:1,ctimeMs:1,isFile:()=>true,isDirectory:()=>false,isSymbolicLink:()=>false});
 const inode=(value:unknown)=>{const bytes=Buffer.from(typeof value==='string'?value:canonicalJson(value));return{bytes,stat:stat(nextInode++,bytes.length)};};
 let current=inode(record('drain'));
 const directory={...stat(100,0),mode:0o40755,isDirectory:()=>true,isFile:()=>false};
 const handles=new Map<number,{row:ReturnType<typeof inode>;offset:number}>();
 const mock={constants:fs.constants,
  lstatSync(name:string){assert([file,parent].includes(name));return{...(name===parent?directory:current.stat)};},realpathSync:(name:string)=>name,
  openSync(name:string){assert.equal(name,file);opens++;handles.set(opens,{row:current,offset:0});return opens;},
  fstatSync(fd:number){return{...handles.get(fd)!.row.stat};},
  readSync(fd:number,buffer:Buffer,offset:number,length:number){const h=handles.get(fd)!,size=Math.min(length,h.row.bytes.length-h.offset);h.row.bytes.copy(buffer,offset,h.offset,h.offset+size);h.offset+=size;
   if(size>0&&swap)swap();return size;},
  closeSync(fd:number){closes++;assert(handles.delete(fd));},
 };
 const exports:Record<string,any>={};const source=fs.readFileSync(new URL('../../src/pqc/migrationAdmission.ts',import.meta.url),'utf8');
 vm.runInNewContext(ts.transpileModule(source,{compilerOptions:{module:ts.ModuleKind.CommonJS,target:ts.ScriptTarget.ES2022,esModuleInterop:true}}).outputText,
  {exports,Buffer,TextDecoder,JSON,require:(id:string)=>{if(id==='node:fs')return mock;if(id==='node:path')return path;if(id==='./canonical.js')return{canonicalJson};throw Error('Unexpected reader import');}});
 const replace=(value:unknown)=>{current.stat.nlink=0;current.stat.ctimeMs++;current=inode(value);};
 return{read:()=>exports.readMigrationAdmission(file,operationId),setSwap(fn:()=>void){swap=fn;},replace,get current(){return current;},directory,get opens(){return opens;},get closes(){return closes;}};
}
test('atomic root phase rename discards old bytes and completely validates the new inode once',()=>{
 const f=fixture();let swaps=0;f.setSwap(()=>{if(swaps++===0)f.replace(record());});
 assert.equal(f.read().phase,'attest');assert.equal(f.opens,2);assert.equal(f.closes,2);
});
test('a second publication race is bounded and cannot yield mixed or stale authority',()=>{
 const f=fixture();f.setSwap(()=>f.replace(record()));assert.throws(f.read);assert.equal(f.opens,2);assert.equal(f.closes,2);
});
test('stable corruption, owner/mode/link/symlink and operation drift fail without retry',()=>{
 for(const change of [
  (f:ReturnType<typeof fixture>)=>f.replace('{broken'),
  (f:ReturnType<typeof fixture>)=>{f.current.stat.uid=1000;},
  (f:ReturnType<typeof fixture>)=>{f.current.stat.mode=0o100644;},
  (f:ReturnType<typeof fixture>)=>{f.current.stat.nlink=2;},
  (f:ReturnType<typeof fixture>)=>{f.current.stat.isFile=()=>false;f.current.stat.isSymbolicLink=()=>true;},
  (f:ReturnType<typeof fixture>)=>f.replace({...record(),operationId:'4578e47d-6649-4db4-86e7-48953a01f922'}),
 ]){const f=fixture();change(f);assert.throws(f.read);assert.equal(f.opens,1);assert.equal(f.closes,1);}
});
test('an unsafe replacement or changed parent is rejected; a safe-shaped corrupt replacement is reread then rejected',()=>{
 for(const mode of ['owner','symlink','parent','corrupt'] as const){const f=fixture();let swaps=0;
  f.setSwap(()=>{if(swaps++!==0)return;f.replace(mode==='corrupt'?'invalid-json':record());
   if(mode==='owner')f.current.stat.uid=1000;
   if(mode==='symlink'){f.current.stat.isFile=()=>false;f.current.stat.isSymbolicLink=()=>true;}
   if(mode==='parent')f.directory.mode=0o40777;
  });assert.throws(f.read);assert.equal(f.opens,mode==='corrupt'?2:1);assert.equal(f.closes,f.opens);
 }
});
