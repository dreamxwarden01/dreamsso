import assert from 'node:assert/strict';
import {spawn} from 'node:child_process';
import {once} from 'node:events';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {PassThrough} from 'node:stream';
import test from 'node:test';
import {fileURLToPath} from 'node:url';
import {OPERATOR_MAX_INPUT_BYTES,safeOperatorError} from '../../src/pqc/operatorCli.js';
import {readOperatorInput} from '../../src/pqc/operatorMain.js';
import {loadRuntimeTrustConfig,validateRuntimeTrustConfig} from '../../src/pqc/runtimeConfig.js';

const source=fileURLToPath(new URL('../../src/',import.meta.url));
const transition=path.join(source,'scripts','pqc-root-transition.ts');
const operator=path.join(source,'pqcOperator.ts');
const peer=path.join(source,'scripts','pqc-peer.ts');

function workspace(t:test.TestContext){
  const dir=fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()),'pq-cli-test-'));
  t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));
  return dir;
}

async function invoke(cwd:string,args:string[],stdin:'eof'|'held'|'oversize'){
  const child=spawn(process.execPath,['--import',import.meta.resolve('tsx'),...args],{
    cwd,env:{TSX_DISABLE_CACHE:'1'},timeout:20_000,killSignal:'SIGKILL',
  });
  let out='',err='';
  child.stdout.setEncoding('utf8').on('data',chunk=>{out+=chunk;});
  child.stderr.setEncoding('utf8').on('data',chunk=>{err+=chunk;});
  const closed=once(child,'close');
  if(stdin==='eof')child.stdin.end();
  // The launcher must return even when its caller never closes the pipe.
  if(stdin==='oversize')child.stdin.write(Buffer.alloc(OPERATOR_MAX_INPUT_BYTES+1,65));
  const [code,signal]=await closed;
  assert.equal(signal,null,'the child must exit by itself');
  return {code,out,err};
}

test('the root transition command runs through both directory and file links and is inert on import',async t=>{
  const dir=workspace(t);
  fs.symlinkSync(source,path.join(dir,'current'),'dir');
  const link=path.join(dir,'transition.ts');
  fs.symlinkSync(transition,link,'file');
  for(const entry of [transition,path.join(dir,'current','scripts','pqc-root-transition.ts'),link]){
    const result=await invoke(dir,[entry],'eof');
    assert.equal(result.code,1);
    assert.equal(result.out,'');
    assert.match(result.err,/^Root transition refused\.[^\n]+\n$/);
  }
  const href=new URL('../../src/scripts/pqc-root-transition.ts',import.meta.url).href;
  const evaluate='await import('+JSON.stringify(href)+')';
  assert.deepEqual(await invoke(dir,['--input-type=module','-e',evaluate],'eof'),{code:0,out:'',err:''});
});

test('all operator entry points exit on input timeout with their caller still connected',async t=>{
  const dir=workspace(t);
  await Promise.all([operator,peer,transition].map(async entry=>{
    const {code,out,err}=await invoke(dir,[entry],'held');
    assert.equal(code,1);
    if(entry===transition){
      assert.equal(out,'');
      assert.match(err,/^Root transition refused\.[^\n]+\n$/);
    }else{
      assert.equal(err,'');
      const reply=JSON.parse(out);
      assert.equal(reply.ok,false);
      assert.equal(reply.error,'operator_input_unavailable');
    }
  }));
});

test('oversized input releases CLI stdin but leaves a supplied stream open for its owner',async t=>{
  const {code,out,err}=await invoke(workspace(t),[operator],'oversize');
  assert.equal(code,1);
  assert.equal(err,'');
  assert.deepEqual(JSON.parse(out),{version:1,ok:false,error:'operator_input_unavailable'});
  const pipe=new PassThrough();
  t.after(()=>{pipe.destroy();});
  const reading=readOperatorInput(pipe);
  pipe.write(Buffer.alloc(OPERATOR_MAX_INPUT_BYTES+1,65));
  await assert.rejects(reading,/operator_input_unavailable/);
  assert.equal(pipe.destroyed,false);
  assert.equal(pipe.isPaused(),true);
  for(const name of ['data','end','error'])assert.equal(pipe.listenerCount(name),0);
});

test('operator diagnoses trust file errors without echoing input or arbitrary trust codes',t=>{
  const missing=path.join(workspace(t),'missing-parent','trust.json');
  assert.throws(()=>loadRuntimeTrustConfig(missing),error=>safeOperatorError(error)==='trust_config_unavailable');
  assert.throws(()=>loadRuntimeTrustConfig('relative'),error=>safeOperatorError(error)==='trust_config_path');
  assert.throws(()=>validateRuntimeTrustConfig({}),error=>safeOperatorError(error)==='trust_config_shape');
  for(const code of ['trust_config_invalid','trust_config_permissions','trust_config_changed','trust_peer_duplicate'])
    assert.equal(safeOperatorError({code,message:missing}),code);
  for(const code of ['trust_unlisted','trust_config_unknown','trust_config_path\n','trust_config_path:'+missing])
    assert.equal(safeOperatorError({code,message:missing}),'operator_unavailable');
});

test('malformed trust files have a different diagnostic from unavailable files',t=>{
  const dir=workspace(t),file=path.join(dir,'trust.json');
  fs.writeFileSync(file,'{"invalid":"synthetic fragment"',{mode:0o444});
  // Only these fixture inodes stand in for a root-owned read-only mount.
  if(process.getuid?.()!==0){
    const mount=[dir,file].map(name=>fs.lstatSync(name));
    for(const method of ['lstatSync','fstatSync'] as const){
      const original=fs[method];
      t.mock.method(fs,method,(...args:unknown[])=>{
        const stat=Reflect.apply(original,fs,args);
        if(stat && mount.some(s=>s.dev===stat.dev && s.ino===stat.ino))stat.uid=0;
        return stat;
      });
    }
  }
  assert.throws(()=>loadRuntimeTrustConfig(file),error=>safeOperatorError(error)==='trust_config_invalid');
  fs.chmodSync(file,0o600);
  assert.throws(()=>loadRuntimeTrustConfig(file),error=>safeOperatorError(error)==='trust_config_permissions');
});
