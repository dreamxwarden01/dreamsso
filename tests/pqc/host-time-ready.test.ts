import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {validateHostTimeReady,assertHostTimeReady} from '../../src/pqc/hostTimeReady.js';
const boot='11111111-1111-4111-8111-111111111111';
const marker={version:1,bootId:boot,monotonicMs:1000,wallTimeMs:1_800_000_000_000,source:'chrony-waitsync',maxCorrectionMs:10,maxSkewPpm:100};
const now={bootId:boot,monotonicMs:2000,wallTimeMs:1_800_000_001_000,rtcTimeMs:1_800_000_001_000};
test('boot-time admission accepts only the trusted shape and an unchanged synchronized clock line',()=>{
 assert.equal(validateHostTimeReady(marker,now).bootId,boot);
 for(const value of [{...marker,version:2},{...marker,source:'self'},{...marker,maxCorrectionMs:1000},{...marker,extra:true}])assert.throws(()=>validateHostTimeReady(value,now));
 for(const value of [{...now,bootId:'22222222-2222-4222-8222-222222222222'},{...now,monotonicMs:999},{...now,wallTimeMs:now.wallTimeMs+2500,rtcTimeMs:now.wallTimeMs+2500},{...now,wallTimeMs:now.wallTimeMs-2500,rtcTimeMs:now.wallTimeMs-2500},{...now,rtcTimeMs:now.rtcTimeMs-11000}])assert.throws(()=>validateHostTimeReady(marker,value));
});
test('suspend advances boot time and wall together; a frozen boot-time estimate cannot extend admission',()=>{
 const duration=8*3600_000;
 assert.equal(validateHostTimeReady(marker,{...now,monotonicMs:now.monotonicMs+duration,wallTimeMs:now.wallTimeMs+duration,rtcTimeMs:now.rtcTimeMs+duration}).bootId,boot);
 assert.throws(()=>validateHostTimeReady(marker,{...now,wallTimeMs:now.wallTimeMs+duration,rtcTimeMs:now.rtcTimeMs+duration}));
});
test('missing and application-owned time-ready files cannot authorize startup',()=>{
 const dir=fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(),'pq-time-ready-'))),file=path.join(dir,'ready.json');
 try{assert.throws(()=>assertHostTimeReady(file,()=>now));fs.writeFileSync(file,JSON.stringify(marker)+'\n',{mode:0o444});
  if(process.getuid?.()!==0)assert.throws(()=>assertHostTimeReady(file,()=>now));
  fs.chmodSync(dir,0o777);assert.throws(()=>assertHostTimeReady(file,()=>now));
 }finally{fs.rmSync(dir,{recursive:true,force:true});}
});
