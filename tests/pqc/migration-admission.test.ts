import test from 'node:test';
import assert from 'node:assert/strict';
import {createMigrationAdmission,validateMigrationAdmission,type MigrationAdmissionRecord} from '../../src/pqc/migrationAdmission.js';
const operationId='2a7b0df7-9e55-4eb1-b052-a3f5f1737373';
const released=():MigrationAdmissionRecord=>({version:1,operationId,phase:'released',release:{operationId,receiptDigest:'a'.repeat(64),complete:true,hasFailure:false}});
const delay=()=>new Promise(resolve=>setTimeout(resolve,65));
function fixture(service:'sso'|'account'|'videosite'|'dreamproxy'='sso'){
 let record:MigrationAdmissionRecord={version:1,operationId,phase:'drain'},broken=false;
 const gate=createMigrationAdmission(service,{env:{PQC_MIGRATION_OPERATION:operationId},pollMs:50,read:()=>{if(broken)throw Error('unreadable');return validateMigrationAdmission(record,operationId);}});
 const request=(method:string,url:string)=>{let status=200,body='';const blocked=gate.handle({method,url} as any,{set statusCode(value:number){status=value;},setHeader(){},end(value:string){body=value;}} as any);return{blocked,status,body};};
 return{gate,request,set(value:MigrationAdmissionRecord){record=value;},break(){broken=true;}};
}
test('root operation record rejects replay, extra fields and fabricated incomplete release',()=>{
 for(const value of [{version:1,operationId:'4578e47d-6649-4db4-86e7-48953a01f922',phase:'attest'}, {...released(),untrusted:true}, {...released(),release:{...released().release,hasFailure:true}}, {...released(),release:{...released().release,complete:false}}, {...released(),release:{...released().release,receiptDigest:'x'}}])assert.throws(()=>validateMigrationAdmission(value,operationId));
 assert.throws(()=>createMigrationAdmission('sso',{env:{PQC_MIGRATION_FILE:'/unavailable'}}));
});
test('held admission permits only exact protocol routes and never starts domain work',async()=>{
 for(const service of ['sso','account','videosite','dreamproxy'] as const){const f=fixture(service);let runs=0;await f.gate.startBusiness(()=>{runs++;},()=>{});
  assert.equal(f.request('GET','/pq-directory/v2/jwks').blocked,false);
  assert.equal(f.request('GET','/pq-directory/v2/jwks?x=1').blocked,true);
  assert.equal(f.request('POST','/pq-directory/v2/jwks').blocked,true);
  assert.equal(f.request('POST','/pq-directory/v2/challenge').blocked,true);
  assert.equal(f.request('GET','/healthz').blocked,false);assert.equal(f.request('POST','/pq-directory/v1/readiness').blocked,false);
  for(const [method,url] of [['GET','/healthz?x=1'],['HEAD','/healthz'],['POST','/token'],['GET','/admin'],['POST','/pq-directory/v1/readiness/'],['GET','/HEALTHZ']])assert.equal(f.request(method!,url!).blocked,true);
  f.set({version:1,operationId,phase:'attest'});assert.equal(f.request('POST','/backchannel/events').blocked,true);assert.equal(f.request('POST','/backchannel/access-state/v2').blocked,service!=='sso');
  await delay();assert.equal(runs,0);f.gate.stop();}
});
test('release starts work exactly once and HTTP remains held until actual startup settlement',async()=>{
 const f=fixture();let runs=0,complete!:()=>void;const work=new Promise<void>(resolve=>complete=resolve);
 await f.gate.startBusiness(async()=>{runs++;await work;},()=>assert.fail('unexpected fault'));f.set(released());await delay();
 assert.equal(runs,1);assert.equal(f.request('GET','/business').blocked,true);assert.equal(f.request('GET','/healthz').status,503);assert.equal(f.request('GET','/readyz').status,503);complete();await delay();
 assert.equal(f.request('GET','/business').blocked,false);assert.equal(f.request('GET','/healthz').blocked,false);await delay();assert.equal(runs,1);f.gate.stop();
});
test('unreadable or re-held released record latches failure and requests shutdown once',async()=>{
 for(const broken of [false,true]){const f=fixture();let faults=0;await f.gate.startBusiness(()=>{},()=>faults++);f.set(released());await delay();
  if(broken)f.break();else f.set({version:1,operationId,phase:'drain'});await delay();assert.equal(f.request('GET','/business').blocked,true);assert.equal(faults,1);
  f.set(released());await delay();assert.equal(f.request('GET','/business').blocked,true);assert.equal(faults,1);f.gate.stop();}
});
test('failed phase does not admit health and startup failure never opens business',async()=>{
 const f=fixture();let faults=0;f.set({version:1,operationId,phase:'failed'});assert.equal(f.request('GET','/healthz').blocked,true);
 await f.gate.startBusiness(()=>{throw Error('private detail');},()=>faults++);f.set(released());await delay();assert.equal(faults,1);assert.equal(f.request('GET','/business').body,'{"error":"migration_hold"}');f.gate.stop();
});
test('unconfigured deployment retains ordinary startup and stopping waits for actual work',async()=>{
 const gate=createMigrationAdmission('account',{env:{}});let count=0;await gate.startBusiness(()=>{count++;},()=>{});assert.equal(count,1);assert.equal(gate.held(),false);gate.stop();await gate.settle();
});

test('stop or phase change before deferred release callback prevents all domain startup',async()=>{
 for(const stopped of [true,false]){const f=fixture();f.set(released());let runs=0,faults=0;
  const starting=f.gate.startBusiness(()=>{runs++;},()=>faults++);
  if(stopped)f.gate.stop();else f.set({version:1,operationId,phase:'attest'});
  await starting;assert.equal(runs,0);assert.equal(faults,stopped?0:1);f.gate.stop();
 }
});
test('required PQ profile cannot omit the operation barrier',()=>{
 assert.throws(()=>createMigrationAdmission('sso',{env:{PQC_REQUIRED:'1'}}));
});

test('a read fault before callback registration notifies shutdown exactly once and never starts work',async()=>{
 for(const entry of ['handle','status'] as const){const f=fixture(entry==='handle'?'videosite':'dreamproxy');let faults=0,runs=0;
  f.break();if(entry==='handle')assert.equal(f.request('GET','/healthz').status,503);else assert.equal(f.gate.status().failed,true);
  await f.gate.startBusiness(()=>{runs++;},()=>faults++);assert.equal(faults,1);assert.equal(runs,0);
  f.gate.status();f.request('GET','/healthz');await delay();assert.equal(faults,1);assert.equal(runs,0);await f.gate.settle();f.gate.stop();
 }
});
test('a throwing late shutdown callback is surfaced and is never invoked twice',async()=>{
 const f=fixture('videosite');f.break();f.request('GET','/healthz');let faults=0;
 await assert.rejects(f.gate.startBusiness(()=>assert.fail('work must remain blocked'),()=>{faults++;throw Error('synthetic shutdown failure');}),/synthetic shutdown failure/);
 assert.equal(faults,1);f.gate.status();f.request('GET','/healthz');assert.equal(faults,1);f.gate.stop();
});
