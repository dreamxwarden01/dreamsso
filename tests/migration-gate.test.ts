import test from 'node:test';import assert from 'node:assert/strict';import {randomUUID} from 'node:crypto';
import {migrationDecision,type Service} from '../src/ops/migrationGate.js';
const operationId=randomUUID();
test('migration hold admits only exact bootstrap and phase-specific machine routes',()=>{
 for(const service of ['sso','account','videosite','dreamproxy'] as Service[]){
  for(const phase of ['drain','attest','failed'] as const){
   assert.equal(migrationDecision(service,{operationId,phase},'GET','/healthz').allow,true);
   assert.equal(migrationDecision(service,{operationId,phase},'POST','/pq-directory/v1/challenge').allow,true);
   for(const path of ['/auth/login','/api/session','/subscriptions/example','/admin/api/clients','/pq-directory/v1/challenge?x=1','//pq-directory/v1/challenge','/PQ-directory/v1/challenge'])assert.equal(migrationDecision(service,{operationId,phase},'GET',path).allow,false);
  }
 }
 assert.equal(migrationDecision('sso',{operationId,phase:'drain'},'POST','/backchannel/events').allow,true);
 assert.equal(migrationDecision('sso',{operationId,phase:'attest'},'POST','/backchannel/events').allow,false);
 assert.equal(migrationDecision('sso',{operationId,phase:'attest'},'POST','/backchannel/access-state/v2').allow,true);
 assert.equal(migrationDecision('dreamproxy',{operationId,phase:'attest'},'POST','/api/controllers/example/received').allow,false);
});
test('release requires exact accepted-operation binding and never ignores a failure or missing state',()=>{
 for(const state of [null,{}, {operationId,phase:'released'}, {operationId,phase:'released',release:{operationId:randomUUID(),receiptDigest:'a'.repeat(64),complete:true,hasFailure:false}}, {operationId,phase:'released',release:{operationId,receiptDigest:'a'.repeat(64),complete:true,hasFailure:true}}])assert.equal(migrationDecision('sso',state,'GET','/authorize').allow,false);
 assert.equal(migrationDecision('sso',{operationId,phase:'released',release:{operationId,receiptDigest:'a'.repeat(64),complete:true,hasFailure:false}},'GET','/authorize').allow,true);
});
