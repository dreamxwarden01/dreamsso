import test from 'node:test';
import assert from 'node:assert/strict';
import { pendingRotation, rotationMessage } from './keyRotation.js';

test('PQ progress stops polling when complete and reports paused/retention states without a fictional five-minute deadline', () => {
  const value = { profile: 'pq', rotation: { operationId: 'operation', phase: 'complete' } };
  assert.equal(pendingRotation(value), null);
  value.rotation.phase = 'stalled'; assert.equal(pendingRotation(value), value.rotation);
  assert.match(rotationMessage(value), /paused/);
  value.rotation.phase = 'prepared'; value.rotation.reason = 'capacity_wait';
  assert.match(rotationMessage(value), /24-hour/); assert.equal(rotationMessage(value).includes('five'), false);
  const legacy = { rotation: { activate_after: null } };
  assert.equal(pendingRotation(legacy), legacy.rotation); assert.match(rotationMessage(legacy), /Publishing/);
  const scheduled = new Date(2026, 0, 2, 13, 4, 5).toISOString();
  assert.match(rotationMessage({ rotation: { activate_after: scheduled } }), /^Starts no earlier than 2026-01-02 01:04:05 PM .+$/);
});

import { canRevoke, hasOperation, keyLabel, rolloutSummary, validSigningStatus } from './keyRotation.js';

const current='y'.repeat(43), previous='p'.repeat(43), retiring='r'.repeat(43);
const rollout={operationId:'synthetic', kid:current, emergencyKid:null, complete:false,
  startedAtWallMs:1700000000000, deadlineWallMs:1700086400000,
  peers:['waiting','current','inactive','paused'].map((state,id)=>({
    state, issuer:'client-'+id, lastAttemptWallMs:null,nextAttemptWallMs:null,
  }))};
const directoryRoot={fingerprint:'5'.repeat(64),epoch:'1',issuer:'https://login.invalid',
  jwks_uri:'https://login.invalid/pq-directory/v2/jwks',algorithm:'ML-DSA-87'};
const keys=[{status:'active',kid:current},{status:'active',kid:previous},{status:'retiring',kid:retiring}]
  .map(k=>({...k,alg:'ML-DSA-65'}));
const status={profile:'pq',keys,rollout,directoryRoot,rotation:{phase:'complete'}};

test('signing status distinguishes prior, current, waiting, paused and inactive apps',()=>{
  assert.equal(validSigningStatus(status),true);
  assert.equal(pendingRotation(status),rollout);
  assert.equal(hasOperation(status,'synthetic'),true);
  assert.equal(hasOperation(status,undefined),false);
  assert.deepEqual(status.keys.map(k=>keyLabel(k,rollout)),['current','previous','verification only']);
  const currentState=rolloutSummary(rollout);
  assert.equal(currentState.retry,2);assert.equal(currentState.count,1);assert.equal(currentState.total,3);
  assert.equal(currentState.paused.length,1);assert.equal(currentState.inactive.length,1);
  const done={...rollout,complete:true,peers:rollout.peers.filter(p=>p.state!=='waiting')};
  assert.equal(pendingRotation({...status,rollout:done}),null);
  assert.equal(rolloutSummary(done).retry,1);
});

test('active and retiring PQ signing keys can be revoked during rotation, excluding root and legacy',()=>{
  for(const key of keys)assert.equal(canRevoke(status,key.kid),true);
  for(const selected of [null,undefined,directoryRoot.fingerprint, 'other'])assert.equal(canRevoke(status,selected),false);
  assert.equal(canRevoke({...status,profile:'legacy'},current),false);
  for(const changes of [{alg:'ML-DSA-87'},{alg:'EdDSA'},{status:'revoked'},{status:'staged'}])
    assert.equal(canRevoke({...status,keys:[{...keys[0],...changes}]},current),false);
});

test('malformed root or rollout never enables key operations, but old status formats remain readable',()=>{
  for(const patch of [{keys:null},{directoryRoot:{...directoryRoot,fingerprint:'bad'}},
    {rollout:{...rollout,peers:[{issuer:'app',state:'unrecognized'}]}},{rollout:{...rollout,deadlineWallMs:'now'}}])
    assert.equal(validSigningStatus({...status,...patch}),false);
  assert.equal(validSigningStatus({keys:[{kid:'legacy',status:'current'}]}),true);
  assert.equal(validSigningStatus({profile:'pq',keys,rotation:status.rotation}),true);
});

test('an earlier coordinated operation cannot offer emergency revocation or accept an unrelated receipt',async()=>{
  const {canRevoke,acceptedKeyChange}=await import('./keyRotation.js');
  const kid='a'.repeat(43);
  const s={profile:'pq',directoryRoot:{},keys:[{kid,alg:'ML-DSA-65',status:'active'}]};
  assert.equal(canRevoke({...s,emergencyAvailable:false},kid),false);
  assert.equal(canRevoke({...s,emergencyAvailable:true},kid),true);
  const ack={accepted:true,refreshRequired:true,operationId:'same'};
  assert.equal(acceptedKeyChange(ack,'same'),true);
  assert.equal(acceptedKeyChange(ack,'other'),false);
  assert.equal(acceptedKeyChange({...ack,refreshRequired:false},'same'),false);
});
