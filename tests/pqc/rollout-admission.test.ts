import test from 'node:test';
import assert from 'node:assert/strict';
import { attestationScope } from '../../src/ops/attestationRuntime.js';
import { attestationClients } from '../../src/ops/attestationEnvironment.js';
import { catalogScope } from '../../src/ops/peerScope.js';
import { canResumeBoundAccount } from '../../src/setup/pqInstall.js';

test('bound installation can reopen an established listener when Account is awaiting a new key',()=>{
  const peer:Parameters<typeof canResumeBoundAccount>[0]={issuer:'account',ready:false,staticPin:true,trustGeneration:'1',
    state:'active',rolloutState:'paused',pendingFloor:false,inbound:'pq_only',outbound:'pq_only',receivedRevision:'9'};
  assert.equal(canResumeBoundAccount(peer),true);
  assert.equal(canResumeBoundAccount({...peer,ready:true,rolloutState:'current'}),true);
  for(const rolloutState of ['current','waiting'] as const){
    const interrupted={...peer,pendingFloor:true,rolloutState};
    assert.equal(canResumeBoundAccount(interrupted),true);
    assert.equal(canResumeBoundAccount({...interrupted,pendingFloor:false}),false);
    assert.equal(canResumeBoundAccount({...interrupted,outbound:'both'}),false);
    assert.equal(canResumeBoundAccount({...interrupted,state:'suspended'}),false);
    assert.equal(canResumeBoundAccount({...interrupted,trustGeneration:'2'}),false);
  }
  assert.equal(canResumeBoundAccount({...peer,pendingFloor:true,rolloutState:null}),false);
  for(const delta of [{issuer:'rp'},{staticPin:false},{trustGeneration:'2'},{receivedRevision:'0'},{state:'suspended'},
    {inbound:'both'},{outbound:'legacy'},{rolloutState:null},{rolloutState:'inactive'},{rolloutState:'current'}] as const){
    assert.equal(canResumeBoundAccount({...peer,...delta}),false);
  }
});

type Row=Parameters<typeof attestationScope>[0][number];
const entry=(issuer:string):Row=>({
  issuer, origin:'https://'+issuer+'.test', managed:false,state:'active',ready:true,rolloutState:'current',
  signingKids:['key'],trustGeneration:'1',fingerprint:'root-'+issuer,
});
const roster=[entry('account'),{...entry('video'),trustGeneration:'2'},{...entry('blog'),managed:true}];
const expectation={peerIssuers:roster.map(p=>p.issuer),peerOrigins:Object.fromEntries(roster.map(p=>[p.issuer,p.origin]))};

test('attestation covers static pins exactly once, even after adoption by the admin directory',()=>{
  const items={
    ids:()=>roster.map(p=>p.issuer),
    read:(id:string)=>({value:{staticPin:id==='blog'?undefined:'initial',suspendedBy:null,retiredBy:null,
      signingKid:'key',acceptance:'accepted'}}),
  };
  const clients=attestationClients('account,video',items);
  assert.equal(clients,'account,video,blog');
  assert.equal(attestationClients('account,video,blog',items),clients);
  const live=attestationScope(roster,expectation);
  assert.deepEqual(catalogScope(expectation.peerIssuers,clients,'account',id=>live.activePeerIds.includes(id)),['blog','video']);
  const missing=attestationClients('account',items);
  assert.throws(()=>catalogScope(expectation.peerIssuers,missing,'account',()=>true));
  assert.throws(()=>catalogScope(expectation.peerIssuers,attestationClients('account,account,video',items),'account',()=>true));
  assert.notEqual(attestationScope(roster.map(p=>({...p,trustGeneration:'9'})),expectation).digest,live.digest);
  assert.notEqual(attestationScope(roster.map(p=>({...p,fingerprint:'changed'})),expectation).digest,live.digest);
});

test('explicit static suspension keeps scope binding, paused active peers cannot pass attestation',()=>{
  const suspended=roster.map(p=>p.issuer==='video'?{...p,state:'suspended' as const,ready:false,signingKids:[]}:p);
  const active=attestationScope(suspended,expectation);
  assert.deepEqual(active.activePeerIds,['account','blog']);
  assert.throws(()=>attestationScope(suspended.filter(p=>p.issuer!=='video'),expectation));
  for(const id of ['account','video','blog']){
    const paused=roster.map(p=>p.issuer===id?{...p,rolloutState:'paused' as const,signingKids:[],ready:false}:p);
    assert.throws(()=>attestationScope(paused,expectation),/policy_unavailable/);
    assert.throws(()=>attestationScope(paused,{...expectation,peerIssuers:expectation.peerIssuers.filter(p=>p!==id)}));
  }
});
