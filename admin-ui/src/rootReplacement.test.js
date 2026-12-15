import assert from 'node:assert/strict';
import test from 'node:test';
import {directoryActions, directorySelection, awaitingContact, signingLabel} from './clientDirectory.js';
import {pastedRoot, validReview} from './directoryRoot.js';
import {canReplaceRoot, normalizedFingerprint, rootChange} from './rootReplacement.js';

const issuer='portal', hostname='board.local', origin='https://'+hostname;
const root={kty:'AKP',alg:'ML-DSA-87',pub:'s'.repeat(3456)};
const client={client_id:issuer,disabled_at:'fixture'};
const peer={issuer,origin,state:'suspended',replaceable:true,ready:false,anchorEpoch:'1',fingerprint:'1'.repeat(64)};
const directory={mode:'uri',jwks_uri:origin+'/pq-directory/v2/jwks',ticket:'t'.repeat(43)};
const approval={clientId:issuer, hostname, directory, fingerprint:'ab'.repeat(32)};
const proof={version:1,issuer,origin,audience:'https://sso.invalid',expectedFingerprint:peer.fingerprint,
  newFingerprint:approval.fingerprint,issuedAt:100,expiresAt:1900,oldSignature:'old',newSignature:'new'};
const planned={mode:'planned',proof:JSON.stringify(proof),clientId:issuer};
const recovery={mode:'recovery',fingerprint:approval.fingerprint,clientId:issuer};

test('disabled, eligible static and managed clients can replace a root without gaining additional delete rights',()=>{
  for(const managed of [false,true]){
    const item={...peer,managed};
    assert.equal(canReplaceRoot(client,item),true);
    const actions=directoryActions(directorySelection([item],client,client,false),client,false);
    assert.deepEqual(actions,{edit:false,refresh:false,remove:managed,enable:true});
    for(const row of [{...client,is_system:true},{...client,disabled_at:null},{client_id:'someone-else',disabled_at:'fixture'}])
      assert.equal(canReplaceRoot(row,item),false);
    for(const pin of [{...item,replaceable:false},{...item,state:'removed'}])
      assert.equal(canReplaceRoot(client,pin),false);
    for(const rolloutState of ['paused','waiting']){
      const rolling={...item,state:'active',rolloutState};
      assert.equal(awaitingContact(rolling),false);
      assert.equal(signingLabel(client,rolling),rolloutState==='paused'?'Signing paused':'Rotation pending');
    }
  }
});

test('replacement allows new identity epoch or the next wire epoch and includes the epoch in the fingerprint',async()=>{
  const fetched={issuer,origin,anchorEpoch:'2',fingerprint:approval.fingerprint,ticket:directory.ticket};
  const form={client_id:issuer,hostname};
  const raw=epoch=>JSON.stringify({issuer,anchor_epoch:epoch,keys:[root]});
  const next=await pastedRoot(raw('2'),issuer,hostname,'1');
  assert.notEqual(next.fingerprint,(await pastedRoot(raw('1'),issuer,hostname,'1')).fingerprint);
  assert.equal(next.directory.jwks.anchor_epoch,'2');
  assert.equal(validReview(fetched,form,'1'),true);
  assert.equal(validReview(fetched,form),false);
  assert.equal(validReview(fetched,form,'2'),false);
  for(const epoch of [2,'3','0','1.0','2 '])await assert.rejects(pastedRoot(raw(epoch),issuer,hostname,'1'));
  await assert.rejects(pastedRoot(raw('2'),issuer,hostname));
});

test('planned replacement binds the original and replacement root, client, origin and public proof',()=>{
  const result=rootChange(peer,approval,planned);
  assert.deepEqual(result.body,{mode:'planned',expectedFingerprint:peer.fingerprint,
    confirmFingerprint:approval.fingerprint,confirmClientId:issuer,directory,transition:proof});
  for (const patch of [{issuer:'other'},{version:2},{origin:'https://other.local'},{expectedFingerprint:approval.fingerprint},
    {newFingerprint:peer.fingerprint},{issuedAt:'100'},{key:{d:'private'}},{oldSignature:null},{newSignature:''}]){
    const rejected=rootChange(peer,approval,{...planned,proof:JSON.stringify({...proof,...patch})});
    assert.ok(rejected.proofError);assert.equal(rejected.body,undefined);
  }
  for(const data of [null,{...approval,clientId:'other'},{...approval,hostname:'elsewhere.local'},{...approval,fingerprint:peer.fingerprint}])
    assert.equal(rootChange(peer,data,planned).body,undefined);
  assert.equal(rootChange(peer,approval,{...planned,clientId:issuer+' '}).body,undefined);
});

test('recovery requires independent exact fingerprint and exact client ID, and never carries a transition',()=>{
  const input=approval.fingerprint.toUpperCase().match(/.{1,8}/g).join(' ');
  assert.equal(normalizedFingerprint(input),approval.fingerprint);
  const pasted={...approval,directory:{mode:'paste',jwks:root}};
  assert.deepEqual(rootChange(peer,pasted,{...recovery,fingerprint:input,proof:planned.proof}).body,{
    mode:'recovery',expectedFingerprint:peer.fingerprint,confirmFingerprint:approval.fingerprint,
    confirmClientId:issuer,directory:pasted.directory});
  for(const patch of [{mode:'unknown'},{fingerprint:''},{fingerprint:peer.fingerprint},{clientId:'Portal'},
    {fingerprint:approval.fingerprint.slice(1)},{fingerprint:approval.fingerprint+'ab'}])
    assert.equal(rootChange(peer,approval,{...recovery,...patch}).body,undefined);
});
