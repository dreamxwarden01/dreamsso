import test from 'node:test';
import assert from 'node:assert/strict';
import {currentApproval, hasPrivateMaterial, parsePublicRoot, pastedRoot, pendingPeers, rootSource, validDirectoryPeer, validReview} from './directoryRoot.js';
import {directorySelection} from './clientDirectory.js';
import {writeClientDraft} from './clientDraft.js';

const id = 'sample-app';
const hostname = 'sample.example.invalid';
const root = { kty: 'AKP', alg: 'ML-DSA-87', pub: 'A'.repeat(3456) };
const form = { client_id:id, hostname };
const receipt = { issuer:id, origin:'https://' + hostname, anchorEpoch:'1',
  fingerprint:'a'.repeat(64), ticket:'b'.repeat(43) };
const peer = {...receipt, state:'active', managed:true, ready:true};

test('a registration can accept only a same-origin HTTPS path for the first trust check', () => {
  const url = 'https://' + hostname + '/.well-known/keys/root.json';
  for (const value of [url, '/.well-known/keys/root.json'])
    assert.deepEqual(rootSource('uri', value, id, hostname), { mode:'uri', jwks_uri:url });
  for (const value of ['https://other.invalid/root', 'https://' + hostname + '.other.invalid/root',
    'https://' + hostname + ':443/root', 'https://name@' + hostname + '/root', 'http://' + hostname + '/root',
    '//other.invalid/root', '/../root', '/./root', '/./', '/%2e/root', '/a//b', '/a?query', '/a#fragment', '/', '/a\\b', '/a b'])
    assert.throws(() => rootSource('uri', value, id, hostname));
  assert.throws(() => rootSource('uri', '/root', id, 'badhost@external.invalid'));
});

test('paste accepts a public directory JWK and exactly one named or plain JWKS entry', () => {
  const full = {...root, kid:'x'.repeat(43), use:'sig'};
  for (const value of [root, full, {keys:[root]}, {keys:[full], issuer:id, anchor_epoch:'1'}])
    assert.deepEqual(rootSource('paste', JSON.stringify(value), id, hostname), {mode:'paste', jwks:value});
  for (const value of [{keys:[]},{keys:[root,root]}, {...root, alg:'ML-DSA-65'}, {...root, kid:'only'},
    {keys:[root],issuer:'different',anchor_epoch:'1'}, {keys:[root],issuer:id,anchor_epoch:'2'},
    {keys:[root],extra:true}, {...root,pub:'A'.repeat(3455)}, {...root,alg:'EdDSA'}, {...full,use:'enc'}])
    assert.throws(() => parsePublicRoot(JSON.stringify(value),id));
  assert.throws(() => parsePublicRoot('unexpected',id));
  assert.throws(() => parsePublicRoot(' '.repeat(16500),id));
});

test('private, including escaped or nested, and unrecognised members cannot be submitted as directory keys', () => {
  for (const key of ['d','priv','k','seed','privateDer','p','privateKey','qi']) {
    const raw = JSON.stringify({keys:[{...root,[key]:'synthetic'}]});
    assert.equal(hasPrivateMaterial(raw),true);
    assert.throws(() => parsePublicRoot(raw,id));
  }
  assert.equal(hasPrivateMaterial('{"pr\\u0069v":"synthetic"}'),true);
  assert.equal(hasPrivateMaterial('-----BEGIN PRIVATE KEY-----'),true);
  assert.throws(() => parsePublicRoot(JSON.stringify({...root, unrecognised:'synthetic'}),id));
});

test('paste computes the same fingerprint as the server without contacting the client', async t => {
  const request = t.mock.method(globalThis,'fetch',() => { throw new Error('Unexpected fetch'); });
  // Synthetic vector from publicKeyFromMaterial() and bootstrapFingerprint().
  const kid = 'mJeWMNhJ3Um1HblSE1KALHN27OuZEMAqVkSuoxb9toM';
  const fingerprint = '81cbb267ddf4d6c9d18bfe9f2133b401e6baeed06512d00a7aa810cc38f086e8';
  const full = {...root,kid,use:'sig'};
  for (const jwks of [root, full, {keys:[root]}, {keys:[full], issuer:id, anchor_epoch:'1'}]) {
    const result = await pastedRoot(JSON.stringify(jwks), id, 'app.local');
    assert.deepEqual(result,{clientId:id, hostname:'app.local', directory:{mode:'paste',jwks}, fingerprint});
  }
  await assert.rejects(pastedRoot(JSON.stringify({...full,kid:'x'.repeat(43)}), id, hostname), /key ID/);
  await assert.rejects(pastedRoot(JSON.stringify({...full,priv:'synthetic'}), id, hostname), /public key material/);
  assert.notEqual((await pastedRoot(JSON.stringify(root),'another',hostname)).fingerprint,fingerprint);
  assert.equal(request.mock.callCount(),0);
});

test('a fetched root is scoped to the identity and can precede other registration fields', () => {
  assert.equal(validReview(receipt,form),true);
  for (const change of [{origin:'https://other.invalid'}, {issuer:'foreign'}, {anchorEpoch:'2'},
    {ticket:'bad'}, {fingerprint:'invalid'}])
    assert.equal(validReview({...receipt,...change},form),false);
  const directory = rootSource('uri','/root',id,'app.local');
  assert.deepEqual(directory,{mode:'uri', jwks_uri:'https://app.local/root'});
  const approval={clientId:id, hostname, directory:{mode:'uri',jwks_uri:receipt.origin+'/root',ticket:receipt.ticket}};
  assert.equal(currentApproval(approval,form),approval);
  assert.equal(currentApproval(approval,{...form,name:'Display name',redirect_paths:['/auth']}),approval);
  assert.equal(currentApproval(approval,{...form,hostname:'app.local'}),null);
  assert.equal(currentApproval(approval,{...form,client_id:'changed'}),null);
  assert.equal(directorySelection([],null,form,true).enroll,true);
  assert.deepEqual(directorySelection([],null,form,true,true).missing,[]);
  assert.equal(directorySelection([peer],null,form,true).enroll,false);
});

test('only unregistered active dynamic pins can resume, even if their business key is still pending', () => {
  const waiting={...peer,ready:false};
  assert.deepEqual(pendingPeers([form],[waiting]),[]);
  assert.deepEqual(pendingPeers([], [waiting,{...peer,managed:false},{...peer,state:'removed'},{...peer,state:'suspended'}]),[waiting]);
  assert.deepEqual(directorySelection([waiting],null,form,true).missing,[]);
  assert.deepEqual(directorySelection([{...waiting,managed:false}],null,form,true).missing,[]);
  assert.ok(directorySelection([{...waiting,state:'suspended'}],null,form,true).missing.length);
  assert.deepEqual(pendingPeers([],undefined),[]);
});

test('approval, inline root and custom URL never enter step-up storage', () => {
  const storage = new Map();
  const target = { getItem:k=>storage.get(k), setItem:(k,v)=>storage.set(k,v), removeItem:k=>storage.delete(k) };
  const result = writeClientDraft({owner:'synthetic',route:'new',base:{client_id:'',hostname:''},
    form:{...form,directory:{jwks:root,ticket:receipt.ticket,jwks_uri:'https://private-path.invalid/root'},review:receipt}},target);
  assert.ok(result.saved);
  const saved=[...storage.values()].join('');
  assert.ok(saved.includes(id));
  for (const value of [root.pub,receipt.ticket,receipt.fingerprint,'private-path.invalid']) assert.ok(!saved.includes(value));
});

test('preconfigured HTTPS origins remain displayable while new registrations require the exact host',()=>{
  const origin = 'https://' + hostname + ':7443';
  assert.equal(validDirectoryPeer({...peer,origin},id),true);
  assert.equal(validReview({...receipt,origin},form),false);
  assert.equal(validDirectoryPeer({...peer,origin:origin + '/extra'},id),false);
  assert.equal(validDirectoryPeer({...peer,origin:'https://user@app.invalid'},id),false);
});
