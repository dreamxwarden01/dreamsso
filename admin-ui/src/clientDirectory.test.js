import test from 'node:test';
import assert from 'node:assert/strict';
import {directorySelection, signingLabel} from './clientDirectory.js';
import {missingClientFields} from './clientFormErrors.js';

const form={client_id:'test-app',name:'Test',hostname:'app.invalid',redirect_paths:['/callback'],key_mode:'uri',jwks_path:''};
const peer={issuer:form.client_id,origin:'https://app.invalid',state:'active',ready:true};
test('new directory clients require matching identity and origin, not legacy key fields',()=>{
  const selected=directorySelection([peer],null,form,true);
  assert.equal(selected.legacy,false);
  assert.deepEqual(selected.missing,[]);
  assert.deepEqual(missingClientFields(form,{isNew:true,directoryOnly:!selected.legacy}),[]);
  for (const item of [[],[{...peer,state:'removed'}],[{...peer,ready:false}],[{...peer,origin:'https://other.invalid'}]])
    assert.ok(directorySelection(item,null,form,true).missing.length);
  assert.ok(missingClientFields(form,{isNew:true}).includes('JWKS URL'));
});
test('the current directory policy takes precedence over a stored legacy snapshot in the list',()=>{
  const row={...form,jwks_uri:'https://app.invalid/jwks',has_inline_jwks:true};
  assert.equal(signingLabel(row,peer),'ML-DSA-65 · v2');
  assert.equal(signingLabel(row,null),'jwks_uri');
  assert.equal(directorySelection([peer],row,form,false).legacy,true);
  assert.equal(directorySelection([peer],form,form,false).legacy,false);
  assert.equal(directorySelection(null,row,form,false).managed,false);
  assert.equal(signingLabel(row,{...peer,state:'suspended'}),'Directory · suspended');
});
