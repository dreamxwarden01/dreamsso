import test from 'node:test';
import assert from 'node:assert/strict';
import {directoryActions, directorySelection, signingLabel} from './clientDirectory.js';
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

test('managed suspended registrations retain Enable and Delete, without any independent activation path',()=>{
 const suspended={...peer,state:'suspended',managed:true,ready:false};
 const disabled={...form,disabled_at:'fixture'};
 const controls=(pin,row=disabled,isNew=false)=>directoryActions(directorySelection([pin],row,form,isNew),row,isNew);
 assert.deepEqual(controls(suspended),{edit:false,refresh:false,enable:true,remove:true});
 assert.deepEqual(controls({...suspended,managed:false}),{edit:false,refresh:false,enable:false,remove:false});
 assert.deepEqual(controls({...suspended,state:'removed'}),{edit:false,refresh:false,enable:false,remove:true});
 assert.deepEqual(controls({...peer,managed:true},null,true),{edit:true,refresh:false,enable:false,remove:false});
 assert.equal(controls({...peer,managed:true},form).refresh,true);
 assert.equal(controls({...peer,managed:true},disabled).refresh,false);
 assert.equal(controls(suspended,{...disabled,is_system:true}).enable,false);
 assert.equal(controls(suspended,{...disabled,is_system:true}).remove,false);
});
