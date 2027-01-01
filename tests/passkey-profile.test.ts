import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';
import ts from 'typescript';
import { passkeyProfile, passkeyUpdate, registrationRecord, parseRegistrationRecord } from '../src/passkeyProfile.js';
import { renderKmsiPage } from '../src/views.js';

const sub = randomUUID(), rpId = 'accounts.example.test';
const identity = { username: 'alias', display_name: 'A. Member', email: 'member@example.test', email_verified: true };
const details = passkeyUpdate(sub,rpId,{...identity,has_modern:true})!;

test('registration prefers verified email, keeps username-only accounts and never labels with an unverified address', () => {
  assert.deepEqual(passkeyProfile(identity), {source:'email',name:identity.email,displayName:identity.display_name});
  for (const patch of [{email:null},{email_verified:false},{email:'  '}]) {
    assert.equal(passkeyProfile({...identity,...patch})?.name,'alias');
    assert.equal(passkeyProfile({...identity,username:null,...patch}),null);
  }
  assert.equal(passkeyUpdate(sub,rpId,{...identity,has_modern:false}),null);
  assert.equal(details.userId,Buffer.from(sub,'utf8').toString('base64url'));
  assert.equal(details.name,identity.email);
  assert.equal(details.displayName,identity.display_name);
  assert.deepEqual(passkeyUpdate(sub,rpId,{...identity,username:'changed',has_modern:true}),details);
});

test('source comes from the registration challenge, with a legacy reader for pre-upgrade requests', () => {
  const challenge='synthetic-challenge_for-tests';
  assert.deepEqual(parseRegistrationRecord(challenge), { challenge,source:'legacy' });
  for (const source of ['email','username'] as const)
    assert.deepEqual(parseRegistrationRecord(registrationRecord(challenge,source)),{challenge,source});
  for (const bad of [null,'', '{}','{"challenge":"x","source":"unknown"}','{"source":"email"}'])
    assert.equal(parseRegistrationRecord(bad),null);
});

test('only the fresh signed-in response includes the escaped update and provider failure never blocks it',async()=>{
  const input={txn:'fixture',csrf:'fixture',nonce:'fixture',userLabel:'Example'};
  assert.doesNotMatch(renderKmsiPage(input),/signalCurrentUserDetails|member@example/);
  const change={...details,displayName:'</script>"<&'};
  const page=renderKmsiPage({...input,passkeyUpdate:change});
  assert.ok(page.includes('data-user="') && !page.includes(change.displayName));
  const script=page.match(/<script nonce="fixture" data-user="([^"]+)">([\s\S]*?)<\/script>/);
  assert.ok(script);
  const doc={currentScript:{dataset:{user:JSON.stringify(change)}}};
  let sent=0;
  for (const api of [undefined,{}, {signalCurrentUserDetails(){throw Error('unsupported');}},
    {async signalCurrentUserDetails(x:unknown){sent++;assert.deepEqual(JSON.parse(JSON.stringify(x)),change);throw Error('ignored');}}]){
    vm.runInNewContext(script[2],{document:doc,window:{PublicKeyCredential:api}});
  }
  assert.equal(sent,1);
  assert.match(page,/action="\/login\/stay"/);
});

test('Account ignores late reads, missing details and unsupported or rejecting providers',async()=>{
  const source=readFileSync(new URL('../account/client/src/api.js',import.meta.url),'utf8');
  const js=ts.transpileModule(source,{compilerOptions:{module:ts.ModuleKind.CommonJS,target:ts.ScriptTarget.ES2022}}).outputText;
  const observed:unknown[]=[];
  let value:unknown=null;
  const pending:((result:unknown)=>void)[]=[];
  const g:any={exports:{},AbortSignal,fetch:async(url:string)=>{
    assert.equal(url,'/api/security');
    return new Promise(resolve=>pending.push(v=>resolve({ok:true,status:200,json:async()=>v})));
  }};
  vm.runInNewContext(js,g);
  const update=(info:unknown)=>{const result=g.exports.getSecurity();pending.pop()!({passkey_update:info});return result;};
  await update(details);
  g.PublicKeyCredential={signalCurrentUserDetails(x:unknown){observed.push(x);throw Error('unsupported');}};
  await update(null);
  assert.equal(observed.length,0);
  const first=g.exports.getSecurity();
  value=await update(details);
  assert.equal((value as any).passkey_update,details);
  pending.shift()!({passkey_update:{...details,name:'stale@example.test'}});
  await first;
  assert.deepEqual(observed,[details]);
  g.PublicKeyCredential={signalCurrentUserDetails:async()=>{throw Error('ignored');}};
  await update(details);
});
