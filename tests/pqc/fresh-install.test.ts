import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import express from 'express';
import crypto from 'node:crypto';
import ts from 'typescript';
import { createPqInstall, freshInstallRequested, requireEmptyInstallation, ssoBinding, localSsoBinding } from '../../src/setup/pqInstall.js';
import { createAccountPqTrust } from '../../account/server/src/account-trust.js';
import { runtimePair } from './runtime-fixtures.js';
import { material } from './fixtures.js';
import { accountBinding, checkAccountBinding, sealFile } from '../../account/server/src/setup/installBinding.js';
import os from 'node:os';

test('the fresh installer is opt-in, requires locked PQ configuration and refuses populated databases', async () => {
  assert.equal(freshInstallRequested({}), false);
  assert.equal(freshInstallRequested({ PQC_REQUIRED:'1' }), false);
  assert.equal(freshInstallRequested({ PQC_FRESH_INSTALL:'1', PQC_REQUIRED:'1' }), true);
  for (const env of [{PQC_FRESH_INSTALL:'1'}, {PQC_FRESH_INSTALL:''},
    {PQC_FRESH_INSTALL:'1', PQC_REQUIRED:'1', NODE_TLS_REJECT_UNAUTHORIZED:'0'}])
    assert.throws(() => freshInstallRequested(env));
  for (const empty of [undefined, false, 'true']) {
    await assert.rejects(requireEmptyInstallation({query: async () => ({rows:[{empty}]})} as any), /not_empty/);
  }
});

test('directory setup requires a fresh signed active exchange and rechecks release after the exchange', async t => {
  const f = await runtimePair();
  t.after(f.close);
  f.publish(f.a, s => { s.peers[f.b.issuer]!.policy = 'pq_only'; });
  f.publish(f.b, s => { s.peers[f.a.issuer]!.policy = 'pq_only'; s.keys[0]!.purposes.push('client-assertion','event-receipt'); });
  let release = true, invalidated = false, ready = true;
  const install = createPqInstall({
    peerIds: () => ['account'],
    rotationStatus: async () => null,
    peerOrigin: id => { assert.equal(id, 'account'); return f.b.issuer; },
    performReadiness: async (peer, phase, options) => {
      assert.equal(peer, 'account');
      assert.equal(phase, 'active');
      assert.equal(options?.freshDirectory, true);
      const proof = await f.a.runtime.performReadiness(f.b.issuer, phase, options);
      if (invalidated) release = false;
      return proof;
    },
    assertPeerActivation: (_peer, proof, purposes) => f.a.runtime.assertPeerActivation(f.b.issuer,proof,purposes),
    sessionPolicy: () => f.a.runtime.sessionPolicy(f.b.issuer),
    peerStatus: async () => ({ready, origin: f.b.issuer, state:'active', fingerprint:'fixture',
      publishedRevision: f.a.snapshot.revision, receivedRevision: f.b.snapshot.revision,
      signingKids:[f.a.keys.operationalPublic.kid]} as any),
  }, async () => release, 'f'.repeat(64));
  assert.equal(install.accountOrigin, f.b.issuer);
  await install.verify();
  assert.ok(f.a.transports && f.b.transports);
  f.clock.advance(6_000); ready = false;
  await assert.rejects(install.verify(), /trust_incomplete/);
  f.clock.advance(6_000); ready = true; invalidated = true;
  await assert.rejects(install.verify(), /install_unavailable/);
  const count = f.a.transports;
  await assert.rejects(install.verify(), /install_unavailable/);
  assert.equal(f.a.transports, count);
});

test('a pure Account uses neither an Ed signer nor a legacy JWKS resolver', async () => {
  let legacy = 0;
  const old = async () => { legacy++; throw Error('unexpected legacy access'); };
  const trust = createAccountPqTrust({
    signer: async () => ({kind:'legacy'} as any),
    verification: async (_issuer, _purpose, options) => {
      assert.equal(options?.legacyKeys, undefined);
      return {algorithms:['ML-DSA-65']} as any;
    },
  }, 'https://sso.invalid', {signer:old,verification:old}, true);
  assert.deepEqual((await trust.verification('id_token')).algorithms, ['ML-DSA-65']);
  await assert.rejects(trust.signer('client-assertion'), /legacy_signer_disabled/);
  await assert.rejects(trust.verification('events-v1'), /legacy_channel_disabled/);
  assert.equal(legacy, 0);
});

function accountConfig(overrides: Record<string,string> = {}) {
  const env = {SSO_ISSUER:'https://sso.invalid',PUBLIC_URL:'https://account.invalid',
    OIDC_REDIRECT_URI:'https://account.invalid/auth/callback',SSO_BACKCHANNEL_PROTOCOL:'2',
    PQC_FRESH_INSTALL:'1',PQC_REQUIRED:'1',SPA_DIST:'/synthetic',...overrides};
  const source = fs.readFileSync(new URL('../../account/server/src/config.ts',import.meta.url),'utf8');
  const code = ts.transpileModule(source.replaceAll('import.meta.url', "'file:///synthetic/config.js'"),
    {compilerOptions:{target:ts.ScriptTarget.ES2022,module:ts.ModuleKind.CommonJS,esModuleInterop:true}}).outputText;
  const exports:Record<string, any> = {};
  const modules:Record<string,unknown> = {'node:fs':{existsSync:()=>assert.fail('legacy key lookup')},
    'dotenv/config':{},'node:path':path,'node:url':{},'./backchannel-v2.js':{protocolVersion:Number}};
  vm.runInNewContext(code, {exports, process:{env,cwd:()=>'/synthetic'}, require:(id:string)=>{
    assert.ok(Object.hasOwn(modules,id)); return modules[id];
  }});
  return exports;
}

test('Account seals setup with a complete pure profile even without a legacy key file', () => {
  const account = accountConfig();
  assert.equal(account.isConfigured(), true);
  assert.equal(account.isSetupSealed(), true);
  for (const input of [{OIDC_CLIENT_ID:'other'}, {OIDC_REDIRECT_URI:'https://other.invalid/auth/callback'},
    {SSO_BACKCHANNEL_PROTOCOL:'1'},{SSO_INTERNAL:'https://untrusted.invalid'}]) {
    const invalid = accountConfig(input);
    assert.equal(invalid.isConfigured(), false);
    assert.equal(invalid.isSetupSealed(), true);
  }
  assert.throws(() => accountConfig({PQC_REQUIRED:''}));
  assert.throws(() => accountConfig({OIDC_CLIENT_PRIVATE_STORE_FILE:'/unexpected'}));
});

test('the released SSO installer pins Account, refuses infrastructure edits and never opens business or creates a browser session', async () => {
  const source = fs.readFileSync(new URL('../../src/routes/setup.ts', import.meta.url),'utf8');
  const code = ts.transpileModule(source, {compilerOptions:{
    target:ts.ScriptTarget.ES2022,module:ts.ModuleKind.CommonJS,esModuleInterop:true,
  }}).outputText;
  const exports: Record<string,any> = {};
  let complete = false, sessions = 0, verified = 0;
  const accountOrigin = 'https://account.invalid';
  const modules:Record<string,unknown> = {
    express,'node:crypto':crypto,'../identityConflicts.js':{identityConflict:()=>null},
    '../setup/state.js':{isSetupComplete:()=>complete,isSetupConfigured:()=>true},
    '../setup/token.js':{verifySetupToken:()=>false},'../views.js':{renderUnavailablePage:()=>''},
    '../setup/config.js':{},'../setup/wizard.js':{},
    '../setup/finish.js':{
      validateFinish:()=>({}), runFinishTransaction:async (_body:unknown, pq:any)=>{
        await pq.verify(); complete=true; return {};
      },
    },
    '../oidc/loginFlow.js':{LoginFlowInvalidatedError:class extends Error {}},
    '../oidc/sessions.js':{createSession:()=>{sessions++;}},
  };
  vm.runInNewContext(code, {exports,require:(id:string)=>{assert.ok(Object.hasOwn(modules,id));return modules[id];}});
  const response = () => ({
    result:200, body:undefined as unknown,
    status(status:number){this.result=status;return this;},
    json(body:unknown){this.body=JSON.parse(JSON.stringify(body));return this;},
    clearCookie(){return this;}, setHeader(){}, send(){}, end(){}, type(){return this;},
  });
  const router = exports.setupRouter;
  exports.useDirectoryInstaller({accountOrigin, verify:async()=>{verified++;}});
  const route = (path:string) => router.stack.find((layer:any)=>layer.route?.path===path).route.stack.at(-1).handle;
  const blocked = () => assert.fail('business reached through the installer');
  const unauth = response();
  router.stack[0].handle({query:{}},unauth,blocked);
  assert.equal(unauth.result,503);
  const state = response();
  route('/setup/env')({query:{regen:'1'}},state);
  assert.deepEqual(state.body,{configured:true,directory:true,accountOrigin});
  for (const path of ['/setup/config','/setup/probe-portal']) {
    const disabled = response();
    await route(path)({},disabled);
    assert.equal(disabled.result,404);
  }
  const wrong = response();
  await route('/setup/finish')({body:{accountPortalUrl:'https://wrong.invalid'}},wrong);
  assert.equal(wrong.result,422);
  assert.equal(verified,0);
  const success = response();
  await route('/setup/finish')({body:{accountPortalUrl:accountOrigin}},success);
  assert.equal(verified,1);
  assert.equal(sessions,0);
  assert.deepEqual(success.body,{restartRequired:true});
  for (const path of ['/admin','/token','/backchannel/events','/setup']) {
    const locked = response();
    exports.setupGate({path},locked,blocked);
    assert.equal(locked.result,path==='/setup'?404:503);
  }
});

test('sealed identities bind the two roots, origins and store IDs while allowing other RPs', async () => {
  const issuer = 'https://sso.example.invalid', publicUrl = 'https://account.example.invalid';
  const account = {issuer:'account',epoch:'1',publicKey:(await material()).directoryPublic};
  const root = {issuer,epoch:'1',publicKey:(await material()).directoryPublic};
  const other = {issuer:'other',epoch:'1',publicKey:(await material()).directoryPublic};
  const sso = {version:1 as const,issuer,storeId:crypto.randomUUID(),ownAnchor:root,privateSealing:'aes-256-gcm' as const,
    bootstrapAssurance:'physical-console' as const,peers:[{issuer:'account',origin:publicUrl,anchor:account}]};
  const original = ssoBinding(sso,issuer,publicUrl);
  assert.equal(ssoBinding({...sso,peers:[{issuer:'other',origin:'https://other.invalid',anchor:other},...sso.peers]},
    issuer,publicUrl),original);
  assert.notEqual(ssoBinding({...sso,storeId:crypto.randomUUID()},issuer,publicUrl),original);
  assert.notEqual(ssoBinding({...sso,ownAnchor:{...root,publicKey:other.publicKey}},issuer,publicUrl),original);
  assert.notEqual(ssoBinding({...sso,peers:[{issuer:'account',origin:publicUrl,anchor:{...account,publicKey:other.publicKey}}]},
    issuer,publicUrl),original);
  assert.throws(()=>ssoBinding(sso,'https://wrong.invalid',publicUrl));
  assert.throws(()=>ssoBinding(sso,issuer,'https://wrong.invalid'));
  assert.throws(()=>localSsoBinding({PQC_REQUIRED:'0'}));

  const id = {issuer,publicUrl,redirectUri:publicUrl+'/auth/callback',clientId:'account',backchannelProtocol:2 as const};
  const pins = {...sso,issuer:'account',privateSealing:'os-protected' as const,ownAnchor:account,
    peers:[{issuer,origin:issuer,anchor:root}]};
  const binding = accountBinding(id,pins);
  const changed = 'https://different.invalid';
  assert.notEqual(accountBinding({...id,publicUrl:changed,redirectUri:changed+'/auth/callback'},pins),binding);
  assert.notEqual(accountBinding(id,{...pins,storeId:crypto.randomUUID()}),binding);
  assert.notEqual(accountBinding(id,{...pins,peers:[{issuer,origin:issuer,anchor:{...root,publicKey:other.publicKey}}]}),binding);
  assert.throws(()=>accountBinding({...id,issuer:changed},pins));
  assert.throws(()=>accountBinding(id,{...pins,peers:[]}));
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'account-binding-'));
  try {
    const env={MTLS_STATE_FILE:path.join(dir,'transport.json')};
    checkAccountBinding(id,env);
    fs.writeFileSync(sealFile(env),binding,{mode:0o600});
    assert.throws(()=>checkAccountBinding(id,env),/binding_required/);
    assert.throws(()=>checkAccountBinding({...id,pqFreshInstall:true},env),/binding_required/);
    assert.throws(()=>checkAccountBinding(id,{...env,PQC_REQUIRED:'1'}),/binding_required/);
  } finally { fs.unlinkSync(path.join(dir,'account-directory.binding')); fs.rmdirSync(dir); }
});
