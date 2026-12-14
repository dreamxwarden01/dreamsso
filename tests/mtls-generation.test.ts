import 'reflect-metadata';
import { randomBytes,createCipheriv } from 'node:crypto';
import { operatorIdentity } from '../src/ops/operatorIdentity.js';
import { lazyOperatorTransport } from '../src/pqc/operatorTransport.js';
import assert from 'node:assert/strict';
import test from 'node:test';
import { createPrivateKey, createPublicKey, webcrypto, X509Certificate } from 'node:crypto';
import { realpathSync, unlinkSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { runInNewContext } from 'node:vm';
import * as x509 from '@peculiar/x509';
import ts from 'typescript';
import { readOperatorFile } from '../src/pqc/operatorApplication.js';
import * as accountMtlsIdentity from '../account/server/src/mtlsIdentity.js';
import { freshInstallRequested } from '../src/setup/pqInstall.js';

// Exercise both complete source modules, replacing only SSO's persistence
// boundary. Account uses a real, privately owned temporary state file. No app
// config, database, existing key file or external CA is loaded by this suite.
type State = {
  key?: string; cert?: string; cn?: string; enforce?: boolean;
  pendingKey?: string; pendingCn?: string;
};
type Manager = typeof import('../src/mtls.js');
const require = createRequire(import.meta.url);
const legacyAlgorithm = { name: 'ECDSA', namedCurve: 'P-256', hash: 'SHA-256' };
const nextAlgorithm = { name: 'ECDSA', namedCurve: 'P-384', hash: 'SHA-384' };
const caAlgorithm = {
  name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048,
  publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256',
};
x509.cryptoProvider.set(webcrypto as unknown as Crypto);
const caKeys = await webcrypto.subtle.generateKey(caAlgorithm, true, ['sign', 'verify']) as CryptoKeyPair;
const ca = await x509.X509CertificateGenerator.createSelfSigned({
  name: 'CN=Synthetic RSA CA', serialNumber: '01', keys: caKeys,
  notBefore: new Date(Date.now() - 864e5), notAfter: new Date(Date.now() + 30 * 864e5),
  signingAlgorithm: caAlgorithm,
  extensions: [new x509.BasicConstraintsExtension(true, undefined, true)],
});
let serial = 2;
async function issue(publicKey: x509.PublicKey | CryptoKey, cn: string, expired = false) {
  const cert = await x509.X509CertificateGenerator.create({
    subject: [{ CN: [cn] }], issuer: ca.subject,
    serialNumber: (serial++).toString(16).padStart(2, '0'),
    publicKey, signingKey: caKeys.privateKey, signingAlgorithm: caAlgorithm,
    notBefore: new Date(Date.now() - 864e5),
    notAfter: new Date(Date.now() + (expired ? -3600e3 : 7 * 864e5)),
  });
  return cert.toString('pem');
}
async function pair(algorithm = legacyAlgorithm) {
  const keys = await webcrypto.subtle.generateKey(algorithm, true, ['sign', 'verify']) as CryptoKeyPair;
  const der = Buffer.from(await webcrypto.subtle.exportKey('pkcs8', keys.privateKey));
  const key = '-----BEGIN PRIVATE KEY-----\n' + der.toString('base64').match(/.{1,64}/g)!.join('\n') +
    '\n-----END PRIVATE KEY-----\n';
  return { keys, key };
}
function fixture(app: 'sso' | 'account', initial: State = {}) {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), `mtls-generation-${app}-`)));
  const file = join(dir, 'state.json');
  const names = {
    key: 'mtls_private_key', cert: 'mtls_cert', cn: 'mtls_cn', enforce: 'mtls_enforce',
    pendingKey: 'mtls_pending_key', pendingCn: 'mtls_pending_cn',
  } as const;
  const values = new Map<string, string>();
  for (const [key, value] of Object.entries(initial)) values.set(names[key as keyof State], String(value));
  writeFileSync(file, JSON.stringify(initial), { mode: 0o600 });
  let writes = 0;
  const read = async (key: string, fallback: string | null = null) => values.get(key) ?? fallback;
  const write = async (key: string, value: string | null) => {
    writes++;
    if (value === null) values.delete(key); else values.set(key, value);
  };
  const settings = { getSetting: read, getSecretSetting: read, setSetting: write, setSecretSetting: write };
  const filename = app === 'sso' ? '../src/mtls.ts' : '../account/server/src/mtls.ts';
  const code = ts.transpileModule(readFileSync(new URL(filename, import.meta.url), 'utf8'), {
    compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.CommonJS, esModuleInterop: true },
  }).outputText;
  const exports = {};
  try {
    runInNewContext(code, {
      exports, Buffer, Date,
      process: { env: { MTLS_STATE_FILE: file }, cwd: () => dir },
      require: (id: string) => {
        if (app === 'account' && id === './mtlsIdentity.js') return accountMtlsIdentity;
        if (id === './settings.js') return settings;
        if (['reflect-metadata', '@peculiar/x509', 'node:crypto', 'node:fs', 'node:path'].includes(id)) return require(id);
        throw new Error(`Unexpected mTLS test dependency: ${id}`);
      },
    }, { filename });
  } catch (error) { rmSync(dir, { recursive: true, force: true }); throw error; }
  return {
    file, values, mtls: exports as Manager,
    snapshot(): State {
      if (app === 'account') return JSON.parse(readFileSync(file, 'utf8')) as State;
      return Object.fromEntries(Object.entries(names).filter(([, name]) => values.has(name)).map(([key, name]) =>
        [key, key === 'enforce' ? values.get(name) === 'true' : values.get(name)])) as State;
    },
    unchangedSinceRead: () => app === 'account'
      ? readFileSync(file, 'utf8') === JSON.stringify(initial) : writes === 0,
    fileMode: () => statSync(file).mode & 0o777,
    close: () => rmSync(dir, { recursive: true, force: true }),
  };
}
function sameIdentity(actual: { cert: string; key: string } | null, key: string, cert: string) {
  // Boolean assertions avoid dumping even synthetic private keys on failure.
  assert.ok(actual?.key === key, 'outbound private key remains byte-for-byte identical');
  assert.ok(actual?.cert === cert, 'outbound certificate remains byte-for-byte identical');
}
async function checkCsr(csrPem: string, keyPem: string) {
  const csr = new x509.Pkcs10CertificateRequest(csrPem);
  assert.equal((csr.publicKey.algorithm as EcKeyAlgorithm).namedCurve, 'P-384');
  assert.equal(csr.signatureAlgorithm.name, 'ECDSA');
  assert.equal(((csr.signatureAlgorithm as EcdsaParams).hash as Algorithm).name, 'SHA-384');
  assert.ok(await csr.verify(), 'actual PKCS#10 signature verifies');
  assert.equal(createPrivateKey(keyPem).asymmetricKeyDetails?.namedCurve, 'secp384r1');
  assert.ok(createPublicKey(keyPem).export({ type: 'spki', format: 'der' }).equals(Buffer.from(csr.publicKey.rawData)),
    'stored PKCS#8 private key matches the CSR public key');
  return csr;
}

test('Account operator and application distinguish absent state from unreadable or damaged state', async t => {
  const f = fixture('account');
  t.after(f.close);
  const operatorIdentity = () => accountMtlsIdentity.selectMtlsIdentity(
    accountMtlsIdentity.readMtlsState(f.file, readOperatorFile));
  unlinkSync(f.file);
  assert.equal(operatorIdentity(), null);
  assert.equal(await f.mtls.outboundIdentity(), null);
  assert.throws(() => statSync(f.file), {code:'ENOENT'});
  for (const raw of ['{', 'null', '[]', '{"enforce":true}', '{"enforce":"false"}', '{"key":"orphaned"}']) {
    const damaged = fixture('account');
    try {
      writeFileSync(damaged.file, raw);
      assert.throws(() => accountMtlsIdentity.selectMtlsIdentity(
        accountMtlsIdentity.readMtlsState(damaged.file,readOperatorFile)), /account_mtls_/);
      await assert.rejects(async () => damaged.mtls.outboundIdentity(), /account_mtls_/);
      assert.equal(readFileSync(damaged.file, 'utf8'),raw);
    } finally { damaged.close(); }
  }
  writeFileSync(f.file, '{"enforce":false}', {mode:0o600});
  assert.equal(operatorIdentity(), null);
  assert.throws(() => accountMtlsIdentity.readMtlsState(f.file, () => { throw Error(); }), /account_mtls_/);
});

for (const app of ['sso', 'account'] as const) {
  test(app + ': disabled mTLS can use HTTPS, but a missing or expired enabled identity must stop the call', async () => {
    const {key,keys} = await pair();
    const mismatched=await issue((await pair()).keys.publicKey,'other');
    const cert = await issue(keys.publicKey,'expired',true);
    for (const state of [{enforce:true,key,cert:mismatched},{enforce:true,cert:mismatched},{enforce:true},{enforce:true,key},{enforce:true,cert},{enforce:true,key,cert},{enforce:true,key,cert:'broken'}]) {
      const f = fixture(app,state);
      try {
        await assert.rejects(async () => f.mtls.outboundIdentity());
        assert.equal((await f.mtls.getStatus()).enforce,true);
        if(state.cert===mismatched)assert.equal((await f.mtls.getStatus()).state,'not_configured');
        assert.equal((await f.mtls.setEnforce(true)).ok,false);
        assert.ok(f.unchangedSinceRead());
        assert.equal((await f.mtls.setEnforce(false)).ok,true);
        assert.equal((await f.mtls.getStatus()).enforce,false);
        assert.equal(await f.mtls.outboundIdentity(),null);
      } finally { f.close(); }
    }
    const disabled = fixture(app,{enforce:false,key,cert});
    try { assert.equal(await disabled.mtls.outboundIdentity(),null); }
    finally { disabled.close(); }
  });

  test(`${app}: fresh setup creates a verified P-384/SHA-384 CSR and a matching pending key`, async () => {
    const f = fixture(app);
    try {
      const { cn, csr } = await f.mtls.startSetup('new-client');
      assert.equal(cn, 'new-client');
      const state = f.snapshot();
      const parsed = await checkCsr(csr, state.pendingKey!);
      assert.equal(parsed.subject, 'CN=new-client');
      assert.equal(state.key, undefined);
      assert.equal(state.cert, undefined);
      assert.equal((await f.mtls.getStatus()).pending, true);
      assert.equal(await f.mtls.outboundIdentity(), null);
      assert.equal(f.fileMode(), 0o600);
    } finally { f.close(); }
  });

  for (const enforce of [true, false]) {
    test(`${app}: P-256 active identity survives P-384 pending setup with enforcement ${enforce}`, async () => {
      const legacy = await pair();
      const cert = await issue(legacy.keys.publicKey, 'legacy-client');
      const f = fixture(app, { key: legacy.key, cert, cn: 'legacy-client', enforce });
      try {
        const initial = JSON.stringify(f.snapshot());
        assert.equal((await f.mtls.getStatus()).enforce, enforce);
        if (enforce) sameIdentity(await f.mtls.outboundIdentity(), legacy.key, cert);
        else assert.equal(await f.mtls.outboundIdentity(), null);
        assert.ok(f.unchangedSinceRead(), 'loading an old identity does not rewrite or migrate it');
        assert.ok(JSON.stringify(f.snapshot()) === initial);

        const { csr } = await f.mtls.startSetup('next-client');
        const pending = f.snapshot();
        const parsed = await checkCsr(csr, pending.pendingKey!);
        assert.ok(pending.key === legacy.key, 'starting setup preserves the old private key bytes');
        assert.ok(pending.cert === cert, 'starting setup preserves the old certificate bytes');
        assert.equal(pending.cn, 'legacy-client');
        assert.equal(pending.enforce, enforce);
        if (enforce) sameIdentity(await f.mtls.outboundIdentity(), legacy.key, cert);
        else assert.equal(await f.mtls.outboundIdentity(), null);

        const pendingSnapshot = JSON.stringify(pending);
        const stranger = await pair(nextAlgorithm);
        for (const [candidate, reason] of [
          [cert, 'key_mismatch'],
          [await issue(stranger.keys.publicKey, 'other-p384-client'), 'key_mismatch'],
          [await issue(parsed.publicKey, 'next-client', true), 'expired'],
          ['not a certificate', 'parse_failed'],
        ]) {
          const result = await f.mtls.installCert(candidate);
          assert.ok(!result.ok && result.reason === reason);
          assert.ok(JSON.stringify(f.snapshot()) === pendingSnapshot, 'rejection preserves active and pending state');
        }

        const leaf = await issue(parsed.publicKey, 'next-client');
        const leafInfo = new x509.X509Certificate(leaf);
        assert.equal(leafInfo.signatureAlgorithm.name, 'RSASSA-PKCS1-v1_5');
        assert.equal(((leafInfo.signatureAlgorithm as RsaHashedImportParams).hash as Algorithm).name, 'SHA-256');
        assert.ok(new X509Certificate(leaf).verify(new X509Certificate(ca.toString('pem')).publicKey));
        assert.ok((await f.mtls.installCert(ca.toString('pem') + '\n' + leaf)).ok);
        const active = f.snapshot();
        assert.ok(active.key === pending.pendingKey, 'valid matching certificate promotes exactly the pending key');
        assert.equal(active.pendingKey, undefined);
        assert.equal(active.pendingCn, undefined);
        assert.equal(active.enforce, true);
        assert.ok(active.cert!.startsWith(leaf), 'RSA CA / EC leaf chain is normalized leaf-first');
        sameIdentity(await f.mtls.outboundIdentity(), pending.pendingKey!, active.cert!);

        const renewal = await issue(parsed.publicKey, 'next-client');
        assert.ok((await f.mtls.installCert(renewal)).ok);
        sameIdentity(await f.mtls.outboundIdentity(), pending.pendingKey!, renewal);
      } finally { f.close(); }
    });
  }

  test(`${app}: existing P-256 renewal and previously pending P-256 import stay compatible`, async () => {
    const legacy = await pair();
    const cert = await issue(legacy.keys.publicKey, 'legacy-client');
    const f = fixture(app, { key: legacy.key, cert, cn: 'legacy-client', enforce: true });
    try {
      const renewal = await issue(legacy.keys.publicKey, 'legacy-client');
      assert.ok((await f.mtls.installCert(renewal)).ok);
      sameIdentity(await f.mtls.outboundIdentity(), legacy.key, renewal);
      assert.equal(createPrivateKey(f.snapshot().key!).asymmetricKeyDetails?.namedCurve, 'prime256v1');
      assert.equal(f.snapshot().pendingKey, undefined);
    } finally { f.close(); }

    const pending = await pair();
    const oldSetup = fixture(app, {
      key: legacy.key, cert, cn: 'legacy-client', enforce: true,
      pendingKey: pending.key, pendingCn: 'already-pending',
    });
    try {
      sameIdentity(await oldSetup.mtls.outboundIdentity(), legacy.key, cert);
      assert.ok(oldSetup.unchangedSinceRead());
      const issued = await issue(pending.keys.publicKey, 'already-pending');
      assert.ok((await oldSetup.mtls.installCert(issued)).ok);
      sameIdentity(await oldSetup.mtls.outboundIdentity(), pending.key, issued);
      assert.equal(oldSetup.snapshot().pendingKey, undefined);
    } finally { oldSetup.close(); }
  });
}

// Run the real one-shot CLI logic. Stub only infrastructure, the privileged
// admission reader and the standard streams. Keep both mTLS implementations.
for (const app of ['sso','account'] as const) {
  test(app + ' first-run transport is held, creates one CSR and refuses replacement', async t => {
    const f = fixture(app);
    t.after(f.close);
    if (app === 'account') unlinkSync(f.file);
    const source = new URL(app === 'sso' ? '../src/setup/pqTransport.ts' :
      '../account/server/src/setup/pqTransport.ts', import.meta.url);
    const code = ts.transpileModule(readFileSync(source,'utf8'), {compilerOptions:{
      target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.CommonJS, esModuleInterop:true,
    }}).outputText;
    let held = false;
    const modules: Record<string,unknown> = {
      '../config.js':{config:{pqFreshInstall:true, databaseUrl:'postgres://localhost/fixture',
        keyEncryptionKey:'1'.repeat(64)},isConfigured:()=>true},
      '../pqc/migrationAdmission.js':{readMigrationAdmission:()=>({phase:held?'attest':'released'})},
      './pqInstall.js':{freshInstallRequested,requireEmptyInstallation:async()=>{}},
      '../pqc/operatorApplication.js':{readOperatorFile},
      'node:path':require('node:path'),'node:fs':require('node:fs'),
      '../mtls.js':f.mtls,
      '../db.js':{pool:{end:async()=>{},connect:async()=>({
        query:async (sql:string)=>({rows:sql.includes('pg_try_advisory_lock')?
          [{locked:true,schema_name:'public',db_name:'fixture'}]:[...f.values.keys()].map(key=>({key}))}),
        release:()=>{},
      })}},
    };
    async function invoke(command:string, input = '') {
      let output = '';
      const processFixture = {argv:['node','fixture',command],exitCode:0,stdin:[Buffer.from(input)],
        env:{PQC_FRESH_INSTALL:'1',PQC_REQUIRED:'1',MTLS_STATE_FILE:f.file},
        getuid:()=>process.getuid!(),
        stdout:{write:(data:string)=>{output+=data;}},stderr:{write:()=>{}}};
      await runInNewContext('(async()=>{'+code+'})()', {
        exports:{},process:processFixture,Buffer,URL,
        require:(id:string)=>{assert.ok(Object.hasOwn(modules,id));return modules[id];},
      });
      assert.ok(!output.includes('PRIVATE KEY'));
      if (processFixture.exitCode) assert.equal(output,'');
      return {output, success:processFixture.exitCode===0};
    }
    assert.equal((await invoke('request')).success,false);
    held = true;
    const generated = await invoke('request');
    assert.equal(generated.success,true);
    const state = f.snapshot();
    const parsed = await checkCsr(generated.output, state.pendingKey!);
    assert.equal((await invoke('request')).success,false);
    assert.equal((await invoke('install','invalid')).success,false);
    assert.ok(f.snapshot().pendingKey === state.pendingKey);
    const cert = await issue(parsed.publicKey, state.pendingCn!);
    assert.equal((await invoke('install',cert)).success,true);
    assert.equal((await invoke('request')).success,false);
    assert.equal((await invoke('install',cert)).success,false);
    sameIdentity(await f.mtls.outboundIdentity(),state.pendingKey!,cert);
  });
}

test('operator accepts the SSO settings adapter with or without mTLS and never falls back on bad material',async()=>{
  const {key,keys}=await pair();
  const cert=await issue(keys.publicKey,'operator');
  const kek=randomBytes(32),iv=randomBytes(12),cipher=createCipheriv('aes-256-gcm',kek,iv);
  const body=Buffer.concat([cipher.update(key),cipher.final()]);
  const settings={mtls_enforce:'true',mtls_cert:cert,
    mtls_private_key:'enc:v1:'+Buffer.concat([iv,cipher.getAuthTag(),body]).toString('base64')};
  const origins=['https://app.local'];
  for(const values of [settings,{mtls_enforce:'false'},{}]){
    const transport=lazyOperatorTransport(async()=>operatorIdentity(values,kek,origins));
    try {
      // Reach the path check after preparing the identity. No socket is opened.
      await assert.rejects(transport.request(origins[0]+'/unrelated',{}),{code:'operator_transport_scope'});
    } finally { await transport.close(); }
  }
  for(const values of [{mtls_enforce:'true'},{...settings,mtls_cert:'broken'},{...settings,mtls_enforce:'invalid'}])
    assert.throws(()=>operatorIdentity(values,kek,origins));
  assert.throws(()=>operatorIdentity(settings,randomBytes(32),origins));
  kek.fill(0);
});
