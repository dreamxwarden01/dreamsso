import assert from 'node:assert/strict';
import test from 'node:test';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import ts from 'typescript';
import * as application from '../src/pqc/operatorApplication.js';
import * as runtimeConfig from '../src/pqc/runtimeConfig.js';
import * as errors from '../src/pqc/errors.js';
import { admitConfiguredKek } from '../src/ops/kekEntrypoint.js';
import { legacyDatabaseTarget, splitDatabaseMode } from '../src/setup/database.js';

const issuer = 'https://identity.example.invalid';
const key = crypto.randomBytes(32).toString('hex');

// Exercise the actual entrypoint code without using dotenv, real transports,
// a local database, a clock device, or the application's background workers.
function load(file: string, dependencies: Record<string, unknown>, env: NodeJS.ProcessEnv = {}) {
  const exports: Record<string, any> = {};
  const text = fs.readFileSync(new URL('../src/' + file + '.ts', import.meta.url), 'utf8');
  const code = ts.transpileModule(text, {
    compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.CommonJS, esModuleInterop: true },
  }).outputText;
  vm.runInNewContext(code, { exports, Buffer, process: { env, cwd: () => '/fixture' },
    require: (name: string) => dependencies[name] ?? {} }, { filename: file });
  return exports;
}

test('only unconfigured installations without a KEK control declaration can enter setup', async () => {
  const blank = { databaseUrl: '', issuer, keyEncryptionKey: '' };
  await (await admitConfiguredKek(blank, {}))();
  for (const control of ['', '/fixture/control']) {
    await assert.rejects(admitConfiguredKek(blank, { DREAMSSO_KEK_CONTROL: control }));
    await assert.rejects(admitConfiguredKek({ ...blank, databaseUrl: 'fixture', keyEncryptionKey: key },
      { DREAMSSO_KEK_CONTROL: control, PQC_FRESH_INSTALL: '1' }));
  }
  const observed: string[] = [];
  const entry = load('ops/kekEntrypoint', {
    '../pqc/runtimeConfig.js': { configuredTrustPaths: () => null },
    './kekAdmission.js': { async guardKekStartup(input: { databaseUrl: string }) {
      observed.push(input.databaseUrl); throw Error('closed');
    } },
  });
  await assert.rejects(entry.admitConfiguredKek({ ...blank, databaseUrl: 'fixture' }), /closed/);
  assert.deepEqual(observed, ['fixture']);
});

test('service boot and manual migration cannot reach any writer before admission', async () => {
  for (const [file, entry] of [['src/server.ts', 'main'], ['scripts/migrate.ts', 'migrate']]) {
    const text = fs.readFileSync(new URL('../' + file, import.meta.url), 'utf8');
    const tree = ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true);
    const fn = tree.statements.find(n => ts.isFunctionDeclaration(n) && n.name?.text === entry);
    assert.ok(fn);
    const source = ts.transpileModule(fn.getText(tree) + '\n' + entry + '()', {
      compilerOptions: { target: ts.ScriptTarget.ES2022 },
    }).outputText;
    const steps: string[] = [];
    const invoke = () => vm.runInNewContext(source, {
      config: { databaseUrl: 'fixture' }, lifecycle: { stopping: false },
      process: { env: {} }, splitDatabaseMode, freshInstallRequested: () => false,
      admitConfiguredKek: async () => { steps.push('gate'); throw Error('closed'); },
      initializePqTrust: () => steps.push('trust'), resolveSetupState: () => steps.push('setup'),
      runMigrations: () => steps.push('migration'), wakeActivatedEvents() {},
    });
    await assert.rejects(invoke(), /closed/);
    assert.deepEqual(steps, ['gate']);
  }
});

test('legacy migration rejects split mode and holds admission through pool shutdown', async () => {
  const text = fs.readFileSync(new URL('../scripts/migrate.ts', import.meta.url), 'utf8');
  const tree = ts.createSourceFile('migrate.ts', text, ts.ScriptTarget.Latest, true);
  const fn = tree.statements.find(n => ts.isFunctionDeclaration(n) && n.name?.text === 'migrate');
  assert.ok(fn);
  const js = ts.transpileModule(fn.getText(tree) + '\nmigrate()', {
    compilerOptions: { target: ts.ScriptTarget.ES2022 },
  }).outputText;
  const steps: string[] = [];
  const run = (env: NodeJS.ProcessEnv, failure = false) => vm.runInNewContext(js, {
    config: { databaseUrl: 'fixture' }, process: { env }, splitDatabaseMode,
    admitConfiguredKek: async () => { steps.push('gate'); return async () => steps.push('release'); },
    runMigrations: async () => { steps.push('migrate'); if (failure) throw Error('refused'); },
    pool: { end: async () => steps.push('close') },
  });
  await assert.rejects(run({ DREAMSSO_DB_MODE: 'split' }), /legacy_migration_database_required/);
  await assert.rejects(run({ DREAMSSO_KEK_CONTROL: '/fixture/control' }), /database_mode_invalid/);
  assert.deepEqual(steps, []);
  await run({});
  assert.deepEqual(steps, ['gate', 'migrate', 'close', 'release']);
  steps.length = 0;
  await assert.rejects(run({}, true), /refused/);
  assert.deepEqual(steps, ['gate', 'migrate', 'close', 'release']);
});

test('wizard does not migrate or adopt an enrolled database, even with no control mount', async () => {
  const calls: string[] = [];
  const config = (env: NodeJS.ProcessEnv) => load('setup/config', {
    'node:path': path, '../config.js': { isValidKek: () => true }, './database.js': { legacyDatabaseTarget, splitDatabaseMode },
    pg: { Pool: class {
      async query(sql: string) {
        assert.match(sql, /public\.sso_kek_epochs/);
        calls.push('read'); return { rows: [{ allowed: false, initialized: true, empty: false }] };
      }
      async end() { calls.push('close'); }
    } },
  }, { ...env, KEY_ENCRYPTION_KEY: key });
  await assert.rejects(config({ DREAMSSO_KEK_CONTROL: '/fixture' }).applyAndPersist({ issuer }), /database_mode_invalid/);
  await assert.rejects(config({ DREAMSSO_KEK_CONTROL: '/fixture', DREAMSSO_DB_MODE: 'split' })
    .applyAndPersist({ issuer }), /database_setup_unavailable/);
  assert.deepEqual(calls, []);
  await assert.rejects(config({}).applyAndPersist({ issuer }), /database_setup_unavailable/);
  assert.deepEqual(calls, ['read', 'close']);
  const clock = load('pqc/clockRecoveryCli', {}, { DREAMSSO_KEK_CONTROL: '/fixture' });
  await assert.rejects(clock.clockRecoveryCommand(['reset']), /clock_recovery_maintenance/);
});

test('operator checks before use, releases on failed creation and keeps offline legacy inspection', async () => {
  const control = '/fixture/control';
  const env: NodeJS.ProcessEnv = { ISSUER: issuer, SSO_BACKCHANNEL_V2_CLIENTS: 'account',
    KEY_ENCRYPTION_KEY: key, PQC_REQUIRED: '1', PQC_BUILD_ID: 'a'.repeat(40), PQC_HOST_TIME_READY_FILE:'/fixture/ready.json',
    PQC_TRUST_FILE: '/fixture/pins', PQC_STATE_DIRECTORY: '/fixture/state' };
  const calls: string[] = [];
  const operator = load('pqcOperatorEnvironment', {
    './pqc/operatorApplication.js': { ...application, existingOperatorEnv(names: string[]) {
      assert.ok(names.includes('DREAMSSO_KEK_CONTROL')); return { ...env };
    } },
    './pqc/runtimeConfig.js': runtimeConfig, './pqc/errors.js': errors,
    './pqc/operatorTransport.js': { lazyOperatorTransport: () => ({ close: async () => calls.push('closed') }) },
    './ops/kekAdmission.js': { async guardKekStartup(input: { env: NodeJS.ProcessEnv }) {
      assert.equal(input.env.DREAMSSO_KEK_CONTROL, control);
      calls.push('acquired'); return async () => calls.push('released');
    } },
  }).createOperatorEnvironment;
  for (const command of ['local-status', 'policy-inspect', 'provision-prepare']) {
    const app = await operator({ command }); await app.close();
  }
  await assert.rejects(operator({ command: 'rotation-status' }));
  env.DREAMSSO_KEK_CONTROL = control;
  await assert.rejects(operator({ command: 'local-status' }));
  env.DATABASE_URL = 'fixture';
  for (const command of ['provision-prepare', 'provision-inspect', 'provision-publish']) {
    await assert.rejects(operator({ command }));
  }
  assert.ok(!calls.includes('acquired'));
  calls.length = 0;
  const app = await operator({ command: 'local-status' });
  assert.deepEqual(calls, ['acquired']);
  await app.close(); await app.close();
  assert.deepEqual(calls, ['acquired', 'closed', 'released']);
  env.PQC_BUILD_ID = 'invalid';
  calls.length = 0;
  await assert.rejects(operator({ command: 'rotation-advance' }));
  assert.deepEqual(calls, ['acquired', 'closed', 'released']);
});

test('attestation holds the lease until SQL cleanup even on initialization failure', async () => {
  const calls: string[] = [];
  const entry = load('ops/attestationEnvironment', {
    pg: { Pool: class {
      on() {}
      async connect() { calls.push('read'); throw Error('fixture'); }
      async end() { calls.push('closed'); }
    } },
    './attestation.js': { need: assert.ok },
    '../pqc/runtimeConfig.js': runtimeConfig,
    './kekAdmission.js': { async guardKekStartup() {
      calls.push('acquired'); return async () => calls.push('released');
    } },
  }, { DATABASE_URL: 'fixture', ISSUER: issuer, KEY_ENCRYPTION_KEY: key,
    PQC_REQUIRED: '1', PQC_TRUST_FILE: '/fixture/pins', PQC_STATE_DIRECTORY: '/fixture/state' });
  await assert.rejects(entry.createSsoAttestationEnvironment({ participant: { databaseTarget: { schema: 'public' } } }), /fixture/);
  assert.deepEqual(calls, ['acquired', 'read', 'closed', 'released']);
});

test('a drain preserves completed-registration replay and blocks a new commit after the role lock', async () => {
  const proofHash = crypto.randomBytes(32), requestHash = crypto.randomBytes(32);
  let replay = true, held = false;
  class InvitationError extends Error {
    constructor(readonly status: number, code: string) { super(code); }
  }
  const { commitRegistration } = load('registrationStore', {
    './invitations.js': { InvitationError },
    './rbac/roleChanges.js': { async lockRoleWrites() { held = true; } },
    './ops/kekAdmission.js': { registrationHeld: () => held },
  });
  const db = { async query(sql: string) {
    assert.match(sql, /^SELECT .* FROM registration_completions/);
    return { rows: replay ? [{ user_sub: 'user', request_hash: requestHash }] : [] };
  } };
  const prior = await commitRegistration(db, { proofHash, requestHash });
  assert.equal(prior.replayed, true);
  await assert.rejects(commitRegistration(db, { proofHash, requestHash: crypto.randomBytes(32) }),
    { status: 409, message: 'registration_completed' });
  held = false; replay = false;
  await assert.rejects(commitRegistration(db, { proofHash, requestHash }),
    { status: 503, message: 'registration_unavailable' });
});

test('registration drain responds before proof consumption and expensive password hashing', async () => {
  let complete!: (req: unknown, res: unknown) => Promise<unknown>;
  let checks = 0;
  load('routes/register', {
    express: { Router: () => ({ get() {}, head() {}, post(route: string, handler: typeof complete) {
      if (route === '/internal/register/complete') complete = handler;
    } }) },
    'node:crypto': crypto,
    '../db.js': { pool: { async query(sql: string) {
      assert.match(sql, /^SELECT request_hash FROM registration_completions/); return { rows: [] };
    } } },
    '../config.js': { config: { keyEncryptionKey: key } },
    '../settings.js': { getSetting: async () => 'true' },
    './reset.js': { isPortalAssertion: async () => true },
    './security.js': { passwordComplexityOk: () => true },
    '../invitationMail.js': { invitationProofHash: () => crypto.randomBytes(32) },
    '../registrationStore.js': { registrationHeld() { checks++; return true; } },
  });
  const res = { statusCode: 0, status(code: number) { this.statusCode = code; return this; }, json(body: any) { return body; } };
  const result = await complete({ body: { username: 'user', email: 'sample@example.invalid',
    token: '1'.repeat(96), display_name: 'Example', password: 'fixture' } }, res) as { error: string };
  assert.equal(res.statusCode, 503);
  assert.equal(result.error, 'registration_unavailable');
  assert.equal(checks, 1);
});
