import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import vm from 'node:vm';
import ts from 'typescript';
import { legacyDatabaseTarget, splitDatabaseMode } from '../src/setup/database.js';

// Run the real boot sequence without creating a pool, server, crypto service or Redis connection.
const code = fs.readFileSync(new URL('../src/server.ts', import.meta.url), 'utf8');
const tree = ts.createSourceFile('server.ts', code, ts.ScriptTarget.Latest, true);
const main = tree.statements.find(n => ts.isFunctionDeclaration(n) && n.name?.text === 'main')!;
const boot = ts.transpileModule(main.getText(tree) + '\nmain()', {
  compilerOptions: { target: ts.ScriptTarget.ES2022 },
}).outputText;

function fixture(env: NodeJS.ProcessEnv, flags: {
  empty?: boolean; splitTarget?: boolean; noUrl?: boolean; missingKey?: boolean;
  unprepared?: boolean; fresh?: boolean; setup?: boolean; held?: boolean;
} = {}) {
  const steps: string[] = [];
  const mark = (name: string) => () => { steps.push(name); };
  const run = () => vm.runInNewContext(boot, {
    process: { env }, config: { databaseUrl: flags.noUrl ? '' : 'fixture', issuer: env.ISSUER, accountClientId: 'account' },
    splitDatabaseMode, legacyDatabaseTarget,
    async admitConfiguredKek() {
      steps.push('guard');
      if (flags.held) throw Error('maintenance');
      return mark('release');
    },
    pool: { async query(sql: string) {
      assert.match(sql, /^\s*SELECT/);
      steps.push('inspect');
      return { rows: [{ allowed: !flags.splitTarget, initialized: !flags.empty, empty: !!flags.empty }] };
    } },
    freshInstallRequested: () => !!flags.fresh, pqConfigurationDeclared: () => !!flags.fresh,
    isConfigured: () => !flags.noUrl && !flags.missingKey,
    async verifySchema() { steps.push('verify'); if (flags.unprepared) throw Error('pending'); },
    assertEmailChangeSchema: mark('email'), initializePqTrust: mark('pq'), wakeActivatedEvents() {},
    resolveSetupState: mark('resolve'), isSetupConfigured: () => !flags.empty && !flags.noUrl,
    isSetupComplete: () => !flags.empty && !flags.noUrl && !flags.setup,
    getSetting: async () => null, currentPqRuntime: () => ({peerOrigin: () => env.ACCOUNT_PORTAL_URL}),
    ensureSetupToken: mark('wizard'), requireEmptyInstallation: mark('empty-check'),
    localSsoBinding: () => 'fixture', createPqInstall: mark('install'), useDirectoryInstaller: () => {},
    lifecycle: { stopping: false, listen: mark('listen') },
    migrationAdmission: { enabled: true, startBusiness: mark('admission') },
  });
  return { steps, run };
}

test('configured runtime and directory installer fail before trust initialization on a missing migration', async () => {
  assert.doesNotMatch(code, /\brunMigrations\b/);
  for (const fresh of [true, false]) {
    const f = fixture({ DREAMSSO_DB_MODE: 'split' }, { fresh, unprepared: true });
    await assert.rejects(f.run(), /pending/);
    assert.deepEqual(f.steps, ['guard', 'verify']);
  }
  const legacy = fixture({}, { unprepared: true });
  await assert.rejects(legacy.run(), /pending/);
  assert.deepEqual(legacy.steps, ['guard', 'inspect', 'verify']);
  const ready = fixture({ DREAMSSO_DB_MODE: 'split' });
  await ready.run();
  assert.deepEqual(ready.steps, ['guard','verify','email','pq','resolve','admission','listen']);
});

test('the KEK lease precedes all setup, schema and application work', async () => {
  const env = { DREAMSSO_DB_MODE: 'split', DREAMSSO_KEK_CONTROL: '/fixture/control' };
  for (const profile of [env, { DREAMSSO_DB_MODE: 'split' }, {}]) {
    const f = fixture(profile, { held: true });
    await assert.rejects(f.run(), /maintenance/);
    assert.deepEqual(f.steps, ['guard']);
  }
  const open = fixture(env);
  await open.run();
  assert.deepEqual(open.steps, ['guard','verify','email','pq','resolve','admission','listen']);
});

test('a pre-migrated split first install can still reach the held directory listener', async () => {
  const f = fixture({ DREAMSSO_DB_MODE:'split', ISSUER:'https://sso.example',
    ACCOUNT_PORTAL_URL:'https://account.example' }, { fresh:true, setup:true });
  await f.run();
  assert.deepEqual(f.steps,['guard','verify','email','pq','resolve','empty-check','install','admission','listen']);
});

test('only blank legacy installations may bootstrap without a migration history', async () => {
  for (const noUrl of [true, false]) {
    const blank = fixture({}, { empty: true, noUrl });
    await blank.run();
    assert.deepEqual(blank.steps, ['guard', ...(noUrl ? [] : ['inspect']), 'pq','wizard','listen']);
  }
  for (const flags of [{ noUrl: true }, { missingKey: true }, { empty: true }, { setup: true }]) {
    const f = fixture({ DREAMSSO_DB_MODE: 'split' }, flags);
    await assert.rejects(f.run(), /database_/);
    assert.ok(!f.steps.includes('wizard') && !f.steps.includes('listen'));
  }
  const hidden = fixture({}, { splitTarget: true, empty: true });
  await assert.rejects(hidden.run(), /database_setup_unavailable/);
  assert.deepEqual(hidden.steps, ['guard', 'inspect']);
});

test('the service rejects invalid profiles and deployment credentials before any database access', async () => {
  const credentials = ['DREAMSSO_MIGRATION_URL', 'DREAMSSO_KEK_MAINTENANCE_URL', 'DREAMSSO_KEK_INVENTORY_URL'];
  for (const env of [{ DREAMSSO_DB_MODE: 'wrong' }, { DREAMSSO_KEK_CONTROL: '/fixture/control' },
    ...credentials.flatMap(name => [{ [name]: 'synthetic' }, { [name + '_FILE']: '/fixture/secret', DREAMSSO_DB_MODE: 'split' }])]) {
    const f = fixture(env);
    await assert.rejects(f.run(), /^(Error: )?(database_mode_invalid|migration_credentials_in_runtime)$/);
    assert.deepEqual(f.steps, []);
  }
});

test('legacy setup checks role and marker before DDL or saving credentials', async () => {
  const text = fs.readFileSync(new URL('../src/setup/config.ts', import.meta.url), 'utf8');
  const js = ts.transpileModule(text, {
    compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.CommonJS, esModuleInterop: true },
  }).outputText;
  const calls: string[] = [];
  let allowed = false;
  const dependencies: Record<string,unknown> = {
    'node:path': path, './database.js': { splitDatabaseMode, legacyDatabaseTarget },
    '../config.js': { isValidKek: () => true, applyConfig: () => calls.push('apply') },
    '../db.js': { reconnectDb() {} }, '../redis.js': { reconnectRedis() {} },
    './state.js': { markConfigured: () => calls.push('configured') },
    'node:fs': { readFileSync: () => 'schema', writeFileSync: () => calls.push('save') },
    '../db/migrations.js': { runMigrations: () => calls.push('migrate') },
    pg: { Pool: class {
      async query(sql: string, values: unknown[][]) {
        if (sql === 'schema') { calls.push('initialize'); return; }
        assert.match(sql, /public\.dreamsso_role_profile/);
        assert.match(sql, /public\.sso_kek_epochs/);
        assert.match(sql, /session_user/);
        assert.match(sql, /current_user/);
        assert.ok(values[0].includes('dreamsso_migrator') && values[0].includes('dreamsso_runtime'));
        assert.ok(values[0].includes('dreamsso_kek_maintainer') && values[0].includes('dreamsso_kek_reader'));
        calls.push('inspect');
        return { rows: [{ allowed, empty: true, initialized: false }] };
      }
      async end() {}
    } },
  };
  const exports: Record<string,any> = {};
  const env: NodeJS.ProcessEnv = { DREAMSSO_DB_MODE: 'split' };
  vm.runInNewContext(js, { exports, process: { env, cwd: () => '/fixture' },
    require: (name: string) => dependencies[name] ?? {} });
  const input = { issuer: 'https://issuer.example', databaseUrl: 'fixture', redisUrl: 'fixture', rpId: '', origins: '' };
  await assert.rejects(exports.applyAndPersist(input), /database_setup_unavailable/);
  assert.deepEqual(calls, []);
  delete env.DREAMSSO_DB_MODE;
  await assert.rejects(exports.applyAndPersist(input), /database_setup_unavailable/);
  assert.deepEqual(calls, ['inspect']);
  calls.length = 0;
  allowed = true;
  await exports.applyAndPersist(input);
  assert.deepEqual(calls, ['inspect','initialize','migrate','save','apply','configured']);
});
