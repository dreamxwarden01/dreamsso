import assert from 'node:assert/strict';
import test from 'node:test';
import crypto, { randomBytes, randomUUID } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import vm from 'node:vm';
import express from 'express';
import pg from 'pg';
import ts from 'typescript';
import { uuidv7 } from 'uuidv7';
import { SYSTEM_ROLES, PERMISSIONS } from '../src/rbac/catalog.js';
import { identityConflict } from '../src/identityConflicts.js';

// Exercise the real setup transaction and route against a generated database.
// Hashing and local setup-latch/token side effects are synthetic; no .env,
// host setup files, real secrets, external services or production DB are used.
test('bootstrap completion binds its original login marker before commit', async t => {
  const source = process.env.DREAMSSO_ROLE_SYNC_TEST_DATABASE_URL;
  const redisSource = process.env.DREAMSSO_AUTH_TEST_REDIS_URL;
  if (!source || !redisSource) throw new Error('Generated PostgreSQL and Redis fixtures are required.');
  const address = new URL(source), redisAddress = new URL(redisSource);
  if (address.hostname !== '127.0.0.1' || address.pathname !== '/dreamsso_role_sync_test'
    || redisAddress.hostname !== '127.0.0.1' || redisAddress.pathname !== '/15') {
    throw new Error('Only generated loopback PostgreSQL/Redis fixtures are allowed.');
  }
  const schema = 'setup_generation_' + randomUUID().replaceAll('-', '');
  const admin = new pg.Pool({ connectionString: source, max: 2 });
  address.searchParams.set('options', `-c search_path=${schema},public`);
  process.env.DATABASE_URL = address.href;
  process.env.REDIS_URL = redisSource;
  process.env.DOTENV_CONFIG_PATH = '/dev/null';
  process.env.KEY_ENCRYPTION_KEY = randomBytes(32).toString('hex');
  process.env.ISSUER = 'https://setup.example.invalid';
  process.env.ACCOUNT_PORTAL_URL = 'https://account.example.invalid';
  const { pool } = await import('../src/db.js');
  const { redis } = await import('../src/redis.js');
  const flow = await import('../src/oidc/loginFlow.js');
  const sessions = await import('../src/oidc/sessions.js');
  let created = false, completeCalls = 0, clearCalls = 0, failMarker = false;
  let afterCommit: ((sub: string) => Promise<void>) | undefined;
  let lastSub = '', markerAtCommit = '', markerAtCreation = '';
  const commitObservations: Array<{ identityVisibleInside: boolean; identityVisibleOutside: boolean; marker: string }> = [];
  const database = { connect: async () => {
    const client = await pool.connect();
    return {
      query: async (sql: string, values?: unknown[]) => {
        if (sql.includes('INSERT INTO identities')) lastSub = String(values?.[0]);
        if (sql.includes("nextval('sso_login_flow_seq')") && failMarker) throw new Error('synthetic_sequence_unavailable');
        if (sql === 'COMMIT') {
          const internal = await client.query('SELECT 1 FROM identities WHERE sub=$1', [lastSub]);
          const external = await pool.query('SELECT 1 FROM identities WHERE sub=$1', [lastSub]);
          markerAtCommit = (await client.query("SELECT currval('sso_login_flow_seq')::text AS generation")).rows[0].generation;
          commitObservations.push({ identityVisibleInside: internal.rowCount === 1,
            identityVisibleOutside: external.rowCount === 1, marker: markerAtCommit });
          const result = await client.query(sql, values);
          if (afterCommit) await afterCommit(lastSub);
          return result;
        }
        return client.query(sql, values);
      },
      release: () => client.release(),
    };
  } };
  async function load(file: string, dependencies: Record<string, unknown>) {
    const source = await readFile(new URL('../src/' + file, import.meta.url), 'utf8');
    const code = ts.transpileModule(source, { compilerOptions: { module: ts.ModuleKind.CommonJS,
      target: ts.ScriptTarget.ES2022, esModuleInterop: true } }).outputText;
    const exports: Record<string, any> = {};
    vm.runInNewContext(code, { exports, Buffer, Date, URL, console: { warn() {}, error() {} },
      require(name: string) { assert.ok(Object.hasOwn(dependencies, name), 'Unexpected setup dependency ' + name); return dependencies[name]; } }, { filename: file });
    return exports;
  }
  const finish = await load('setup/finish.ts', {
    argon2: { argon2id: 2, hash: async () => 'synthetic-password-hash' }, uuidv7: { uuidv7 },
    '../rbac/provisioningProfile.js': await import('../src/rbac/provisioningProfile.js'),
    '../db.js': { pool: database }, '../rbac/catalog.js': { SYSTEM_ROLES, PERMISSIONS },
    '../secretbox.js': { sealSecret() { assert.fail('Email is not configured in this fixture'); } },
    '../routes/security.js': { passwordComplexityOk: () => true },
    './pqInstall.js': await import('../src/setup/pqInstall.js'),
    './state.js': { markComplete: () => { completeCalls++; } },
    './token.js': { clearSetupToken: () => { clearCalls++; } }, '../oidc/loginFlow.js': flow,
  });
  const route = await load('routes/setup.ts', {
    express, 'node:crypto': crypto, '../identityConflicts.js': { identityConflict },
    '../setup/state.js': { isSetupComplete: () => false, isSetupConfigured: () => true },
    '../setup/token.js': { verifySetupToken: () => true }, '../views.js': { renderUnavailablePage: () => '' },
    '../setup/config.js': {}, '../setup/wizard.js': { renderWizard: () => '' }, '../setup/finish.js': finish,
    '../oidc/loginFlow.js': flow,
    '../oidc/sessions.js': { ...sessions, createSession: async (res: any, input: any) => {
      markerAtCreation = input.loginFlowGeneration;
      return sessions.createSession(res, input);
    } },
  });
  const handler = route.setupRouter.stack.find((entry: any) => entry.route?.path === '/setup/finish').route.stack.at(-1).handle;
  const input = () => ({ username: 'setup_' + randomUUID().slice(0, 10), displayName: 'Synthetic owner',
    email: randomUUID() + '@example.invalid', password: 'SyntheticOnly!42', siteName: 'Synthetic setup',
    accountPortalUrl: 'https://account.example.invalid', emailEnabled: false });
  const response = () => ({ statusCode: 200, body: undefined as any, cookies: [] as unknown[],
    status(value: number) { this.statusCode = value; return this; },
    json(value: unknown) { this.body = JSON.parse(JSON.stringify(value)); return this; },
    cookie(...args: unknown[]) { this.cookies.push(args); return this; }, end() { return this; },
  });
  const rowCount = async (sub: string) => (await pool.query('SELECT count(*)::int AS count FROM sessions WHERE user_sub=$1', [sub])).rows[0].count;
  try {
    await admin.query('CREATE EXTENSION IF NOT EXISTS citext WITH SCHEMA public');
    await admin.query('CREATE EXTENSION IF NOT EXISTS pgcrypto WITH SCHEMA public');
    await admin.query(`CREATE SCHEMA ${schema}`); created = true;
    const schemaSql = (await readFile(new URL('../db/schema.sql', import.meta.url), 'utf8')).replace(/^CREATE EXTENSION[^\n]*$/gm, '');
    await pool.query(schemaSql);

    await t.test('bootstrap rejects unpublishable administrator details before inserting the owner', () => {
      const email = 'a'.repeat(238) + '@example.invalid';
      assert.deepEqual(Object.keys(finish.validateFinish({ ...input(), displayName: '😀'.repeat(50), email })), []);
      for (const displayName of ['A\nB', 'A\u007fB', 'A\ud800B', '😀'.repeat(51)]) {
        assert.deepEqual(Object.keys(finish.validateFinish({ ...input(), displayName })), ['displayName']);
      }
      for (const value of ['a' + email, 'a\u0001b@example.invalid']) {
        assert.deepEqual(Object.keys(finish.validateFinish({ ...input(), email: value })), ['email']);
      }
    });

    await t.test('directory-only registration requires verified Account, no legacy key and an empty installation', async () => {
      const registration = input();
      const fresh = {accountOrigin: registration.accountPortalUrl, binding:'f'.repeat(64), verify: async () => {}};
      await assert.rejects(finish.runFinishTransaction({...registration, accountPortalUrl:'https://wrong.invalid'},fresh),
        /pq_install_origin_mismatch/);
      await assert.rejects(finish.runFinishTransaction(registration, {...fresh,verify:async () => {throw Error('unverified');}}),
        /unverified/);
      const attempts = await Promise.allSettled([finish.runFinishTransaction(registration,fresh),finish.runFinishTransaction(input(),fresh)]);
      assert.equal(attempts.filter(row => row.status === 'fulfilled').length,1);
      assert.equal((attempts.find(row=>row.status==='rejected') as PromiseRejectedResult).reason.message,'pq_install_not_empty');
      const rows = (await pool.query('SELECT client_id,jwks_uri,jwks FROM oauth_clients')).rows;
      assert.deepEqual(rows,[{client_id:'account',jwks_uri:null,jwks:null}]);
      assert.equal((await pool.query('SELECT 1 FROM signing_keys')).rowCount,0);
      assert.equal((await pool.query("SELECT value FROM settings WHERE key='pq_only_install'")).rows[0].value,'1');
      assert.equal((await pool.query("SELECT value FROM settings WHERE key='pq_install_binding'")).rows[0].value,fresh.binding);
      await pool.query('DELETE FROM identities WHERE sub=$1',[lastSub]);
      await pool.query("DELETE FROM oauth_clients WHERE client_id='account'");
      await pool.query("DELETE FROM settings WHERE key IN ('pq_only_install','pq_install_binding','setup_complete')");
    });

    await t.test('the actual finish transaction returns the marker allocated with its uncommitted identity', async () => {
      const before = { completeCalls, clearCalls }, result = await finish.runFinishTransaction(input());
      assert.equal(result.sub, lastSub); assert.equal(result.loginFlowGeneration, markerAtCommit);
      assert.deepEqual(commitObservations.at(-1), { identityVisibleInside: true, identityVisibleOutside: false, marker: result.loginFlowGeneration });
      assert.equal(flow.isLoginFlowGeneration(result.loginFlowGeneration), true);
      assert.equal(completeCalls, before.completeCalls + 1); assert.equal(clearCalls, before.clearCalls + 1);
      assert.equal(await rowCount(result.sub), 0, 'The transaction must not itself mint browser authentication');
    });

    await t.test('the actual setup route passes the same marker and establishes one normal session', async () => {
      const res = response(); await handler({ body: input(), headers: {}, ip: '127.0.0.1' }, res);
      assert.equal(res.statusCode, 204); assert.equal(res.cookies.length, 1);
      assert.equal(markerAtCreation, markerAtCommit); assert.equal(await rowCount(lastSub), 1);
    });

    for (const restore of [false, true]) await t.test('status change immediately after setup commit denies bootstrap login' + (restore ? ', even after restore' : ''), async () => {
      afterCommit = async sub => {
        await pool.query("UPDATE identities SET status='disabled' WHERE sub=$1", [sub]);
        if (restore) await pool.query("UPDATE identities SET status='active' WHERE sub=$1", [sub]);
      };
      const res = response();
      try { await handler({ body: input(), headers: {}, ip: '127.0.0.1' }, res); }
      finally { afterCommit = undefined; }
      assert.equal(res.statusCode, 403); assert.deepEqual(res.body, { error: 'sign_in_required' });
      assert.equal(res.cookies.length, 0); assert.equal(await rowCount(lastSub), 0);
      assert.equal(markerAtCreation, markerAtCommit, 'The route must not replace the old marker after COMMIT');
      const cutoff = (await pool.query('SELECT login_generation::text FROM identities WHERE sub=$1', [lastSub])).rows[0].login_generation;
      assert.ok(BigInt(cutoff) > BigInt(markerAtCreation));
      if (restore) {
        const fresh = response();
        await sessions.createSession(fresh as any, { userSub: lastSub, amr: ['pwd'], loginFlowGeneration: await flow.startLoginFlow() });
        assert.equal(fresh.cookies.length, 1); assert.equal(await rowCount(lastSub), 1);
      }
    });

    await t.test('marker allocation failure rolls back setup and never burns its local authorization', async () => {
      const before = { completeCalls, clearCalls }, res = response(); failMarker = true;
      try { await handler({ body: input(), headers: {}, ip: '127.0.0.1' }, res); }
      finally { failMarker = false; }
      assert.equal(res.statusCode, 500); assert.deepEqual(res.body, { error: 'setup_failed' });
      assert.equal(res.cookies.length, 0); assert.equal(await rowCount(lastSub), 0);
      assert.equal((await pool.query('SELECT 1 FROM identities WHERE sub=$1', [lastSub])).rowCount, 0);
      assert.deepEqual({ completeCalls, clearCalls }, before);
    });
  } finally {
    await redis.quit().catch(() => redis.disconnect()); await pool.end();
    if (created) await admin.query(`DROP SCHEMA ${schema} CASCADE`);
    await admin.end();
  }
});
