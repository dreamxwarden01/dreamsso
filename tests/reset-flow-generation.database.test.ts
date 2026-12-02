import assert from 'node:assert/strict';
import test from 'node:test';
import crypto, { randomBytes, randomUUID, createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import vm from 'node:vm';
import express from 'express';
import pg from 'pg';
import ts from 'typescript';

// Real reset route, SQL transactions, generation checks, ticket/Redis helpers
// and session creation. Only the trusted portal assertion, password hashing and
// mail transport are synthetic; this tests lifecycle fencing, not cryptography.
test('reset proofs and login tickets retain their original lifecycle boundary', async t => {
  const source = process.env.DREAMSSO_ROLE_SYNC_TEST_DATABASE_URL;
  const redisSource = process.env.DREAMSSO_AUTH_TEST_REDIS_URL;
  if (!source || !redisSource) throw new Error('Generated PostgreSQL and Redis fixtures are required.');
  const address = new URL(source), redisAddress = new URL(redisSource);
  if (address.hostname !== '127.0.0.1' || address.pathname !== '/dreamsso_role_sync_test'
    || redisAddress.hostname !== '127.0.0.1' || redisAddress.pathname !== '/15') {
    throw new Error('Only generated loopback PostgreSQL/Redis fixtures are allowed.');
  }
  const schema = 'reset_generation_' + randomUUID().replaceAll('-', '');
  const admin = new pg.Pool({ connectionString: source, max: 2 });
  address.searchParams.set('options', `-c search_path=${schema},public`);
  process.env.DATABASE_URL = address.href;
  process.env.REDIS_URL = redisSource;
  process.env.DOTENV_CONFIG_PATH = '/dev/null';
  process.env.KEY_ENCRYPTION_KEY = randomBytes(32).toString('hex');
  process.env.ISSUER = 'https://reset.example.invalid';
  process.env.ACCOUNT_PORTAL_URL = 'https://account.example.invalid';

  const { pool } = await import('../src/db.js');
  const { redis } = await import('../src/redis.js');
  const store = await import('../src/passwordReset.js');
  const flow = await import('../src/oidc/loginFlow.js');
  const sessions = await import('../src/oidc/sessions.js');
  const txns = await import('../src/oidc/transactions.js');
  const revocation = await import('../src/oidc/sessionRevocation.js');
  const views = await import('../src/views.js');
  const ownedKeys = new Set<string>();
  const digest = (token: string) => createHash('sha256').update(token).digest('hex');
  let hashCalls = 0, notifications = 0, tickets = 0, created = false;
  let beforeHash: (() => Promise<void>) | undefined;
  const hashValue = 'synthetic-new-password-hash';
  const dependencies: Record<string, unknown> = {
    express, 'node:crypto': crypto, argon2: { argon2id: 2, hash: async () => {
      hashCalls++; if (beforeHash) await beforeHash(); return hashValue;
    } },
    '../db.js': { pool }, '../config.js': { config: { issuer: process.env.ISSUER, accountPortalUrl: process.env.ACCOUNT_PORTAL_URL } },
    '../settings.js': { getSetting: async (_key: string, fallback: unknown) => fallback },
    '../oidc/identities.js': {}, '../oidc/sessions.js': sessions, '../oidc/transactions.js': txns,
    '../oidc/loginFlow.js': flow,
    '../oidc/backchannel.js': { revokeSessions: revocation.revokeSessions,
      withSessionRevocation: (work: (db: pg.PoolClient) => Promise<unknown>) => revocation.withRevocationTransaction(pool, work) },
    '../oidc/clientAssertion.js': { assertedPortal: async () => true },
    '../mfa.js': { countAuthenticators: async () => 0 }, '../webauthn.js': { countPasskeys: async () => 0 },
    '../email.js': { sendEmail: async () => { notifications++; return { ok: true }; } },
    '../emailTemplates.js': { renderPasswordChangedEmail: () => ({ subject: 'Synthetic notification', text: 'Synthetic' }) },
    '../views.js': views, './security.js': { passwordComplexityOk: () => true },
    '../passwordReset.js': { ...store, mintLoginTicket: async (input: Parameters<typeof store.mintLoginTicket>[0]) => {
      tickets++; const ticket = await store.mintLoginTicket(input); ownedKeys.add('pwreset:ticket:' + digest(ticket)); return ticket;
    } },
  };
  const exports: Record<string, any> = {};
  const sourceText = await readFile(new URL('../src/routes/reset.ts', import.meta.url), 'utf8');
  const code = ts.transpileModule(sourceText, { compilerOptions: { target: ts.ScriptTarget.ES2022,
    module: ts.ModuleKind.CommonJS, esModuleInterop: true } }).outputText;
  vm.runInNewContext(code, { exports, require(name: string) {
    assert.ok(Object.hasOwn(dependencies, name), 'Unexpected reset dependency ' + name); return dependencies[name];
  }, Buffer, Date, console: { warn() {} } }, { filename: 'actual-reset-route.ts' });
  const router: express.Router = exports.resetRouter;
  const response = () => ({ statusCode: 200, body: undefined as any, headers: {} as Record<string, string>,
    cookies: [] as unknown[], location: '',
    status(value: number) { this.statusCode = value; return this; },
    json(value: unknown) { this.body = JSON.parse(JSON.stringify(value)); return this; },
    send(value: unknown) { this.body = value; return this; }, type(value: string) { this.headers['content-type'] = value; return this; },
    setHeader(name: string, value: string) { this.headers[name.toLowerCase()] = value; return this; },
    cookie(...args: unknown[]) { this.cookies.push(args); return this; },
    redirect(value: string) { this.statusCode = 302; this.location = value; return this; },
  });
  async function request(path: string, body: Record<string, unknown> = {}, query: Record<string, unknown> = {}) {
    const layer = router.stack.find((entry: any) => entry.route?.path === path);
    assert.ok(layer, 'Actual reset route exists');
    const result = response();
    await layer.route.stack.at(-1).handle({ body, query, headers: {}, cookies: {}, ip: '127.0.0.1', method: path.startsWith('/internal/') ? 'POST' : 'GET', path }, result);
    if (result.location.startsWith('/login?txn=')) {
      ownedKeys.add('txn:' + new URL(result.location, 'https://synthetic.invalid').searchParams.get('txn'));
    }
    // Drain the route's best-effort notification continuation before comparing counters.
    await new Promise(resolve => setImmediate(resolve));
    return result;
  }
  async function recipient() {
    const sub = randomUUID();
    await pool.query("INSERT INTO identities(sub,username,display_name,email,status,password_hash) VALUES($1,$2,'Synthetic reset',$3,'active','original-hash')",
      [sub, 'reset_' + sub.slice(0, 12), 'reset-' + sub + '@example.invalid']);
    ownedKeys.add('pwreset:user:' + sub);
    return sub;
  }
  async function issue(sub: string) {
    const token = await store.issueResetToken(sub), hash = digest(token);
    ownedKeys.add('pwreset:tok:' + hash); ownedKeys.add('pwreset:pk:' + hash);
    return token;
  }
  async function status(sub: string, value: string) { await pool.query('UPDATE identities SET status=$2 WHERE sub=$1', [sub, value]); }
  async function unchanged(sub: string) {
    assert.equal((await pool.query('SELECT password_hash FROM identities WHERE sub=$1', [sub])).rows[0].password_hash, 'original-hash');
    assert.equal((await pool.query('SELECT count(*)::int AS count FROM sessions WHERE user_sub=$1', [sub])).rows[0].count, 0);
  }
  try {
    await admin.query('CREATE EXTENSION IF NOT EXISTS citext WITH SCHEMA public');
    await admin.query('CREATE EXTENSION IF NOT EXISTS pgcrypto WITH SCHEMA public');
    await admin.query(`CREATE SCHEMA ${schema}`); created = true;
    const sql = (await readFile(new URL('../db/schema.sql', import.meta.url), 'utf8')).replace(/^CREATE EXTENSION[^\n]*$/gm, '');
    await pool.query(sql);

    await t.test('failed challenge accounting retains the original reset flow marker', async () => {
      const sub = await recipient(), token = await issue(sub), first = await store.getResetToken(token);
      assert.ok(first); assert.equal(flow.isLoginFlowGeneration(first.loginFlowGeneration), true);
      const reserved = await store.reserveResetAttempt(first); assert.ok(reserved.ok);
      const failed = await store.failResetAttempt(reserved.claim);
      assert.equal(failed.state, 'retry');
      assert.ok('remaining' in failed); assert.equal(failed.remaining, 4);
      const next = await store.getResetToken(token); assert.ok(next);
      assert.equal(next.attempts, 1); assert.equal(next.loginFlowGeneration, first.loginFlowGeneration);
    });

    await t.test('malformed and legacy records fail closed instead of receiving a new flow marker', async () => {
      const sub = await recipient(), token = randomBytes(32).toString('base64url'), hash = digest(token);
      const resetKey = 'pwreset:tok:' + hash, ticketKey = 'pwreset:ticket:' + hash;
      ownedKeys.add(resetKey); ownedKeys.add(ticketKey);
      for (const raw of ['{', 'null', '{}', JSON.stringify({ sub, attempts: 0 }), JSON.stringify({ sub, loginFlowGeneration: '0' })]) {
        await redis.set(resetKey, raw, 'EX', 60); assert.equal(await store.getResetToken(token), null);
        await redis.set(ticketKey, raw, 'EX', 60); assert.equal(await store.redeemLoginTicket(token), null);
        assert.equal(await redis.exists(ticketKey), 0);
      }
    });

    for (const when of ['disabled', 'restored', 'disabled-era'] as const) await t.test('old reset token is rejected before password work: ' + when, async () => {
      const sub = await recipient(); let token: string;
      if (when === 'disabled-era') { await status(sub, 'disabled'); token = await issue(sub); }
      else { token = await issue(sub); await status(sub, 'disabled'); }
      if (when !== 'disabled') await status(sub, 'active');
      const before = { hashCalls, notifications, tickets };
      assert.deepEqual((await request('/internal/reset/validate', { token })).body, { valid: false });
      const confirm = await request('/internal/reset/confirm', { token, password: 'SyntheticPassword!42' });
      assert.equal(confirm.statusCode, 422); assert.deepEqual(confirm.body, { error: 'invalid_token' });
      assert.equal(confirm.cookies.length, 0); assert.equal(confirm.location, '');
      assert.deepEqual({ hashCalls, notifications, tickets }, before); await unchanged(sub);
    });

    await t.test('disable and restore while password hashing waits cannot commit a password, ticket or session', async () => {
      const sub = await recipient(), token = await issue(sub);
      let release!: () => void, entered!: () => void;
      const enteredPromise = new Promise<void>(resolve => { entered = resolve; });
      beforeHash = async () => { entered(); await new Promise<void>(resolve => { release = resolve; }); };
      const before = { notifications, tickets };
      const pending = request('/internal/reset/confirm', { token, password: 'SyntheticPassword!42' });
      await enteredPromise;
      await status(sub, 'disabled'); await status(sub, 'active'); release();
      const result = await pending; beforeHash = undefined;
      assert.equal(result.statusCode, 422); assert.deepEqual(result.body, { error: 'invalid_token' });
      assert.equal(result.cookies.length, 0); assert.deepEqual({ notifications, tickets }, before);
      await unchanged(sub);
    });

    await t.test('fresh reset after restoration preserves its marker into the login ticket and creates one session', async () => {
      const sub = await recipient(); await status(sub, 'disabled'); await status(sub, 'active');
      const token = await issue(sub), original = await store.getResetToken(token); assert.ok(original);
      const confirmed = await request('/internal/reset/confirm', { token, password: 'SyntheticPassword!42' });
      assert.equal(confirmed.statusCode, 200); assert.equal(confirmed.cookies.length, 0);
      assert.equal((await pool.query('SELECT password_hash FROM identities WHERE sub=$1', [sub])).rows[0].password_hash, hashValue);
      assert.equal(await store.getResetToken(token), null);
      const ticket = new URL(confirmed.body.complete_url).searchParams.get('ticket'); assert.ok(ticket);
      const stored = JSON.parse((await redis.get('pwreset:ticket:' + digest(ticket)))!);
      assert.equal(stored.loginFlowGeneration, original.loginFlowGeneration);
      const completed = await request('/reset/complete', {}, { ticket });
      assert.equal(completed.statusCode, 302); assert.equal(completed.cookies.length, 1);
      assert.equal((await pool.query('SELECT count(*)::int AS count FROM sessions WHERE user_sub=$1', [sub])).rows[0].count, 1);
    });
  } finally {
    beforeHash = undefined;
    if (ownedKeys.size) await redis.del(...ownedKeys).catch(() => {});
    await redis.quit().catch(() => redis.disconnect()); await pool.end();
    if (created) await admin.query(`DROP SCHEMA ${schema} CASCADE`);
    await admin.end();
  }
});
