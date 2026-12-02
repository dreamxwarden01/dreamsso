import assert from 'node:assert/strict';
import test from 'node:test';
import crypto, { randomBytes, randomUUID, createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import vm from 'node:vm';
import express from 'express';
import pg from 'pg';
import ts from 'typescript';

function deferred<T = void>() {
  let resolve!: (value: T) => void;
  const promise = new Promise<T>(yes => { resolve = yes; });
  return { promise, resolve };
}
async function until(condition: () => boolean | Promise<boolean>) {
  const end = Date.now() + 5000;
  while (!(await condition())) {
    if (Date.now() >= end) throw Error('Synthetic reset test did not settle.');
    await new Promise(resolve => setTimeout(resolve, 5));
  }
}

// Actual reset handlers and reservation/token helpers, with native generated
// PostgreSQL/Redis. Only portal proof, factor verification, hashing and mail
// transport are synthetic. No credentials/codes/tokens are written to logs.
test('reset attempt admission, single winner and mail quota compensation', async t => {
  const source = process.env.DREAMSSO_ROLE_SYNC_TEST_DATABASE_URL;
  const redisSource = process.env.DREAMSSO_AUTH_TEST_REDIS_URL;
  if (!source || !redisSource) throw Error('Generated PostgreSQL and Redis fixtures are required.');
  const address = new URL(source), redisAddress = new URL(redisSource);
  if (address.hostname !== '127.0.0.1' || address.pathname !== '/dreamsso_role_sync_test'
    || redisAddress.hostname !== '127.0.0.1' || redisAddress.pathname !== '/15') {
    throw Error('Only generated loopback PostgreSQL/Redis fixtures are allowed.');
  }
  const schema = 'reset_rates_' + randomUUID().replaceAll('-', '');
  const admin = new pg.Pool({ connectionString: source, max: 2 });
  address.searchParams.set('options', `-c search_path=${schema},public`);
  process.env.DATABASE_URL = address.href;
  process.env.REDIS_URL = redisSource;
  process.env.DOTENV_CONFIG_PATH = '/dev/null';
  process.env.KEY_ENCRYPTION_KEY = randomBytes(32).toString('hex');
  process.env.ISSUER = 'https://reset-rate.example.invalid';
  process.env.ACCOUNT_PORTAL_URL = 'https://account.example.invalid';
  const { pool } = await import('../src/db.js');
  const { redis } = await import('../src/redis.js');
  const store = await import('../src/passwordReset.js');
  const flow = await import('../src/oidc/loginFlow.js');
  const sessions = await import('../src/oidc/sessions.js');
  const txns = await import('../src/oidc/transactions.js');
  const revocation = await import('../src/oidc/sessionRevocation.js');
  const identities = await import('../src/oidc/identities.js');
  const mail = await import('../src/email.js');
  const views = await import('../src/views.js');
  const ownedKeys = new Set<string>();
  const digest = (token: string) => createHash('sha256').update(token).digest('hex');
  let created = false, comparisons = 0, hashCalls = 0, mutations = 0, tickets = 0, sends = 0, failMutation = false;
  let verifier: (sub: string, code: string) => Promise<boolean> = async () => false;
  let beforeHash: (() => Promise<void>) | undefined;
  let mailResult: ReturnType<typeof mail.sendEmail> extends Promise<infer R> ? R : never = { ok: true };
  let throwMail = false, throwIssue = false, publicDone = false;
  let cleanupFailure: Error | undefined, successReplyFailure: Error | undefined;
  const countSnapshot = () => ({ comparisons, hashCalls, mutations, tickets, sends });
  const trackingDatabase = { connect: async () => {
    const db = await pool.connect();
    return { query: async (...args: any[]) => {
      if (typeof args[0] === 'string' && args[0].startsWith('UPDATE identities SET password_hash=')) {
        mutations++;
        if (failMutation) throw Error('Synthetic password write failure.');
      }
      return (db.query as any)(...args);
    }, release: (error?: any) => db.release(error) };
  } };
  async function issue(sub: string) {
    const token = await store.issueResetToken(sub), hash = digest(token);
    ownedKeys.add('pwreset:tok:' + hash); ownedKeys.add('pwreset:pk:' + hash); ownedKeys.add('pwreset:user:' + sub);
    return token;
  }
  const dependencies: Record<string, unknown> = {
    express, 'node:crypto': crypto,
    argon2: { argon2id: 2, hash: async () => {
      const id = ++hashCalls; if (beforeHash) await beforeHash(); return 'synthetic-new-hash-' + id;
    } },
    '../db.js': { pool },
    '../config.js': { config: { issuer: process.env.ISSUER, accountPortalUrl: process.env.ACCOUNT_PORTAL_URL } },
    '../settings.js': { getSetting: async (key: string, fallback: unknown) => key === 'mail_from' ? 'no-reply@example.invalid'
      : key === 'cf_account_id' ? 'synthetic-account' : fallback, hasSetting: async () => true },
    '../oidc/identities.js': identities, '../oidc/sessions.js': sessions, '../oidc/transactions.js': txns,
    '../oidc/loginFlow.js': flow,
    '../oidc/backchannel.js': { revokeSessions: revocation.revokeSessions,
      withSessionRevocation: (work: (db: pg.PoolClient) => Promise<unknown>) => revocation.withRevocationTransaction(trackingDatabase as any, work) },
    '../oidc/clientAssertion.js': { assertedPortal: async () => true },
    '../mfa.js': { countAuthenticators: async () => 1, verifyLoginTotp: async (sub: string, code: string) => {
      comparisons++; return verifier(sub, code);
    } },
    '../webauthn.js': { countPasskeys: async () => 0 },
    '../email.js': { isDefiniteMailFailure: mail.isDefiniteMailFailure, sendEmail: async () => {
      sends++; if (throwMail) throw Error('Synthetic delivery outcome unavailable.'); return mailResult;
    } },
    '../emailTemplates.js': { renderPasswordChangedEmail: () => ({ subject: 'Synthetic notification', text: 'Synthetic' }),
      renderPasswordResetEmail: () => ({ subject: 'Synthetic reset', text: 'Synthetic' }) },
    '../views.js': views, './security.js': { passwordComplexityOk: () => true },
    '../passwordReset.js': { ...store,
      failResetAttempt: async (claim: Parameters<typeof store.failResetAttempt>[0]) => {
        if (cleanupFailure) throw cleanupFailure; return store.failResetAttempt(claim);
      },
      claimResetAttemptSuccess: async (claim: Parameters<typeof store.claimResetAttemptSuccess>[0]) => {
        const result = await store.claimResetAttemptSuccess(claim);
        if (result.ok && successReplyFailure) throw successReplyFailure; return result;
      },
      issueResetToken: async (sub: string) => { if (throwIssue) throw Error('Synthetic local issuance failure.'); return issue(sub); },
      reserveResetSend: async (email: string) => { const result = await store.reserveResetSend(email); if (!result.ok) publicDone = true; return result; },
      mintLoginTicket: async (input: Parameters<typeof store.mintLoginTicket>[0]) => {
        tickets++; const ticket = await store.mintLoginTicket(input); ownedKeys.add('pwreset:ticket:' + digest(ticket)); return ticket;
      } },
  };
  const exports: Record<string, any> = {};
  const code = ts.transpileModule(await readFile(new URL('../src/routes/reset.ts', import.meta.url), 'utf8'), {
    compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.CommonJS, esModuleInterop: true },
  }).outputText;
  vm.runInNewContext(code, { exports, require(name: string) {
    assert.ok(Object.hasOwn(dependencies, name), 'Unexpected reset dependency ' + name); return dependencies[name];
  }, Buffer, Date, console: { warn(message: string) {
    if (message === 'password_reset_email_failed' || message === 'password reset request processing failed:') publicDone = true;
  } } }, { filename: 'actual-reset-rate-route.ts' });
  const router: express.Router = exports.resetRouter;
  function response() { return { statusCode: 200, body: undefined as any, headers: {} as Record<string, string>, cookies: [] as unknown[], location: '',
    status(value: number) { this.statusCode = value; return this; },
    json(value: unknown) { this.body = JSON.parse(JSON.stringify(value)); return this; },
    end() { return this; }, send(value: unknown) { this.body = value; return this; },
    type(value: string) { this.headers['content-type'] = value; return this; },
    setHeader(name: string, value: string) { this.headers[name.toLowerCase()] = value; return this; },
    cookie(...args: unknown[]) { this.cookies.push(args); return this; },
    redirect(value: string) { this.statusCode = 302; this.location = value; return this; },
  }; }
  async function request(path: string, body: Record<string, unknown>) {
    const layer = router.stack.find((entry: any) => entry.route?.path === path); assert.ok(layer);
    const result = response();
    await layer.route.stack.at(-1).handle({ body, query: {}, headers: {}, cookies: {}, ip: '127.0.0.1', method: 'POST', path }, result);
    await new Promise(resolve => setImmediate(resolve));
    return result;
  }
  async function recipient(mfa = true) {
    const sub = randomUUID(), username = 'r_' + sub.slice(0, 12), email = 'rate-' + sub + '@example.invalid';
    await pool.query("INSERT INTO identities(sub,username,display_name,email,status,password_hash,mfa_enabled) VALUES($1,$2,'Synthetic reset',$3,'active','original-hash',$4)",
      [sub, username, email, mfa]);
    ownedKeys.add('pwreset:user:' + sub); ownedKeys.add('pwreset:rl:' + email);
    return { sub, username, email };
  }
  const confirm = (token: string, code = '000000') => request('/internal/reset/confirm', { token, password: 'SyntheticPassword!42', method: 'totp', code });
  async function unchanged(sub: string) {
    assert.equal((await pool.query('SELECT password_hash FROM identities WHERE sub=$1', [sub])).rows[0].password_hash, 'original-hash');
  }
  try {
    await admin.query('CREATE EXTENSION IF NOT EXISTS citext WITH SCHEMA public');
    await admin.query('CREATE EXTENSION IF NOT EXISTS pgcrypto WITH SCHEMA public');
    await admin.query(`CREATE SCHEMA ${schema}`); created = true;
    await pool.query((await readFile(new URL('../db/schema.sql', import.meta.url), 'utf8')).replace(/^CREATE EXTENSION[^\n]*$/gm, ''));

    await t.test('verifier exceptions retire pending claims without refund or extending the proof', async () => {
      const { sub } = await recipient(), token = await issue(sub), before = countSnapshot();
      const initial = await store.getResetToken(token); assert.ok(initial);
      const key = 'pwreset:tok:' + initial.hash, expiry = await redis.call('PEXPIRETIME', key);
      const original = new Error('Synthetic factor unavailable.'); verifier = async () => { throw original; };
      for (let attempt = 1; attempt <= 5; attempt++) {
        await assert.rejects(confirm(token), error => error === original);
        const current = await store.getResetToken(token);
        if (attempt < 5) {
          assert.ok(current); assert.equal(current.attempts, attempt);
          assert.equal(Object.keys((current as any)._attemptState.pending).length, 0);
          assert.equal(await redis.call('PEXPIRETIME', key), expiry);
        } else assert.equal(current, null);
      }
      assert.equal(comparisons - before.comparisons, 5); assert.equal(hashCalls, before.hashCalls);
      assert.equal(mutations, before.mutations); assert.equal(tickets, before.tickets); await unchanged(sub);
    });

    await t.test('a hash exception retires its claim and permits a later genuine attempt', async () => {
      const { sub } = await recipient(false), token = await issue(sub), before = countSnapshot();
      const original = new Error('Synthetic hash unavailable.'); beforeHash = async () => { throw original; };
      try { await assert.rejects(confirm(token), error => error === original); }
      finally { beforeHash = undefined; }
      const current = await store.getResetToken(token); assert.ok(current); assert.equal(current.attempts, 1);
      assert.equal(Object.keys((current as any)._attemptState.pending).length, 0);
      assert.equal(mutations, before.mutations); assert.equal(tickets, before.tickets); await unchanged(sub);
      assert.equal((await confirm(token)).statusCode, 200);
      assert.equal(mutations - before.mutations, 1); assert.equal(tickets - before.tickets, 1);
    });

    await t.test('cleanup storage failure preserves the original verifier error and existing deadline', async () => {
      const { sub } = await recipient(), token = await issue(sub), before = countSnapshot();
      const rec = await store.getResetToken(token); assert.ok(rec);
      const key = 'pwreset:tok:' + rec.hash, expiry = await redis.call('PEXPIRETIME', key);
      const original = new Error('Synthetic verifier original error.'); verifier = async () => { throw original; };
      cleanupFailure = new Error('Synthetic cleanup unavailable.');
      try { await assert.rejects(confirm(token), error => error === original); }
      finally { cleanupFailure = undefined; }
      assert.equal((await store.getResetToken(token))?.attempts, 1);
      assert.equal(await redis.call('PEXPIRETIME', key), expiry);
      assert.equal(mutations, before.mutations); assert.equal(tickets, before.tickets); await unchanged(sub);
    });

    await t.test('unknown success-claim reply keeps the selected winner terminal and cannot replay effects', async () => {
      const { sub } = await recipient(false), token = await issue(sub), before = countSnapshot();
      const rec = await store.getResetToken(token); assert.ok(rec);
      const key = 'pwreset:tok:' + rec.hash, expiry = await redis.call('PEXPIRETIME', key);
      const original = new Error('Synthetic success claim reply lost.'); successReplyFailure = original;
      try { await assert.rejects(confirm(token), error => error === original); }
      finally { successReplyFailure = undefined; }
      const retained = await store.getResetToken(token); assert.ok(retained);
      assert.equal(typeof (retained as any)._attemptState.winner, 'string');
      assert.equal(Object.keys((retained as any)._attemptState.pending).length, 0);
      const replay = await confirm(token); assert.equal(replay.statusCode, 409); assert.equal(replay.body.error, 'verification_completed');
      assert.equal(await redis.call('PEXPIRETIME', key), expiry);
      assert.equal(mutations, before.mutations); assert.equal(tickets, before.tickets); await unchanged(sub);
    });

    await t.test('twenty parallel wrong proofs admit exactly five comparisons and no mutation', async () => {
      const { sub } = await recipient(), token = await issue(sub), gate = deferred<boolean>(), before = countSnapshot();
      verifier = async () => gate.promise;
      const requests = Array.from({ length: 20 }, () => confirm(token));
      try {
        await until(() => comparisons - before.comparisons === 5);
        await new Promise(resolve => setTimeout(resolve, 25));
        assert.equal(comparisons - before.comparisons, 5);
      } finally { gate.resolve(false); }
      const results = await Promise.all(requests);
      assert.equal(comparisons - before.comparisons, 5);
      assert.ok(results.every(r => [401, 403, 409, 422].includes(r.statusCode)));
      assert.equal(hashCalls, before.hashCalls); assert.equal(mutations, before.mutations); assert.equal(tickets, before.tickets);
      assert.equal(await store.getResetToken(token), null); await unchanged(sub);
    });

    await t.test('a valid fifth in-flight proof survives the other four late failures', async () => {
      const { sub } = await recipient(), token = await issue(sub), failures = deferred<boolean>(), valid = deferred<boolean>();
      const before = countSnapshot(); verifier = async (_sub, code) => code === '111111' ? valid.promise : failures.promise;
      const wrong = Array.from({ length: 4 }, () => confirm(token));
      await until(() => comparisons - before.comparisons === 4);
      const good = confirm(token, '111111');
      try {
        await until(() => comparisons - before.comparisons === 5);
        failures.resolve(false); await Promise.all(wrong);
        const pending = await store.getResetToken(token); assert.ok(pending); assert.equal(pending.attempts, 5);
        const extra = await confirm(token); assert.equal(extra.statusCode, 409); assert.equal(extra.body.error, 'verification_pending'); assert.equal(comparisons - before.comparisons, 5);
      } finally { failures.resolve(false); valid.resolve(true); }
      const done = await good; assert.equal(done.statusCode, 200);
      assert.equal(mutations - before.mutations, 1); assert.equal(tickets - before.tickets, 1);
      assert.equal(await store.getResetToken(token), null);
    });

    await t.test('parallel valid confirmations have one password writer and ticket', async () => {
      const { sub } = await recipient(), token = await issue(sub), gate = deferred<boolean>(), before = countSnapshot();
      verifier = async () => gate.promise;
      const requests = Array.from({ length: 12 }, () => confirm(token, '111111'));
      try { await until(() => comparisons - before.comparisons === 5); }
      finally { gate.resolve(true); }
      const results = await Promise.all(requests);
      assert.equal(results.filter(r => r.statusCode === 200).length, 1);
      assert.equal(mutations - before.mutations, 1); assert.equal(tickets - before.tickets, 1);
      assert.ok(results.every(r => r.cookies.length === 0));
      assert.equal(await store.getResetToken(token), null);
    });

    await t.test('email-link-only confirmations also claim one winner before password mutation', async () => {
      const { sub } = await recipient(false), token = await issue(sub), gate = deferred<void>(), before = countSnapshot();
      beforeHash = async () => gate.promise;
      const requests = Array.from({ length: 12 }, () => confirm(token));
      try { await until(() => hashCalls - before.hashCalls === 5); }
      finally { gate.resolve(); }
      const results = await Promise.all(requests); beforeHash = undefined;
      assert.equal(results.filter(r => r.statusCode === 200).length, 1);
      assert.equal(comparisons, before.comparisons);
      assert.equal(mutations - before.mutations, 1); assert.equal(tickets - before.tickets, 1);
      assert.equal(await store.getResetToken(token), null);
    });

    await t.test('a winner with a failed SQL completion cannot replay password side effects', async () => {
      const { sub } = await recipient(false), token = await issue(sub), before = countSnapshot();
      const record = await store.getResetToken(token); assert.ok(record);
      const expiry = await redis.call('PEXPIRETIME', 'pwreset:tok:' + record.hash);
      failMutation = true;
      try { await assert.rejects(confirm(token), /Synthetic password write failure/); }
      finally { failMutation = false; }
      await unchanged(sub);
      const afterFailure = countSnapshot();
      assert.equal(afterFailure.mutations - before.mutations, 1); assert.equal(afterFailure.tickets, before.tickets);
      const replay = await confirm(token); assert.equal(replay.statusCode, 409);
      assert.equal(replay.body.error, 'verification_completed'); assert.equal(replay.headers['retry-after'], undefined);
      assert.deepEqual(countSnapshot(), afterFailure);
      assert.equal(await redis.call('PEXPIRETIME', 'pwreset:tok:' + record.hash), expiry);
    });

    await t.test('late losing failures cannot burn a winning reset or a newer link pointer', async () => {
      const { sub } = await recipient(), token = await issue(sub), failures = deferred<boolean>(), valid = deferred<boolean>();
      const before = countSnapshot(); verifier = async (_sub, code) => code === '111111' ? valid.promise : failures.promise;
      const wrong = Array.from({ length: 4 }, () => confirm(token));
      await until(() => comparisons - before.comparisons === 4);
      const good = confirm(token, '111111');
      try {
        await until(() => comparisons - before.comparisons === 5); valid.resolve(true);
        assert.equal((await good).statusCode, 200);
        const newer = await issue(sub), newHash = digest(newer);
        failures.resolve(false); const failed = await Promise.all(wrong);
        assert.ok(failed.every(r => r.statusCode !== 200));
        assert.equal(await redis.get('pwreset:user:' + sub), newHash);
        const fresh = await store.getResetToken(newer); assert.ok(fresh); assert.equal(fresh.attempts, 0);
        assert.equal(mutations - before.mutations, 1); assert.equal(tickets - before.tickets, 1);
      } finally { failures.resolve(false); valid.resolve(true); }
    });

    await t.test('concurrent link issuance leaves only the atomically current link usable', async () => {
      const { sub } = await recipient();
      const issued = await Promise.allSettled(Array.from({ length: 20 }, () => issue(sub)));
      assert.ok(issued.every(result => result.status === 'fulfilled' || result.reason?.message === 'reset_request_superseded'));
      const tokens = issued.flatMap(result => result.status === 'fulfilled' ? [result.value] : []); assert.ok(tokens.length > 0);
      const current = await redis.get('pwreset:user:' + sub); assert.ok(current);
      const records = await Promise.all(tokens.map(token => store.getResetToken(token)));
      assert.equal(records.filter(Boolean).length, 1);
      assert.equal(await redis.exists(...tokens.map(token => 'pwreset:tok:' + digest(token))), 1);
      assert.ok(records.some(row => row?.hash === current));
    });

    await t.test('a retried issuance command does not reset its budget or supersede a newer live link', async () => {
      const { sub } = await recipient();
      const originalEval = redis.eval;
      let command: any[] | undefined;
      (redis as any).eval = async (...args: any[]) => {
        command ??= args.slice(); return (originalEval as any).apply(redis, args);
      };
      let token: string;
      try { token = await issue(sub); } finally { redis.eval = originalEval; }
      assert.ok(command, 'Expected the actual reset issuance command');
      const record = await store.getResetToken(token!); assert.ok(record);
      const admitted = await store.reserveResetAttempt(record); assert.ok(admitted.ok);
      assert.equal((await store.failResetAttempt(admitted.claim)).state, 'retry');
      const expiry = await redis.call('PEXPIRETIME', 'pwreset:tok:' + record.hash);
      assert.equal(Number(await (originalEval as any).apply(redis, command!)), 1);
      assert.equal((await store.getResetToken(token!))?.attempts, 1);
      assert.equal(await redis.call('PEXPIRETIME', 'pwreset:tok:' + record.hash), expiry);
      const newer = await issue(sub), hash = digest(newer);
      assert.equal(Number(await (originalEval as any).apply(redis, command!)), 0);
      assert.equal(await redis.get('pwreset:user:' + sub), hash);
      assert.equal(await store.getResetToken(token!), null); assert.ok(await store.getResetToken(newer));
    });

    await t.test('old cleanup cannot delete a replacement pointer or recreate its expired proof', async () => {
      const { sub } = await recipient(), token = await issue(sub), old = await store.getResetToken(token); assert.ok(old);
      const admitted = await store.reserveResetAttempt(old); assert.ok(admitted.ok);
      await store.storeResetPasskeyChallenge(old.hash, 'synthetic-challenge');
      const newer = await issue(sub), hash = digest(newer);
      const failed = await store.failResetAttempt(admitted.claim); assert.equal(failed.state, 'ended');
      await store.consumeResetToken(old);
      assert.equal(await redis.get('pwreset:user:' + sub), hash);
      assert.ok(await store.getResetToken(newer));
      assert.equal(await redis.exists('pwreset:tok:' + old.hash, 'pwreset:pk:' + old.hash), 0);
      const stale = await store.reserveResetAttempt(old); assert.equal(stale.ok, false);
    });

    await t.test('missing, expired and non-expiring proofs fail closed without resurrection', async () => {
      for (const kind of ['missing', 'expired', 'no-ttl']) {
        const { sub } = await recipient(), token = await issue(sub), rec = await store.getResetToken(token); assert.ok(rec);
        const key = 'pwreset:tok:' + rec.hash;
        if (kind === 'no-ttl') await redis.persist(key);
        else if (kind === 'missing') await redis.del(key);
        else { await redis.pexpire(key, 1); await until(async () => await redis.exists(key) === 0); }
        assert.equal(await store.getResetToken(token), null);
        assert.equal((await store.reserveResetAttempt(rec)).ok, false);
        if (kind !== 'no-ttl') assert.equal(await redis.exists(key), 0);
      }
    });

    await t.test('attempt mutations keep the original positive deadline and flow marker', async () => {
      const { sub } = await recipient(), token = await issue(sub), rec = await store.getResetToken(token); assert.ok(rec);
      const key = 'pwreset:tok:' + rec.hash, expiry = await redis.call('PEXPIRETIME', key);
      const admitted = await store.reserveResetAttempt(rec); assert.ok(admitted.ok);
      const failed = await store.failResetAttempt(admitted.claim);
      assert.equal(failed.state, 'retry'); assert.ok('remaining' in failed); assert.equal(failed.remaining, 4);
      const after = await store.getResetToken(token); assert.ok(after);
      assert.equal(after.loginFlowGeneration, rec.loginFlowGeneration); assert.equal(after.attempts, 1);
      assert.equal(await redis.call('PEXPIRETIME', key), expiry);
    });

    for (const reason of ['unknown', 'unreachable', 'rejected', 'bounced', 'not_configured', 'email_not_configured']) {
      await t.test('public reset remains204 and settles only a definite mail failure: ' + reason, async () => {
        const user = await recipient(false), key = 'pwreset:rl:' + user.email;
        publicDone = false; mailResult = { ok: false, reason }; throwIssue = false; throwMail = false;
        const before = sends;
        const result = await request('/internal/reset/request', { identifier: user.username });
        assert.equal(result.statusCode, 204); assert.equal(result.body, undefined); assert.equal(result.headers['retry-after'], undefined);
        await until(() => publicDone);
        assert.equal(sends - before, 1);
        const definite = mail.isDefiniteMailFailure(mailResult);
        assert.equal(await redis.hget(key, 'count'), definite ? '0' : '1');
        assert.ok(await redis.pttl(key) > 0);
        const denied = await store.reserveResetSend(user.email); assert.equal(denied.ok, false);
        assert.ok(!denied.ok && denied.retryAfter > 0 && denied.retryAfter <= 120);
      });
    }

    await t.test('known local issuance failure refunds its slot but thrown provider outcome does not', async () => {
      for (const local of [true, false]) {
        const user = await recipient(false), key = 'pwreset:rl:' + user.email;
        throwIssue = local; throwMail = !local; publicDone = false;
        const before = sends;
        const result = await request('/internal/reset/request', { identifier: user.username });
        assert.equal(result.statusCode, 204); await until(() => publicDone);
        assert.equal(sends - before, local ? 0 : 1);
        assert.equal(await redis.hget(key, 'count'), local ? '0' : '1');
        const denied = await store.reserveResetSend(user.email); assert.equal(denied.ok, false);
      }
      throwIssue = false; throwMail = false;
    });

    await t.test('quota-denied and unknown accounts have indistinguishable public204 responses', async () => {
      const user = await recipient(false), key = 'pwreset:rl:' + user.email;
      const [seconds] = await redis.time();
      await redis.hset(key, 'first', seconds, 'last', seconds, 'count', '3'); await redis.expire(key, 86400);
      publicDone = false; const before = sends;
      const denied = await request('/internal/reset/request', { identifier: user.username });
      await until(() => publicDone);
      const missing = await request('/internal/reset/request', { identifier: 'missing_test_user' });
      assert.equal(denied.statusCode, 204); assert.equal(missing.statusCode, 204);
      assert.equal(denied.body, undefined); assert.equal(missing.body, undefined);
      assert.deepEqual(denied.headers, missing.headers); assert.equal(sends, before);
    });
  } finally {
    if (ownedKeys.size) await redis.del(...ownedKeys).catch(() => {});
    await pool.end(); await redis.quit();
    if (created) await admin.query(`DROP SCHEMA ${schema} CASCADE`);
    await admin.end();
  }
});

// Actual ResetPage state transitions, with a synthetic API and React hook/JSX
// adapters. This checks truthful terminal/retry copy; browser motion is unchanged.
for (const errorCode of ['verification_completed', 'verification_pending']) {
  test('ResetPage distinguishes ' + errorCode + ' without replaying a password change', async () => {
    let index = 0, dirty = true, tree: any, calls = 0;
    const slots: any[] = [], effects: Function[] = [];
    const same = (a: any[], b: any[]) => a.length === b.length && a.every((value, i) => Object.is(value, b[i]));
    const react = {
      useState(initial: any) { const n = index++; slots[n] ??= { value: initial };
        return [slots[n].value, (next: any) => { slots[n].value = typeof next === 'function' ? next(slots[n].value) : next; dirty = true; }]; },
      useRef(value: any) { return slots[index++] ??= { current: value }; },
      useCallback(fn: Function) { return fn; },
      useEffect(fn: Function, deps: any[]) { const n = index++; const prior = slots[n];
        if (!prior || !same(prior.deps, deps)) { slots[n] = { deps }; effects.push(fn); } },
    };
    const jsx = (type: any, props: any) => ({ type, props: props || {} });
    const leaf = (name: string) => ({ __esModule: true, default: name });
    const deps: any = {
      react, 'react/jsx-runtime': { jsx, jsxs: jsx, Fragment: 'fragment' },
      'react-router-dom': { useSearchParams: () => [new URLSearchParams('token=synthetic-reset-proof')] },
      '@simplewebauthn/browser': { browserSupportsWebAuthn: () => true, startAuthentication: () => assert.fail('No passkey operation expected') },
      '../components/AuthCard.jsx': leaf('auth-card'), '../components/Icon.jsx': leaf('icon'),
      '../components/PasswordRules.jsx': { ...leaf('password-rules'), passwordValid: () => true },
      '../api.js': { resetValidate: async () => ({ valid: true }), resetPasskeyOptions: () => assert.fail('No passkey operation expected'),
        resetConfirm: async () => { calls++; throw { status: 409, code: errorCode }; } },
    };
    const code = ts.transpileModule(await readFile(new URL('../account/client/src/pages/ResetPage.jsx', import.meta.url), 'utf8'), {
      compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022, jsx: ts.JsxEmit.ReactJSX, esModuleInterop: true },
    }).outputText;
    const exports: any = {};
    vm.runInNewContext(code, { exports, URLSearchParams, window: { location: { replace: () => assert.fail('An unconfirmed reset must not redirect as success') } },
      require(name: string) { assert.ok(Object.hasOwn(deps, name), 'Unexpected ResetPage dependency'); return deps[name]; } });
    function walk(node: any, predicate: (node: any) => boolean): any[] {
      if (Array.isArray(node)) return node.flatMap(value => walk(value, predicate));
      if (!node || typeof node !== 'object') return [];
      return [...(predicate(node) ? [node] : []), ...walk(node.props.children, predicate)];
    }
    const text = (node: any): string => Array.isArray(node) ? node.map(text).join(' ')
      : node && typeof node === 'object' ? text(node.props.children) : node == null || node === false ? '' : String(node);
    const flush = async () => {
      for (let i = 0; i < 30; i++) {
        if (dirty) { dirty = false; index = 0; tree = exports.default(); effects.splice(0).forEach(fn => fn()); }
        await new Promise(resolve => setImmediate(resolve));
        if (!dirty && !effects.length) return;
      }
      throw new Error('Synthetic ResetPage did not settle');
    };
    await flush();
    const inputs = walk(tree, node => node.type === 'input' && node.props.type === 'password'); assert.equal(inputs.length, 2);
    for (const input of inputs) input.props.onChange({ target: { value: 'SyntheticPassword!42' } });
    await flush();
    const form = walk(tree, node => node.type === 'form')[0]; assert.ok(form);
    await form.props.onSubmit({ preventDefault() {} }); await flush();
    assert.equal(calls, 1);
    if (errorCode === 'verification_completed') {
      assert.equal(tree.props.title, 'New link required');
      assert.match(text(tree), /already been submitted/); assert.doesNotMatch(text(tree), /Wait|Signing you in|Password changed/);
      assert.equal(walk(tree, node => node.type === 'form').length, 0);
      assert.equal(walk(tree, node => node.type === 'a' && node.props.href === '/forgot').length, 1);
    } else {
      assert.equal(walk(tree, node => node.type === 'form').length, 1);
      assert.match(text(tree), /Wait for it to finish/); assert.notEqual(tree.props.title, 'New link required');
    }
    await flush(); assert.equal(calls, 1, 'Neither response automatically repeats the mutation');
  });
}
