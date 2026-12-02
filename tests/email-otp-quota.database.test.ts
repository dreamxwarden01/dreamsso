import assert from 'node:assert/strict';
import test from 'node:test';
import crypto, { randomBytes, randomUUID } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import vm from 'node:vm';
import pg from 'pg';
import ts from 'typescript';

// Actual issuance SQL against disposable local PostgreSQL. Generated OTPs stay
// inside the fixture; no provider calls or plaintext-code diagnostics exist.
test('email OTP send admission is serialized, transactional and database-timed', async t => {
  const source = process.env.DREAMSSO_ROLE_SYNC_TEST_DATABASE_URL;
  const redisSource = process.env.DREAMSSO_AUTH_TEST_REDIS_URL;
  if (!source || !redisSource) throw new Error('Generated PostgreSQL and Redis fixtures are required.');
  const address = new URL(source), redisAddress = new URL(redisSource);
  if (address.hostname !== '127.0.0.1' || address.pathname !== '/dreamsso_role_sync_test'
    || redisAddress.hostname !== '127.0.0.1' || redisAddress.pathname !== '/15') {
    throw new Error('Only generated loopback fixtures are allowed.');
  }
  const schema = 'otp_quota_' + randomUUID().replaceAll('-', '');
  const admin = new pg.Pool({ connectionString: source, max: 2 });
  address.searchParams.set('options', `-c search_path=${schema},public`);
  process.env.DATABASE_URL = address.href;
  process.env.REDIS_URL = redisSource;
  process.env.DOTENV_CONFIG_PATH = '/dev/null';
  process.env.KEY_ENCRYPTION_KEY = randomBytes(32).toString('hex');
  process.env.ISSUER = 'https://otp-quota.example.invalid';
  const { pool } = await import('../src/db.js');
  const { redis } = await import('../src/redis.js');
  const flow = await import('../src/oidc/loginFlow.js');
  const sessions = await import('../src/oidc/sessions.js');
  const sealing = await import('../src/secretbox.js');
  const otp = await import('../src/emailOtp.js');
  const compiled = ts.transpileModule(await readFile(new URL('../src/emailOtp.ts', import.meta.url), 'utf8'), {
    compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022, esModuleInterop: true },
  }).outputText;
  let created = false;

  const recipient = async () => {
    const sub = randomUUID();
    await pool.query("INSERT INTO identities(sub,username,display_name,status,email,email_verified) VALUES($1,$2,'Synthetic OTP quota','active',$3,true)",
      [sub, 'otp_' + sub.slice(0, 12), 'otp_' + sub + '@example.test']);
    return sub;
  };
  const login = async () => ({ loginFlowGeneration: await flow.startLoginFlow() });
  const budget = async (sub: string) => (await pool.query(
    'SELECT total_sent,first_sent,last_sent FROM email_otp_limits WHERE user_sub=$1', [sub])).rows[0];
  const codeRow = async (sub: string) => (await pool.query(
    'SELECT code_enc,attempts,generated_at,sent_at,login_generation::text AS generation FROM email_otps WHERE user_sub=$1', [sub])).rows[0];
  const seed = async (sub: string, count: number, first = '1 hour', last = '61 seconds') => {
    await pool.query(`INSERT INTO email_otp_limits(user_sub,first_sent,last_sent,total_sent)
      VALUES($1,clock_timestamp()-$3::interval,clock_timestamp()-$4::interval,$2)
      ON CONFLICT(user_sub) DO UPDATE SET first_sent=EXCLUDED.first_sent,last_sent=EXCLUDED.last_sent,total_sent=EXCLUDED.total_sent`,
    [sub, count, first, last]);
  };
  const cycle = async (sub: string) => {
    await pool.query("UPDATE identities SET status='disabled' WHERE sub=$1", [sub]);
    await pool.query("UPDATE identities SET status='active' WHERE sub=$1", [sub]);
  };

  function wrapped(options: { before?: (sql: string, args?: any[]) => Promise<void>; after?: (sql: string) => void;
    connected?: (client: pg.PoolClient) => void; released?: (error?: Error | boolean) => void } = {}) {
    const wrapQuery = (query: (sql: string, args?: any[]) => Promise<any>) => async (sql: string, args?: any[]) => {
      await options.before?.(sql, args);
      const result = await query(sql, args);
      options.after?.(sql);
      return result;
    };
    const wrappedPool = {
      query: wrapQuery(pool.query.bind(pool)),
      connect: async () => {
        const db = await pool.connect();
        options.connected?.(db);
        return { query: wrapQuery(db.query.bind(db)), release: (error?: Error | boolean) => {
          options.released?.(error); db.release(error);
        } };
      },
    };
    const exports: Record<string, any> = {};
    const imports: Record<string, unknown> = { 'node:crypto': crypto, './db.js': { pool: wrappedPool },
      './secretbox.js': sealing, './oidc/loginFlow.js': flow };
    vm.runInNewContext(compiled, { exports, Buffer, Date,
      require(name: string) { assert.ok(Object.hasOwn(imports, name), 'Unexpected OTP dependency'); return imports[name]; } });
    return exports as typeof otp;
  }
  function pauseBefore(match: (sql: string) => boolean) {
    let reach!: () => void, release!: () => void, armed = true;
    const reached = new Promise<void>(resolve => { reach = resolve; });
    const gate = new Promise<void>(resolve => { release = resolve; });
    return { reached, release: () => release(), api: wrapped({ before: async sql => {
      if (armed && match(sql)) { armed = false; reach(); await gate; }
    } }) };
  }

  try {
    await admin.query('CREATE EXTENSION IF NOT EXISTS citext WITH SCHEMA public');
    await admin.query('CREATE EXTENSION IF NOT EXISTS pgcrypto WITH SCHEMA public');
    await admin.query(`CREATE SCHEMA ${schema}`); created = true;
    await pool.query((await readFile(new URL('../db/schema.sql', import.meta.url), 'utf8')).replace(/^CREATE EXTENSION[^\n]*$/gm, ''));

    await t.test('a concurrent burst from19 admits one send, never21, and advertises daily exhaustion', async () => {
      const sub = await recipient(), context = await login(); await seed(sub, 19);
      const results = await Promise.all(Array.from({ length: 8 }, () => otp.issueEmailOtp(sub, 'login', context)));
      const success = results.filter(result => result.ok); assert.equal(success.length, 1);
      assert.equal((await budget(sub)).total_sent, 20);
      assert.equal(results.filter(result => !result.ok && result.reason === 'daily_limit').length, 7);
      const result = success[0]; if (!result.ok) return;
      assert.equal(result.remaining, 0); assert.equal(result.canRetry, false);
      assert.ok(result.nextBackoff > 82_000 && result.nextBackoff <= 82_800);
      assert.ok(Math.abs(result.nextAllowedAt - ((await budget(sub)).first_sent.getTime() + 86_400_000)) < 1);
      assert.equal((await otp.verifyEmailOtp(sub, 'login', result.code, context)).valid, true);
    });

    await t.test('first-row and cross-purpose requests share the same user budget and cooldown', async () => {
      const sub = await recipient(), context = await login();
      const { sid } = await sessions.createSession({ cookie() {} } as any,
        { userSub: sub, amr: ['pwd'], loginFlowGeneration: context.loginFlowGeneration });
      const result = await Promise.all([
        otp.issueEmailOtp(sub, 'login', context), otp.issueEmailOtp(sub, 'stepup', { sid }),
        otp.issueEmailOtp(sub, 'login', context), otp.issueEmailOtp(sub, 'stepup', { sid }),
      ]);
      assert.equal(result.filter(r => r.ok).length, 1);
      assert.equal(result.filter(r => !r.ok && r.reason === 'cooldown').length, 3);
      assert.equal((await budget(sub)).total_sent, 1);
      assert.equal((await pool.query('SELECT count(*)::int AS count FROM email_otps WHERE user_sub=$1', [sub])).rows[0].count, 1);
      const success = result.find(r => r.ok); assert.ok(success?.ok);
      assert.equal(success.canRetry, true); assert.equal(success.remaining, 19);
      assert.ok(success.nextBackoff > 0 && success.nextBackoff <= 60);
    });

    for (const [purpose, verified] of [['login', true], ['stepup', true], ['stepup', false]] as const) {
      await t.test('recipient and verified state come from the identity lock after a queued email change: ' + purpose + '/' + verified, async () => {
        const sub = await recipient(), loginContext = await login();
        const { sid } = await sessions.createSession({ cookie() {} } as any,
          { userSub: sub, amr: ['pwd'], loginFlowGeneration: loginContext.loginFlowGeneration });
        const context = purpose === 'login' ? loginContext : { sid };
        const oldEmail = (await pool.query('SELECT email FROM identities WHERE sub=$1', [sub])).rows[0].email;
        const newEmail = 'replacement_' + sub + '@example.test';
        const locker = await pool.connect(); let pid: number | undefined;
        await locker.query('BEGIN');
        await locker.query('SELECT sub FROM identities WHERE sub=$1 FOR UPDATE', [sub]);
        const delayed = wrapped({ connected: db => { pid = (db as any).processID; } });
        const pending = delayed.issueEmailOtp(sub, purpose, context);
        // A deliberately rejected queued request can finish before the locker
        // connection's final cleanup round trip; observe it immediately.
        void pending.catch(() => {});
        // Observe the native row lock rather than assuming the request reached it.
        let blocked = false;
        try {
          for (let i = 0; i < 100 && !blocked; i++) {
            if (pid) {
              const { rows } = await pool.query('SELECT wait_event_type FROM pg_stat_activity WHERE pid=$1', [pid]);
              blocked = rows[0]?.wait_event_type === 'Lock';
            }
            if (!blocked) await new Promise(resolve => setTimeout(resolve, 5));
          }
          await locker.query('UPDATE identities SET email=$2,email_verified=$3 WHERE sub=$1', [sub, newEmail, verified]);
          await locker.query('COMMIT');
        } finally { await locker.query('ROLLBACK').catch(() => {}); locker.release(); }
        if (purpose === 'stepup' && !verified) {
          await assert.rejects(pending, error => error instanceof delayed.EmailOtpRecipientUnavailableError && error.code === 'no_verified_email');
          assert.equal(await budget(sub), undefined); assert.equal(await codeRow(sub), undefined);
        } else {
          const result = await pending; assert.equal(result.ok, true);
          if (result.ok) {
            assert.equal(result.recipient, newEmail); assert.notEqual(result.recipient, oldEmail);
            assert.equal((await otp.verifyEmailOtp(sub, purpose, result.code, context)).valid, true);
          }
          assert.equal((await budget(sub)).total_sent, 1);
        }
        assert.equal(blocked, true);
      });
    }

    for (const purpose of ['login', 'stepup']) await t.test('missing ' + purpose + ' recipient does not create or charge quota', async () => {
      const sub = await recipient(), loginContext = await login();
      const { sid } = await sessions.createSession({ cookie() {} } as any,
        { userSub: sub, amr: ['pwd'], loginFlowGeneration: loginContext.loginFlowGeneration });
      await pool.query('UPDATE identities SET email=NULL,email_verified=false WHERE sub=$1', [sub]);
      await assert.rejects(otp.issueEmailOtp(sub, purpose, purpose === 'login' ? loginContext : { sid }),
        error => error instanceof otp.EmailOtpRecipientUnavailableError && error.code === (purpose === 'login' ? 'no_email' : 'no_verified_email'));
      assert.equal(await budget(sub), undefined); assert.equal(await codeRow(sub), undefined);
    });

    await t.test('login retains its existing unverified-email policy while step-up still requires verification', async () => {
      const sub = await recipient(), loginContext = await login();
      const { sid } = await sessions.createSession({ cookie() {} } as any,
        { userSub: sub, amr: ['pwd'], loginFlowGeneration: loginContext.loginFlowGeneration });
      await pool.query('UPDATE identities SET email_verified=false WHERE sub=$1', [sub]);
      await assert.rejects(otp.issueEmailOtp(sub, 'stepup', { sid }),
        error => error instanceof otp.EmailOtpRecipientUnavailableError && error.code === 'no_verified_email');
      assert.equal(await budget(sub), undefined);
      const result = await otp.issueEmailOtp(sub, 'login', loginContext); assert.equal(result.ok, true);
      if (result.ok) assert.equal(result.recipient, (await pool.query('SELECT email FROM identities WHERE sub=$1', [sub])).rows[0].email);
      assert.equal((await budget(sub)).total_sent, 1);
    });

    await t.test('a known local code-write failure rolls quota and code back together', async () => {
      const sub = await recipient(), context = await login(); await seed(sub, 19);
      const before = await budget(sub);
      const failing = wrapped({ before: async sql => { if (sql.includes('INSERT INTO email_otps')) throw new Error('synthetic_code_write_failure'); } });
      await assert.rejects(failing.issueEmailOtp(sub, 'login', context), /synthetic_code_write_failure/);
      assert.deepEqual(await budget(sub), before); assert.equal(await codeRow(sub), undefined);
      const fresh = await otp.issueEmailOtp(sub, 'login', context); assert.equal(fresh.ok, true);
      assert.equal((await budget(sub)).total_sent, 20);
    });

    await t.test('an uncertain commit never returns a code or silently refunds a committed slot', async () => {
      const sub = await recipient(), context = await login(); let armed = true;
      const failing = wrapped({ after: sql => { if (armed && sql === 'COMMIT') { armed = false; throw new Error('synthetic_commit_response_loss'); } } });
      await assert.rejects(failing.issueEmailOtp(sub, 'login', context), /synthetic_commit_response_loss/);
      assert.equal((await budget(sub)).total_sent, 1); assert.ok(await codeRow(sub));
      const retry = await otp.issueEmailOtp(sub, 'login', context); assert.equal(retry.ok, false);
      assert.ok(!retry.ok && retry.reason === 'cooldown');
    });

    await t.test('failed rollback discards the connection and never lends its open transaction to the pool', async () => {
      const sub = await recipient(), context = await login(); await seed(sub, 19);
      const before = await budget(sub); let client!: pg.PoolClient;
      let released: Error | boolean | undefined;
      const failing = wrapped({ connected: db => { client = db; }, released: error => { released = error; },
        before: async sql => {
          if (sql.includes('INSERT INTO email_otps')) throw new Error('synthetic_code_write_failure');
          // Deliberately do not dispatch ROLLBACK: a live transaction still owns
          // the identity lock and the uncommitted quota update at release.
          if (sql === 'ROLLBACK') throw new Error('synthetic_rollback_dispatch_failure');
        } });
      try {
        await assert.rejects(failing.issueEmailOtp(sub, 'login', context), /synthetic_code_write_failure/);
        assert.equal(released, true);
        assert.deepEqual(await budget(sub), before); assert.equal(await codeRow(sub), undefined);
        const fresh = await otp.issueEmailOtp(sub, 'login', context); assert.equal(fresh.ok, true);
        assert.equal((await budget(sub)).total_sent, 20);
      } finally {
        // Keep the disposable fixture clean when this regression is run against
        // the old implementation that returned the live connection unmarked.
        if (!released) await client?.query('ROLLBACK').catch(() => {});
      }
    });

    for (const exhausted of [false, true]) await t.test('a COMMIT reply of ROLLBACK cannot report issuance or quota state: exhausted=' + exhausted, async () => {
      const sub = await recipient(), context = await login(); if (exhausted) await seed(sub, 20);
      const before = await budget(sub); let client!: pg.PoolClient; let aborted = false;
      const failing = wrapped({ connected: db => { client = db; }, before: async sql => {
        if (sql === 'COMMIT') {
          // Native PostgreSQL returns a successful query result with command
          // ROLLBACK when COMMIT ends an already-aborted transaction.
          try { await client.query('SELECT 1 / 0'); } catch { aborted = true; }
        }
      } });
      await assert.rejects(failing.issueEmailOtp(sub, 'login', context),
        error => error instanceof failing.EmailOtpUnavailableError);
      assert.equal(aborted, true);
      assert.deepEqual(await budget(sub), before); assert.equal(await codeRow(sub), undefined);
    });

    await t.test('an expired anchored window permits a new send despite the prior window cooldown', async () => {
      const sub = await recipient(), context = await login(); await seed(sub, 20, '24 hours 1 second', '0 seconds');
      const before = await budget(sub), result = await otp.issueEmailOtp(sub, 'login', context); assert.equal(result.ok, true);
      if (!result.ok) return;
      const after = await budget(sub); assert.equal(after.total_sent, 1); assert.ok(after.first_sent > before.first_sent);
      assert.equal(result.remaining, 19); assert.equal(result.canRetry, true);
      assert.ok(result.nextBackoff > 0 && result.nextBackoff <= 60);
    });

    for (const boundary of ['cooldown', 'window'] as const) await t.test('time after waiting, rather than transaction start, decides ' + boundary, async () => {
      const sub = await recipient(), context = await login();
      const paused = pauseBefore(sql => sql.includes('FOR UPDATE OF i'));
      const pending = paused.api.issueEmailOtp(sub, 'login', context); await paused.reached;
      try {
        if (boundary === 'cooldown') await seed(sub, 2, '1 hour', '59.9 seconds');
        else await seed(sub, 20, '23 hours 59 minutes 59.9 seconds', '0 seconds');
        await new Promise(resolve => setTimeout(resolve, 250));
      } finally { paused.release(); }
      const result = await pending; assert.equal(result.ok, true);
      assert.equal((await budget(sub)).total_sent, boundary === 'cooldown' ? 3 : 1);
    });

    await t.test('a queued old context is rejected without a quota row after a lifecycle cycle', async () => {
      const sub = await recipient(), context = await login(), paused = pauseBefore(sql => sql.includes('FOR UPDATE OF i'));
      const pending = paused.api.issueEmailOtp(sub, 'login', context); await paused.reached;
      try { await cycle(sub); } finally { paused.release(); }
      await assert.rejects(pending, error => error instanceof flow.LoginFlowInvalidatedError && error.code === 'login_flow_expired');
      assert.equal(await budget(sub), undefined); assert.equal(await codeRow(sub), undefined);
    });

    await t.test('issuance already holding identity lock commits before suspension, which then invalidates its code', async () => {
      const sub = await recipient(), context = await login(), paused = pauseBefore(sql => sql.includes('INSERT INTO email_otps'));
      const pending = paused.api.issueEmailOtp(sub, 'login', context); await paused.reached;
      const changer = await pool.connect();
      try {
        const changed = changer.query("UPDATE identities SET status='disabled' WHERE sub=$1", [sub]);
        let blocked = false;
        for (let i = 0; i < 100 && !blocked; i++) {
          const { rows } = await pool.query('SELECT wait_event_type FROM pg_stat_activity WHERE pid=$1', [changer.processID]);
          blocked = rows[0]?.wait_event_type === 'Lock';
          if (!blocked) await new Promise(resolve => setTimeout(resolve, 5));
        }
        paused.release();
        const issued = await pending; await changed;
        assert.equal(blocked, true); assert.equal(issued.ok, true); assert.equal((await budget(sub)).total_sent, 1);
        if (issued.ok) assert.equal((await otp.verifyEmailOtp(sub, 'login', issued.code, context)).valid, false);
        await changer.query("UPDATE identities SET status='active' WHERE sub=$1", [sub]);
        if (issued.ok) assert.equal((await otp.verifyEmailOtp(sub, 'login', issued.code, await login())).valid, false);
      } finally { paused.release(); changer.release(); }
    });
  } finally {
    await pool.end(); await redis.quit();
    if (created) await admin.query(`DROP SCHEMA ${schema} CASCADE`);
    await admin.end();
  }
});
