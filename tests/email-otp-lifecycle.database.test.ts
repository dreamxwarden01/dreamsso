import assert from 'node:assert/strict';
import test from 'node:test';
import crypto, { randomBytes, randomUUID } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import vm from 'node:vm';
import pg from 'pg';
import ts from 'typescript';

// Actual OTP SQL/helper bodies and AES sealing against generated local stores.
// Query barriers model requests paused before admission or conditional consume.
// Codes exist only inside this fixture and are never logged or sent as email.
test('email OTP lifecycle follows account status without resetting send quotas', async t => {
  const source = process.env.DREAMSSO_ROLE_SYNC_TEST_DATABASE_URL;
  const redisSource = process.env.DREAMSSO_AUTH_TEST_REDIS_URL;
  if (!source || !redisSource) throw new Error('Generated PostgreSQL and Redis fixtures are required.');
  const address = new URL(source), redisAddress = new URL(redisSource);
  if (address.hostname !== '127.0.0.1' || address.pathname !== '/dreamsso_role_sync_test'
    || redisAddress.hostname !== '127.0.0.1' || redisAddress.pathname !== '/15') {
    throw new Error('Only generated loopback PostgreSQL/Redis fixtures are allowed.');
  }
  const schema = 'otp_lifecycle_' + randomUUID().replaceAll('-', '');
  const admin = new pg.Pool({ connectionString: source, max: 2 });
  address.searchParams.set('options', `-c search_path=${schema},public`);
  process.env.DATABASE_URL = address.href;
  process.env.REDIS_URL = redisSource;
  process.env.DOTENV_CONFIG_PATH = '/dev/null';
  process.env.KEY_ENCRYPTION_KEY = randomBytes(32).toString('hex');
  process.env.ISSUER = 'https://otp.example.invalid';
  process.env.ACCOUNT_PORTAL_URL = 'https://account.example.invalid';
  const { pool } = await import('../src/db.js');
  const { redis } = await import('../src/redis.js');
  const flow = await import('../src/oidc/loginFlow.js');
  const sessions = await import('../src/oidc/sessions.js');
  const sealing = await import('../src/secretbox.js');
  const otp = await import('../src/emailOtp.js');
  const sourceText = await readFile(new URL('../src/emailOtp.ts', import.meta.url), 'utf8');
  const compiled = ts.transpileModule(sourceText, { compilerOptions: { module: ts.ModuleKind.CommonJS,
    target: ts.ScriptTarget.ES2022, esModuleInterop: true } }).outputText;
  let created = false;

  function withOpenCounter() {
    let comparisons = 0;
    const exports: Record<string, any> = {};
    const imports: Record<string, unknown> = { 'node:crypto': crypto, './db.js': { pool },
      './secretbox.js': { ...sealing, openSecret(value: Buffer) { comparisons++; return sealing.openSecret(value); } },
      './oidc/loginFlow.js': flow };
    vm.runInNewContext(compiled, { exports, Buffer, Date,
      require(name: string) { assert.ok(Object.hasOwn(imports, name), 'Unexpected OTP dependency ' + name); return imports[name]; } },
    { filename: 'actual-email-otp-counted.ts' });
    return { api: exports as typeof otp, comparisons: () => comparisons };
  }

  function pauseWrite(match: (sql: string) => boolean) {
    let entered!: () => void, release!: () => void, armed = true;
    const reached = new Promise<void>(resolve => { entered = resolve; });
    const gate = new Promise<void>(resolve => { release = resolve; });
    const wrapQuery = (query: (sql: string, args?: unknown[]) => Promise<any>) => async (sql: string, args?: unknown[]) => {
      if (armed && match(sql)) { armed = false; entered(); await gate; }
      return query(sql, args);
    };
    const wrappedPool = {
      query: wrapQuery(pool.query.bind(pool)),
      connect: async () => {
        const client = await pool.connect();
        return { query: wrapQuery(client.query.bind(client)), release: client.release.bind(client) };
      },
    };
    const exports: Record<string, any> = {};
    const imports: Record<string, unknown> = { 'node:crypto': crypto, './db.js': { pool: wrappedPool },
      './secretbox.js': sealing, './oidc/loginFlow.js': flow };
    vm.runInNewContext(compiled, { exports, Buffer, Date,
      require(name: string) { assert.ok(Object.hasOwn(imports, name), 'Unexpected OTP dependency ' + name); return imports[name]; } },
    { filename: 'actual-email-otp.ts' });
    return { api: exports as typeof otp, reached, release };
  }
  async function recipient() {
    const sub = randomUUID();
    await pool.query("INSERT INTO identities(sub,username,display_name,status,email,email_verified) VALUES($1,$2,'Synthetic OTP','active',$3,true)",
      [sub, 'otp_' + sub.slice(0, 12), 'otp_' + sub + '@example.test']);
    return sub;
  }
  const login = async () => ({ loginFlowGeneration: await flow.startLoginFlow() });
  async function cycle(sub: string) {
    await pool.query("UPDATE identities SET status='disabled' WHERE sub=$1", [sub]);
    await pool.query("UPDATE identities SET status='active' WHERE sub=$1", [sub]);
  }
  const allowResend = (sub: string) => pool.query("UPDATE email_otp_limits SET last_sent=now()-interval '61 seconds' WHERE user_sub=$1", [sub]);
  const limit = async (sub: string) => (await pool.query('SELECT total_sent,first_sent,last_sent FROM email_otp_limits WHERE user_sub=$1', [sub])).rows[0];
  const row = async (sub: string, purpose = 'login') => (await pool.query(
    'SELECT login_generation::text AS generation,code_enc,attempts FROM email_otps WHERE user_sub=$1 AND purpose=$2', [sub, purpose])).rows[0];
  const rejectFlow = (work: Promise<unknown>) => assert.rejects(work, error => error instanceof flow.LoginFlowInvalidatedError);
  async function session(sub: string) {
    const result = await sessions.createSession({ cookie() {} } as any,
      { userSub: sub, amr: ['pwd'], loginFlowGeneration: await flow.startLoginFlow() });
    return result.sid;
  }
  try {
    await admin.query('CREATE EXTENSION IF NOT EXISTS citext WITH SCHEMA public');
    await admin.query('CREATE EXTENSION IF NOT EXISTS pgcrypto WITH SCHEMA public');
    await admin.query(`CREATE SCHEMA ${schema}`); created = true;
    await pool.query((await readFile(new URL('../db/schema.sql', import.meta.url), 'utf8')).replace(/^CREATE EXTENSION[^\n]*$/gm, ''));

    await t.test('a previously issued code is unusable after suspension and restoration; fresh code works', async () => {
      const sub = await recipient(), context = await login(), issued = await otp.issueEmailOtp(sub, 'login', context);
      assert.equal(issued.ok, true); if (!issued.ok) return;
      const before = await limit(sub);
      await pool.query("UPDATE identities SET status='disabled' WHERE sub=$1", [sub]);
      assert.equal((await otp.verifyEmailOtp(sub, 'login', issued.code, context)).valid, false);
      await pool.query("UPDATE identities SET status='active' WHERE sub=$1", [sub]);
      assert.equal((await otp.verifyEmailOtp(sub, 'login', issued.code, await login())).valid, false);
      await rejectFlow(otp.issueEmailOtp(sub, 'login', context));
      assert.deepEqual(await limit(sub), before, 'Status changes and denied old requests must not reset quota state');
      await allowResend(sub);
      const freshContext = await login(), fresh = await otp.issueEmailOtp(sub, 'login', freshContext); assert.equal(fresh.ok, true); if (!fresh.ok) return;
      assert.ok(BigInt((await row(sub)).generation) > 0n);
      assert.equal((await otp.verifyEmailOtp(sub, 'login', fresh.code, freshContext)).valid, true);
      assert.equal((await limit(sub)).total_sent, 2);
    });

    await t.test('an old issuance queued before the identity lock cannot replace a newer lifecycle code or charge quota', async () => {
      const sub = await recipient(), paused = pauseWrite(sql => sql.includes('FOR UPDATE OF i'));
      const pending = paused.api.issueEmailOtp(sub, 'login', await login());
      await paused.reached;
      await cycle(sub);
      const freshContext = await login(), fresh = await otp.issueEmailOtp(sub, 'login', freshContext); assert.equal(fresh.ok, true); if (!fresh.ok) return;
      const current = await row(sub), budget = await limit(sub);
      paused.release();
      await assert.rejects(pending, error => error instanceof flow.LoginFlowInvalidatedError
        && error.code === 'login_flow_expired');
      const after = await row(sub);
      assert.equal(after.generation, current.generation); assert.equal(after.code_enc.equals(current.code_enc), true);
      assert.deepEqual(await limit(sub), budget);
      assert.equal((await otp.verifyEmailOtp(sub, 'login', fresh.code, freshContext)).valid, true);
    });

    for (const race of ['exhausted', 'consumed', 'expired'] as const) {
      await t.test('a reused-code send paused before UPDATE reports the correct cause and preserves quota: ' + race, async () => {
        const sub = await recipient(), originalContext = await login();
        const original = await otp.issueEmailOtp(sub, 'login', originalContext);
        assert.equal(original.ok, true); if (!original.ok) return;
        await allowResend(sub);
        const paused = pauseWrite(sql => sql.startsWith('UPDATE email_otps e SET sent_at'));
        const pending = paused.api.issueEmailOtp(sub, 'login', originalContext);
        await paused.reached;

        if (race === 'exhausted') {
          for (let attempt = 0; attempt < 5; attempt++) {
            assert.equal((await otp.verifyEmailOtp(sub, 'login', 'invalid-code', originalContext)).valid, false);
          }
          assert.equal((await row(sub)).attempts, 5);
        } else if (race === 'consumed') {
          assert.equal((await otp.verifyEmailOtp(sub, 'login', original.code, originalContext)).valid, true);
          assert.equal(await row(sub), undefined);
        } else if (race === 'expired') {
          await pool.query("UPDATE email_otps SET generated_at=now()-interval '6 minutes',sent_at=now()-interval '6 minutes' WHERE user_sub=$1 AND purpose='login'", [sub]);
        }

        const current = await row(sub), budget = await limit(sub);
        paused.release();
        await assert.rejects(pending, error => error instanceof paused.api.EmailOtpUnavailableError);
        assert.deepEqual(await limit(sub), budget, 'A rejected reuse must not charge or refresh cooldown');
        const after = await row(sub);
        if (current) {
          assert.ok(after); assert.equal(after.generation, current.generation);
          assert.equal(after.code_enc.equals(current.code_enc), true); assert.equal(after.attempts, current.attempts);
        } else assert.equal(after, undefined, 'Consumed code must not be recreated');
        const retriedContext = await login(), retried = await otp.issueEmailOtp(sub, 'login', retriedContext);
        assert.equal(retried.ok, true); if (!retried.ok) return;
        assert.equal((await otp.verifyEmailOtp(sub, 'login', retried.code, retriedContext)).valid, true);
        assert.equal((await limit(sub)).total_sent, budget.total_sent + 1);
      });
    }

    for (const matches of [true, false]) await t.test('late ' + (matches ? 'successful consume' : 'attempt admission') + ' cannot touch a newer-lifecycle code', async () => {
      const sub = await recipient(), originalContext = await login(), old = await otp.issueEmailOtp(sub, 'login', originalContext);
      assert.equal(old.ok, true); if (!old.ok) return;
      const paused = pauseWrite(sql => sql.startsWith(matches ? 'DELETE FROM email_otps' : 'UPDATE email_otps e SET attempts='));
      const pending = paused.api.verifyEmailOtp(sub, 'login', matches ? old.code : 'invalid-code', originalContext);
      await paused.reached;
      await cycle(sub); await allowResend(sub);
      const freshContext = await login(), fresh = await otp.issueEmailOtp(sub, 'login', freshContext); assert.equal(fresh.ok, true); if (!fresh.ok) return;
      const current = await row(sub);
      paused.release();
      const result = await pending;
      const after = await row(sub);
      assert.equal(after.generation, current.generation); assert.equal(after.code_enc.equals(current.code_enc), true);
      assert.equal(after.attempts, 0, 'An old verification request must not consume a newer lifecycle code attempt');
      assert.equal(result.valid, false); assert.equal(result.valid || result.mustResend, true);
      assert.equal((await otp.verifyEmailOtp(sub, 'login', fresh.code, freshContext)).valid, true);
    });

    await t.test('step-up issuance requires the same subject live SID and rejects retained old sessions after restoration', async () => {
      const sub = await recipient(), other = await recipient(), sid = await session(sub), foreignSid = await session(other);
      await rejectFlow(otp.issueEmailOtp(sub, 'stepup', { sid: foreignSid }));
      await rejectFlow(otp.issueEmailOtp(sub, 'stepup', { sid: randomUUID() }));
      assert.equal(await limit(sub), undefined);
      const issued = await otp.issueEmailOtp(sub, 'stepup', { sid }); assert.equal(issued.ok, true);
      if (issued.ok) {
        assert.equal((await otp.verifyEmailOtp(sub, 'stepup', issued.code, { sid: foreignSid })).valid, false);
        assert.equal((await row(sub, 'stepup')).attempts, 0, 'A foreign SID must not reserve a guess even with the correct code');
      }
      const budget = await limit(sub); await cycle(sub);
      // Deliberately retain the SQL session to prove the lifecycle check, not
      // merely the administrator's usual DELETE of old sessions.
      await rejectFlow(otp.issueEmailOtp(sub, 'stepup', { sid }));
      assert.deepEqual(await limit(sub), budget);
      await allowResend(sub);
      const freshContext = { sid: await session(sub) }, fresh = await otp.issueEmailOtp(sub, 'stepup', freshContext);
      assert.equal(fresh.ok, true); if (!fresh.ok) return;
      assert.equal((await otp.verifyEmailOtp(sub, 'stepup', fresh.code, freshContext)).valid, true);
    });

    await t.test('an old step-up SID cannot reserve an attempt against a new lifecycle code after a pause', async () => {
      const sub = await recipient(), originalContext = { sid: await session(sub) };
      const old = await otp.issueEmailOtp(sub, 'stepup', originalContext); assert.equal(old.ok, true); if (!old.ok) return;
      const paused = pauseWrite(sql => sql.startsWith('UPDATE email_otps e SET attempts='));
      const pending = paused.api.verifyEmailOtp(sub, 'stepup', old.code, originalContext);
      await paused.reached;
      await cycle(sub); await allowResend(sub);
      const freshContext = { sid: await session(sub) }, fresh = await otp.issueEmailOtp(sub, 'stepup', freshContext);
      assert.equal(fresh.ok, true); if (!fresh.ok) return;
      paused.release();
      assert.equal((await pending).valid, false);
      assert.equal((await row(sub, 'stepup')).attempts, 0);
      assert.equal((await otp.verifyEmailOtp(sub, 'stepup', fresh.code, freshContext)).valid, true);
    });

    await t.test('60-second cooldown and20-send quota are preserved across a status cycle', async () => {
      const sub = await recipient();
      assert.equal((await otp.issueEmailOtp(sub, 'login', await login())).ok, true);
      const cooldown = await otp.issueEmailOtp(sub, 'login', await login());
      assert.equal(cooldown.ok, false);
      if (!cooldown.ok) { assert.equal(cooldown.reason, 'cooldown'); assert.ok(cooldown.retryAfter > 0 && cooldown.retryAfter <= 60); }
      await pool.query("UPDATE email_otp_limits SET total_sent=19,first_sent=now()-interval '1 hour',last_sent=now()-interval '61 seconds' WHERE user_sub=$1", [sub]);
      assert.equal((await otp.issueEmailOtp(sub, 'login', await login())).ok, true);
      assert.equal((await limit(sub)).total_sent, 20);
      await allowResend(sub);
      const before = await limit(sub); await cycle(sub);
      const full = await otp.issueEmailOtp(sub, 'login', await login());
      assert.equal(full.ok, false);
      if (!full.ok) { assert.equal(full.reason, 'daily_limit'); assert.ok(full.retryAfter > 0); }
      assert.deepEqual(await limit(sub), before);
    });

    await t.test('legacy code generation0 is usable only while the identity has never crossed a lifecycle boundary', async () => {
      for (const changed of [false, true]) {
        const sub = await recipient(), code = crypto.randomInt(0, 1_000_000).toString().padStart(6, '0');
        await pool.query('INSERT INTO email_otps(user_sub,purpose,code_enc) VALUES($1,$2,$3)', [sub, 'login', sealing.sealSecret(code)]);
        if (changed) await cycle(sub);
        assert.equal((await otp.verifyEmailOtp(sub, 'login', code, await login())).valid, !changed);
      }
    });

    await t.test('only one of several concurrent guesses may open the code when one attempt remains', async () => {
      const sub = await recipient(), context = await login(); assert.equal((await otp.issueEmailOtp(sub, 'login', context)).ok, true);
      await pool.query("UPDATE email_otps SET attempts=4 WHERE user_sub=$1 AND purpose='login'", [sub]);
      const counted = withOpenCounter();
      const results = await Promise.all(Array.from({ length: 8 }, () => counted.api.verifyEmailOtp(sub, 'login', 'invalid-code', context)));
      assert.ok(results.every(result => !result.valid && result.mustResend));
      assert.equal((await row(sub)).attempts, 5);
      assert.equal(counted.comparisons(), 1, 'Only the atomically admitted attempt may decrypt/compare');
    });

    await t.test('the correct fifth attempt is accepted and consumes its code exactly once', async () => {
      const sub = await recipient(), context = await login(), issued = await otp.issueEmailOtp(sub, 'login', context);
      assert.equal(issued.ok, true); if (!issued.ok) return;
      await pool.query("UPDATE email_otps SET attempts=4 WHERE user_sub=$1 AND purpose='login'", [sub]);
      const counted = withOpenCounter();
      assert.equal((await counted.api.verifyEmailOtp(sub, 'login', issued.code, context)).valid, true);
      assert.equal(await row(sub), undefined);
      assert.equal((await counted.api.verifyEmailOtp(sub, 'login', issued.code, context)).valid, false);
      assert.equal(counted.comparisons(), 1);
    });

    await t.test('concurrent correct submissions have only one successful consumer', async () => {
      const sub = await recipient(), context = await login(), issued = await otp.issueEmailOtp(sub, 'login', context);
      assert.equal(issued.ok, true); if (!issued.ok) return;
      const results = await Promise.all(Array.from({ length: 4 }, () => otp.verifyEmailOtp(sub, 'login', issued.code, context)));
      assert.equal(results.filter(result => result.valid).length, 1);
      assert.equal(await row(sub), undefined);
    });
  } finally {
    await redis.quit().catch(() => redis.disconnect()); await pool.end();
    if (created) await admin.query(`DROP SCHEMA ${schema} CASCADE`);
    await admin.end();
  }
});
