import assert from 'node:assert/strict';
import test from 'node:test';
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import pg from 'pg';

test('login-flow ordering fences suspension, restoration and concurrent session issuance', async t => {
  const source = process.env.DREAMSSO_ROLE_SYNC_TEST_DATABASE_URL;
  const redisSource = process.env.DREAMSSO_AUTH_TEST_REDIS_URL;
  if (!source || !redisSource) throw new Error('Use the isolated PostgreSQL/Redis fixture.');
  const address = new URL(source), redisAddress = new URL(redisSource);
  if (address.hostname !== '127.0.0.1' || address.pathname !== '/dreamsso_role_sync_test'
    || redisAddress.hostname !== '127.0.0.1' || redisAddress.pathname !== '/15') {
    throw new Error('Only generated loopback test stores are allowed.');
  }
  const schema = 'login_generation_' + randomUUID().replaceAll('-', '');
  const admin = new pg.Pool({ connectionString: source, max: 2 });
  address.searchParams.set('options', `-c search_path=${schema},public`);
  process.env.DATABASE_URL = address.href; process.env.REDIS_URL = redisSource;
  process.env.DOTENV_CONFIG_PATH = '/dev/null';
  const database = new pg.Pool({ connectionString: address.href, max: 4 });
  const creator = new pg.Pool({ connectionString: address.href, max: 1, application_name: schema + '_creator' });
  const mutator = new pg.Pool({ connectionString: address.href, max: 1, application_name: schema + '_mutator' });
  const { pool } = await import('../src/db.js');
  const { redis } = await import('../src/redis.js');
  const { startLoginFlow, assertLoginFlow, isLoginFlowGeneration, LoginFlowInvalidatedError } = await import('../src/oidc/loginFlow.js');
  const { createSession, loadSession, loadSessionBySid, persistSession, stampStepup } = await import('../src/oidc/sessions.js');
  const { readAccessTokenState } = await import('../src/oidc/accessTokenState.js');
  const { redeemAuthorizationCode, CodeRedemptionError } = await import('../src/oidc/codeRedemption.js');
  const { changeAccountStatus } = await import('../src/rbac/accountStatus.js');
  const { withRoleTransaction } = await import('../src/rbac/roleChanges.js');
  const { revokeSessions, withRevocationTransaction } = await import('../src/oidc/sessionRevocation.js');
  const response = () => {
    const calls: { name: string; value: string }[] = [];
    return { calls, res: { cookie(name: string, value: string) { calls.push({ name, value }); } } as any };
  };
  const seed = async () => {
    const sub = randomUUID();
    await database.query('INSERT INTO identities(sub,username,display_name) VALUES($1,$2::text,$2::text)', [sub, 'fixture_' + sub.slice(0, 12)]);
    return sub;
  };
  const count = async (sub: string) => Number((await database.query('SELECT count(*) AS n FROM sessions WHERE user_sub=$1', [sub])).rows[0].n);
  const cutoff = async (sub: string) => (await database.query('SELECT login_generation::text FROM identities WHERE sub=$1', [sub])).rows[0].login_generation;
  const suspend = (sub: string, target = mutator) => withRoleTransaction(db => changeAccountStatus(db, sub, 'disabled', async connection => {
    await revokeSessions(connection, { subject: sub });
  }), target);
  const restore = (sub: string) => withRoleTransaction(db => changeAccountStatus(db, sub, 'active'), mutator);
  const denied = (code: string) => (error: unknown) => error instanceof LoginFlowInvalidatedError && error.code === code;
  const waitForLock = async (name: string) => {
    const until = Date.now() + 3000;
    while (Date.now() < until) {
      if ((await admin.query("SELECT 1 FROM pg_stat_activity WHERE application_name=$1 AND wait_event_type='Lock'", [schema + '_' + name])).rows.length) return;
      await new Promise(resolve => setTimeout(resolve, 10));
    }
    throw new Error('Expected isolated identity-lock wait was not observed');
  };
  const wrappedPool = (afterQuery: (sql: string, result: any, connection: pg.PoolClient) => Promise<void>) => ({
    connect: async () => {
      const connection = await creator.connect();
      return new Proxy(connection, { get(target, property) {
        if (property !== 'query') { const value = Reflect.get(target, property); return typeof value === 'function' ? value.bind(target) : value; }
        return async (sql: string, values?: any[]) => {
          const result = await target.query(sql, values); await afterQuery(sql, result, target); return result;
        };
      } });
    },
  });
  try {
    await admin.query('CREATE EXTENSION IF NOT EXISTS citext WITH SCHEMA public');
    await admin.query('CREATE EXTENSION IF NOT EXISTS pgcrypto WITH SCHEMA public');
    await admin.query(`CREATE SCHEMA ${schema}`);
    await database.query((await readFile(new URL('../db/schema.sql', import.meta.url), 'utf8')).replace(/^CREATE EXTENSION[^\n]*$/gm, ''));
    await database.query("INSERT INTO oauth_clients(client_id,name,redirect_uris) VALUES('fixture-rp','Fixture RP','{}')");

    await t.test('legacy upgrade is repeatable, preserves existing active sessions and sequence does not cycle/cache ranges', async () => {
      await database.query('DROP TRIGGER trg_identity_login_generation ON identities; DROP FUNCTION invalidate_login_flows(); ALTER TABLE identities DROP COLUMN login_generation; ALTER TABLE sessions DROP COLUMN login_flow_generation; ALTER TABLE email_otps DROP COLUMN login_generation; DROP SEQUENCE sso_login_flow_seq');
      const sub = await seed();
      const sid = randomUUID();
      await database.query("INSERT INTO sessions(sid,user_sub,token_hash,expires_at) VALUES($1,$2,$3,now()+interval '1 day')", [sid, sub, randomBytes(32)]);
      const migration = await readFile(new URL('../db/migrations/009-login-flow-generation.sql', import.meta.url), 'utf8');
      for (let i = 0; i < 2; i++) {
        const db = await database.connect();
        try { await db.query('BEGIN'); await db.query(migration); await db.query('COMMIT'); }
        finally { await db.query('ROLLBACK').catch(() => {}); db.release(); }
      }
      assert.equal(await count(sub), 1); assert.equal(await cutoff(sub), '0');
      assert.equal((await loadSessionBySid(sid))?.userSub, sub);
      const sequence = (await database.query('SELECT cache_size,cycle,increment_by FROM pg_sequences WHERE schemaname=$1 AND sequencename=$2', [schema, 'sso_login_flow_seq'])).rows[0];
      assert.equal(Number(sequence.cache_size), 1); assert.equal(sequence.cycle, false); assert.equal(Number(sequence.increment_by), 1);
      const first = await startLoginFlow(database), second = await startLoginFlow(creator);
      assert.equal(BigInt(second), BigInt(first) + 1n);
    });

    await t.test('missing/malformed legacy markers fail closed without a cookie or inserted session', async () => {
      const sub = await seed();
      for (const marker of [undefined, null, 1, '0', '01', '-1', '1e2', '', '9223372036854775808']) {
        assert.equal(isLoginFlowGeneration(marker), false);
        const output = response();
        await assert.rejects(createSession(output.res, { userSub: sub, amr: ['pwd'], loginFlowGeneration: marker as any }, creator), denied('login_flow_expired'));
        assert.equal(output.calls.length, 0); assert.equal(await count(sub), 0);
      }
      assert.ok(isLoginFlowGeneration('1')); assert.ok(isLoginFlowGeneration('9223372036854775807'));
    });

    await t.test('real lifecycle transitions fence prior anonymous/MFA/ticket markers; profile changes and no-op status do not', async () => {
      const sub = await seed(), marker = await startLoginFlow(database), before = await cutoff(sub);
      await database.query("UPDATE identities SET display_name='Changed profile',status='active' WHERE sub=$1", [sub]);
      assert.equal(await cutoff(sub), before);
      const existing = response();
      await createSession(existing.res, { userSub: sub, amr: ['pwd'], loginFlowGeneration: marker }, creator);
      await suspend(sub); const disabledCutoff = await cutoff(sub);
      assert.ok(BigInt(disabledCutoff) > BigInt(marker)); assert.equal(await count(sub), 0);
      await suspend(sub); assert.equal(await cutoff(sub), disabledCutoff);
      const whileDisabled = response();
      await assert.rejects(createSession(whileDisabled.res, { userSub: sub, amr: ['pwd', 'otp'], loginFlowGeneration: marker }, creator), denied('account_unavailable'));
      const beganWhileDisabled = await startLoginFlow(database);
      await restore(sub); assert.ok(BigInt(await cutoff(sub)) > BigInt(beganWhileDisabled));
      for (const old of [marker, beganWhileDisabled]) {
        const output = response();
        await assert.rejects(createSession(output.res, { userSub: sub, amr: ['pwd', 'otp'], loginFlowGeneration: old }, creator), denied('login_flow_expired'));
        assert.equal(output.calls.length, 0);
      }
      assert.equal(await loadSession({ cookies: { sso_session: existing.calls[0].value } } as any), null);
      const fresh = response();
      await createSession(fresh.res, { userSub: sub, amr: ['pwd', 'otp'], loginFlowGeneration: await startLoginFlow(database) }, creator);
      assert.equal((await loadSession({ cookies: { sso_session: fresh.calls[0].value } } as any))?.userSub, sub);
    });

    await t.test('locked/deleted transitions and direct SQL restoration are fenced, while another account remains usable', async () => {
      const sub = await seed(), other = await seed(), marker = await startLoginFlow(database);
      for (const sql of ["UPDATE identities SET status='locked' WHERE sub=$1", "UPDATE identities SET status='active' WHERE sub=$1", "UPDATE identities SET deleted_at=clock_timestamp() WHERE sub=$1", 'UPDATE identities SET deleted_at=NULL WHERE sub=$1']) {
        const before = BigInt(await cutoff(sub)); await database.query(sql, [sub]); assert.ok(BigInt(await cutoff(sub)) > before);
      }
      await assert.rejects(assertLoginFlow(database, sub, marker), denied('login_flow_expired'));
      await assertLoginFlow(database, other, marker);
      await assert.rejects(database.query('UPDATE identities SET login_generation=0 WHERE sub=$1', [sub]), /login_generation_is_managed/);
    });

    await t.test('direct SQL disable/restore cannot revive marked or legacy sessions through any authorization path', async () => {
      for (const legacy of [false, true]) {
        const sub = await seed(), output = response();
        const { sid } = await createSession(output.res, { userSub: sub, amr: ['pwd'], loginFlowGeneration: await startLoginFlow(database) }, creator);
        if (legacy) await database.query('UPDATE sessions SET login_flow_generation=NULL WHERE sid=$1', [sid]);
        const req = { cookies: { sso_session: output.calls[0].value } } as any;
        assert.equal((await loadSession(req))?.sid, sid);
        const windows = { idleHours: 24, maxHours: 720, transientMaxHours: 24 };
        assert.equal(await readAccessTokenState(database, { sub, sid, clientId: 'fixture-rp' }, windows), 'active');
        await database.query("UPDATE identities SET status='disabled' WHERE sub=$1", [sub]);
        await database.query("UPDATE identities SET status='active' WHERE sub=$1", [sub]);
        assert.equal(await count(sub), 1); // Direct SQL deliberately did not delete the row.
        assert.equal(await loadSession(req), null); assert.equal(await loadSessionBySid(sid), null);
        assert.equal(await readAccessTokenState(database, { sub, sid, clientId: 'fixture-rp' }, windows), 'session_gone');
        const persisted = response(); assert.equal(await persistSession(req, persisted.res, sid), false); assert.equal(persisted.calls.length, 0);
        let signed = 0;
        const verifier = 'fixture-generation-verifier', redirectUri = 'https://rp.example.invalid/callback';
        await assert.rejects(redeemAuthorizationCode({ clientId: 'fixture-rp', code: 'synthetic', redirectUri, verifier }, {
          database, consumeCode: async () => ({ clientId: 'fixture-rp', redirectUri, userSub: sub, sid, scope: 'openid', amr: ['pwd'], authTime: 1,
            codeChallenge: createHash('sha256').update(verifier).digest('base64url'), codeChallengeMethod: 'S256' }),
          prepare: async () => ({ windows, siteName: 'Fixture', mintIdToken: async () => { signed++; return 'synthetic-id'; }, mintAccessToken: async () => { signed++; return 'synthetic-access'; } }),
          readAccessStateSnapshot: async () => { throw new Error('Generation gate must reject before claims are prepared'); },
        }), error => error instanceof CodeRedemptionError && error.code === 'invalid_grant');
        assert.equal(signed, 0);
      }
    });

    await t.test('non-active status helper revokes existing sessions and queues logout without a caller callback', async () => {
      for (const status of ['disabled', 'locked', 'deleted'] as const) {
        const sub = await seed(), output = response();
        const { sid } = await createSession(output.res, { userSub: sub, amr: ['pwd'], loginFlowGeneration: await startLoginFlow(database) }, creator);
        await database.query("UPDATE sessions SET clients=ARRAY['fixture-rp'] WHERE sid=$1", [sid]);
        await withRoleTransaction(db => changeAccountStatus(db, sub, status), mutator);
        assert.equal(await count(sub), 0);
        const events = (await database.query("SELECT payload FROM event_outbox WHERE kind='logout' AND payload->>'sub'=$1", [sub])).rows;
        assert.deepEqual(events.map(row => row.payload), [{ sub, sid }]);
      }
    });

    await t.test('restoration cleans fenced rows left by direct SQL but repeated active preserves fresh sessions', async () => {
      const sub = await seed(), old = response();
      const { sid: oldSid } = await createSession(old.res, { userSub: sub, amr: ['pwd'], loginFlowGeneration: await startLoginFlow(database) }, creator);
      await database.query("UPDATE sessions SET clients=ARRAY['fixture-rp'] WHERE sid=$1", [oldSid]);
      await database.query("UPDATE identities SET status='disabled' WHERE sub=$1", [sub]);
      assert.equal(await count(sub), 1);
      assert.deepEqual(await withRoleTransaction(db => changeAccountStatus(db, sub, 'active'), mutator), { changed: true, published: 0 });
      assert.equal(await count(sub), 0);
      const logouts = async () => (await database.query("SELECT payload FROM event_outbox WHERE kind='logout' AND payload->>'sub'=$1", [sub])).rows;
      assert.deepEqual((await logouts()).map(row => row.payload), [{ sub, sid: oldSid }]);
      const fresh = response();
      const { sid: freshSid } = await createSession(fresh.res, { userSub: sub, amr: ['pwd'], loginFlowGeneration: await startLoginFlow(database) }, creator);
      assert.deepEqual(await withRoleTransaction(db => changeAccountStatus(db, sub, 'active'), mutator), { changed: false, published: 0 });
      assert.equal(await count(sub), 1);
      assert.equal((await loadSessionBySid(freshSid))?.sid, freshSid);
      assert.deepEqual((await logouts()).map(row => row.payload), [{ sub, sid: oldSid }]);
    });

    await t.test('advisory precheck reads the committed snapshot without waiting on the lifecycle row lock', async () => {
      const sub = await seed(), marker = await startLoginFlow(database), writer = await mutator.connect();
      let checked: Promise<void> | undefined;
      try {
        await writer.query('BEGIN'); await writer.query("UPDATE identities SET status='disabled' WHERE sub=$1", [sub]);
        checked = assertLoginFlow(database, sub, marker, { lock: false });
        let timer: NodeJS.Timeout | undefined;
        try { await Promise.race([checked, new Promise((_, reject) => { timer = setTimeout(() => reject(new Error('Advisory read unexpectedly waited for row lock')), 1000); })]); }
        finally { clearTimeout(timer); }
      } finally { await writer.query('ROLLBACK').catch(() => {}); writer.release(); await checked?.catch(() => {}); }
    });

    await t.test('creation and both revocation wrappers override a repeatable-read connection default', async () => {
      const sub = await seed(), marker = await startLoginFlow(database);
      for (const target of [creator, mutator]) {
        const db = await target.connect();
        try { await db.query("SET default_transaction_isolation='repeatable read'"); } finally { db.release(); }
      }
      try {
        const output = response();
        await createSession(output.res, { userSub: sub, amr: ['pwd'], loginFlowGeneration: marker }, wrappedPool(async (sql, _result, db) => {
          if (sql.startsWith('BEGIN')) assert.equal((await db.query('SHOW transaction_isolation')).rows[0].transaction_isolation, 'read committed');
        }));
        await withRoleTransaction(async db => {
          assert.equal((await db.query('SHOW transaction_isolation')).rows[0].transaction_isolation, 'read committed');
          await changeAccountStatus(db, sub, 'disabled');
        }, mutator);
        assert.equal(await count(sub), 0);
        await withRevocationTransaction(mutator, async db => {
          assert.equal((await db.query('SHOW transaction_isolation')).rows[0].transaction_isolation, 'read committed');
        });
      } finally {
        for (const target of [creator, mutator]) {
          const db = await target.connect(); try { await db.query("SET default_transaction_isolation='read committed'"); } finally { db.release(); }
        }
      }
    });

    await t.test('creation committing first is included in suspension; cookie is not issued before that commit', async () => {
      const sub = await seed(), output = response(), marker = await startLoginFlow(database);
      let reached!: () => void, release!: () => void;
      const inserted = new Promise<void>(done => { reached = done; }), gate = new Promise<void>(done => { release = done; });
      const creation = createSession(output.res, { userSub: sub, amr: ['pwd'], loginFlowGeneration: marker }, wrappedPool(async sql => {
        if (sql.trimStart().startsWith('INSERT INTO sessions')) { reached(); await gate; }
      }));
      let stopped: Promise<unknown> | undefined;
      try {
        await inserted; assert.equal(output.calls.length, 0);
        stopped = suspend(sub); await waitForLock('mutator');
        release(); await creation; await stopped;
        assert.equal(output.calls.length, 1); assert.equal(await count(sub), 0);
        assert.equal(await loadSession({ cookies: { sso_session: output.calls[0].value } } as any), null);
      } finally { release(); await creation.catch(() => {}); await stopped?.catch(() => {}); }
    });

    await t.test('suspension committing first prevents a waiting late session from being inserted', async () => {
      const sub = await seed(), marker = await startLoginFlow(database), output = response();
      let reached!: () => void, release!: () => void;
      const staged = new Promise<void>(done => { reached = done; }), gate = new Promise<void>(done => { release = done; });
      const stopped = withRoleTransaction(async db => {
        await changeAccountStatus(db, sub, 'disabled', connection => revokeSessions(connection, { subject: sub }).then(() => {}));
        reached(); await gate;
      }, mutator);
      let rejected: Promise<void> | undefined;
      try {
        await staged;
        rejected = assert.rejects(createSession(output.res, { userSub: sub, amr: ['pwd'], loginFlowGeneration: marker }, creator), denied('account_unavailable'));
        await waitForLock('creator'); assert.equal(output.calls.length, 0);
        release(); await stopped; await rejected;
        assert.equal(await count(sub), 0); assert.equal(output.calls.length, 0);
      } finally { release(); await stopped.catch(() => {}); await rejected?.catch(() => {}); }
    });

    await t.test('outbox failure rolls back the cutoff together with status and session revocation', async () => {
      const sub = await seed(), marker = await startLoginFlow(database), output = response();
      const { sid } = await createSession(output.res, { userSub: sub, amr: ['pwd'], loginFlowGeneration: marker }, creator);
      await database.query("UPDATE sessions SET clients=ARRAY['fixture-rp'] WHERE sid=$1", [sid]);
      const before = await cutoff(sub);
      await database.query("ALTER TABLE event_outbox ADD CONSTRAINT login_generation_fixture_failure CHECK(kind<>'logout') NOT VALID");
      try { await assert.rejects(suspend(sub)); }
      finally { await database.query('ALTER TABLE event_outbox DROP CONSTRAINT login_generation_fixture_failure'); }
      assert.equal(await cutoff(sub), before); assert.equal(await count(sub), 1);
      await assertLoginFlow(database, sub, marker);
      assert.equal((await loadSession({ cookies: { sso_session: output.calls[0].value } } as any))?.sid, sid);
    });

    await t.test('step-up stamping refuses removed, expired and lifecycle-fenced sessions', async () => {
      assert.equal(await stampStepup(randomUUID(), 'totp'), false);
      for (const mode of ['fresh', 'idle', 'absolute', 'disabled', 'restored', 'deleted']) {
        const sub = await seed(), output = response();
        const { sid } = await createSession(output.res, { userSub: sub, amr: ['pwd'], loginFlowGeneration: await startLoginFlow(database) }, creator);
        await database.query('UPDATE sessions SET stepup_at=NULL,stepup_method=NULL WHERE sid=$1', [sid]);
        if (mode === 'idle') await database.query("UPDATE sessions SET last_seen=now()-interval '400 days' WHERE sid=$1", [sid]);
        if (mode === 'absolute') await database.query("UPDATE sessions SET created_at=now()-interval '400 days' WHERE sid=$1", [sid]);
        if (mode === 'disabled' || mode === 'restored') await database.query("UPDATE identities SET status='disabled' WHERE sub=$1", [sub]);
        if (mode === 'restored') await database.query("UPDATE identities SET status='active' WHERE sub=$1", [sub]);
        if (mode === 'deleted') await database.query('UPDATE identities SET deleted_at=now() WHERE sub=$1', [sub]);
        assert.equal(await stampStepup(sid, 'totp'), mode === 'fresh');
        const row = (await database.query('SELECT stepup_at,stepup_method FROM sessions WHERE sid=$1', [sid])).rows[0];
        assert.equal(row.stepup_method, mode === 'fresh' ? 'totp' : null);
        assert.equal(row.stepup_at !== null, mode === 'fresh');
      }
    });

    await t.test('a replaced RP requires a new browser SID, including step-up, while other RPs keep the original session', async t => {
      const { default: express } = await import('express');
      const { default: cookieParser } = await import('cookie-parser');
      const { default: argon2 } = await import('argon2');
      const { authorizeRouter } = await import('../src/routes/authorize.js');
      const { getTxn, consumeTxn } = await import('../src/oidc/transactions.js');
      const { consumeCode } = await import('../src/oidc/codes.js');
      const { invalidateClientSessions } = await import('../src/rootReplacement.js');
      const app = express();
      app.use(cookieParser(), express.urlencoded({ extended: false }), authorizeRouter);
      const server = app.listen(0, '127.0.0.1');
      await new Promise<void>((resolve, reject) => { server.once('listening', resolve); server.once('error', reject); });
      t.after(() => { server.closeAllConnections(); server.close(); });
      const address = server.address(); assert.ok(address && typeof address === 'object');
      const base = 'http://127.0.0.1:' + address.port;
      const sub = await seed(), password = randomBytes(24).toString('hex');
      await database.query('UPDATE identities SET password_hash=$2 WHERE sub=$1', [sub, await argon2.hash(password)]);
      const redirectUri = 'https://rp.example.invalid/callback', rp = 'rotated', other = 'unrelated';
      for (const id of [rp, other]) await database.query(
        'INSERT INTO oauth_clients(client_id,name,redirect_uris) VALUES($1,$1,ARRAY[$2::text])', [id, redirectUri]);
      const original = response();
      const { sid } = await createSession(original.res, {
        userSub: sub, amr: ['pwd'], loginFlowGeneration: await startLoginFlow(database),
      }, creator);
      let cookie = 'sso_session=' + original.calls[0].value;
      // Isolate the session cutoff that runs while the target is disabled.
      await database.query('UPDATE sessions SET clients=$1 WHERE sid=$2', [[rp, other], sid]);
      await database.query('UPDATE oauth_clients SET disabled_at=now() WHERE client_id=$1', [rp]);
      assert.equal(await withRoleTransaction(db => invalidateClientSessions(db, rp), mutator), 1);
      await database.query('UPDATE oauth_clients SET disabled_at=NULL WHERE client_id=$1', [rp]);
      const request = async (path: string, body?: Record<string, string>) => {
        const res = await fetch(base + path, { method: body ? 'POST' : 'GET', redirect: 'manual',
          headers: { cookie }, body: body && new URLSearchParams(body) });
        await res.body?.cancel();
        return res;
      };
      const authorize = async (id: string, extra: Record<string, string>) => {
        const query = new URLSearchParams({ client_id: id, redirect_uri: redirectUri, response_type: 'code', scope: 'openid',
          code_challenge_method: 'S256', code_challenge: 'test-challenge', state: 'test-state', ...extra });
        const res = await request('/authorize?' + query);
        assert.equal(res.status, 302);
        return new URL(res.headers.get('location')!, base);
      };
      for (const stepup of ['', 'totp']) {
        const silent = await authorize(rp, { prompt: 'none', stepup });
        assert.equal(silent.searchParams.get('error'), 'login_required');
        assert.equal(silent.searchParams.get('state'), 'test-state');
        assert.equal(silent.searchParams.has('code'), false);
      }
      const unchanged = await authorize(other, { prompt: 'none' });
      assert.equal((await consumeCode(unchanged.searchParams.get('code')!))?.sid, sid);
      const challenge = await authorize(rp, { stepup: 'totp' });
      assert.equal(challenge.pathname, '/login');
      const challengeId = challenge.searchParams.get('txn')!;
      const step = await getTxn(challengeId); assert.ok(step);
      assert.equal(step.mfa, undefined);
      await consumeTxn(challengeId);

      const login = await authorize(rp, {});
      assert.equal(login.pathname, '/login');
      const txn = login.searchParams.get('txn')!, initial = await getTxn(txn); assert.ok(initial);
      const verified = await request('/login', { txn, csrf: initial.csrf, username: 'fixture_' + sub.slice(0, 12), password });
      assert.equal(verified.status, 200);
      const setCookie = verified.headers.get('set-cookie'); assert.ok(setCookie);
      cookie = setCookie.split(';')[0];
      const fresh = await getTxn(txn); assert.ok(fresh?.kmsi);
      assert.notEqual(fresh.kmsi.sid, sid);
      const accepted = await request('/login/stay', { txn, csrf: fresh.csrf, choice: 'no' });
      assert.equal(accepted.status, 302);
      const code = new URL(accepted.headers.get('location')!).searchParams.get('code');
      assert.ok(code);
      assert.equal((await consumeCode(code))?.sid, fresh.kmsi.sid);

      // Even when the pending logout arrives after the login it addresses only the old SID.
      const queued = await database.query("SELECT payload FROM event_outbox WHERE kind='logout' AND target_client_id=$1", [rp]);
      assert.deepEqual(queued.rows, [{ payload: { sub, sid } }]);
      const repeated = await authorize(rp, { prompt: 'none' });
      assert.equal((await consumeCode(repeated.searchParams.get('code')!))?.sid, fresh.kmsi.sid);
      assert.equal((await loadSessionBySid(sid))?.userSub, sub);
      assert.deepEqual((await database.query('SELECT clients FROM sessions WHERE sid=$1', [sid])).rows[0].clients, [other]);
    });

    await t.test('an ambiguous COMMIT response never exposes a session cookie', async () => {
      const sub = await seed(), output = response();
      await assert.rejects(createSession(output.res, { userSub: sub, amr: ['pwd'], loginFlowGeneration: await startLoginFlow(database) },
        wrappedPool(async sql => { if (sql === 'COMMIT') throw new Error('fixture_commit_reply_lost'); })), /fixture_commit_reply_lost/);
      assert.equal(output.calls.length, 0);
      // The row may have committed, but its random cookie never leaves this function.
      assert.equal(await count(sub), 1);
      await suspend(sub); assert.equal(await count(sub), 0);
    });
  } finally {
    await Promise.all([database.end(), creator.end(), mutator.end(), pool.end(), redis.quit()]);
    await admin.query(`DROP SCHEMA IF EXISTS ${schema} CASCADE`); await admin.end();
  }
});
