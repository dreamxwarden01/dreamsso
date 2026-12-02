import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import vm from 'node:vm';
import crypto from 'node:crypto';
import ts from 'typescript';
import Redis from 'ioredis';

const redisUrl = process.env.DREAMSSO_AUTH_TEST_REDIS_URL;
async function isolated(relative: string, imports: Record<string, unknown>) {
  const code = await readFile(new URL('../src/' + relative, import.meta.url), 'utf8');
  const exports: Record<string, any> = {};
  vm.runInNewContext(ts.transpileModule(code, { compilerOptions: { module: ts.ModuleKind.CommonJS,
    target: ts.ScriptTarget.ES2022, esModuleInterop: true } }).outputText,
  { exports, Buffer, URL, console, require: (name: string) => {
    assert.ok(Object.hasOwn(imports, name), 'Unexpected isolated import ' + name); return imports[name];
  } }, { filename: relative, timeout: 2000 });
  return exports;
}

test('actual Redis attempt transitions retain existing limits and bind completion to its reservation', { skip: !redisUrl }, async t => {
  assert.match(redisUrl!, /^redis:\/\/127\.0\.0\.1:\d+\/15$/);
  const redis = new Redis(redisUrl!, { lazyConnect: true, maxRetriesPerRequest: 1 });
  const owned = new Set<string>();
  try {
    await redis.connect();
    const deps = { 'node:crypto': crypto, './redis.js': { redis } };
    const stepup = await isolated('stepupAttempts.ts', deps);
    const proofs = await isolated('proofAttempts.ts', deps);
    const transactions = await isolated('oidc/transactions.ts', { 'node:crypto': crypto, '../redis.js': { redis },
      './loginFlow.js': { startLoginFlow: async () => '10', isLoginFlowGeneration: (x: unknown) => typeof x === 'string' && /^[1-9][0-9]*$/.test(x) } });
    const subject = () => { const sub = crypto.randomUUID(); owned.add('stepup:fail:' + sub); return sub; };
    const seed = async (location: 'mfa' | 'root' = 'mfa', attempts = 0) => {
      const sub = crypto.randomUUID(), id = crypto.randomUUID(), key = 'txn:' + id;
      const proof = { sub, attempts, methods: ['totp'] };
      const record = location === 'mfa' ? { loginFlowGeneration: '10', csrf: 'fixture-csrf', mfa: proof }
        : { loginFlowGeneration: '10', sub, attempts };
      owned.add(key); await redis.set(key, JSON.stringify(record), 'PX', 10_000);
      return { id, key, record, options: { key, location, binding: { sub, loginFlowGeneration: '10',
        ...(location === 'mfa' ? { csrf: 'fixture-csrf' } : {}) } } };
    };

    await t.test('a lost reserve reply replays the exact proof command without charging twice', async () => {
      const calls: any[][] = [];
      const tracked = await isolated('proofAttempts.ts', { 'node:crypto': crypto, './redis.js': { redis: {
        eval: async (...args: any[]) => { calls.push(args); return (redis.eval as any).apply(redis, args); },
      } } });
      for (const location of ['mfa', 'root'] as const) {
        const fixture = await seed(location), first = await tracked.reserveProofAttempt(fixture.options);
        const command = calls.at(-1)!, expiry = await redis.call('PEXPIRETIME', fixture.key);
        const replay = await (redis.eval as any).apply(redis, command);
        assert.equal(replay[0], 1);
        const record = JSON.parse(replay[1]), proof = location === 'mfa' ? record.mfa : record;
        assert.equal(proof.attempts, 1); assert.equal(Object.keys(proof._attemptState.pending).length, 1);
        assert.equal(proof._attemptState.pending[first.claim.id], true);
        assert.equal(await redis.call('PEXPIRETIME', fixture.key), expiry);
        for (let n = 0; n < 4; n++) assert.equal((await proofs.reserveProofAttempt(fixture.options)).ok, true);
        const fullReplay = await (redis.eval as any).apply(redis, command);
        assert.equal(fullReplay[0], 1, 'the existing claim remains admitted even at the five-slot cap');
        const fullRecord = JSON.parse(fullReplay[1]);
        assert.equal((location === 'mfa' ? fullRecord.mfa : fullRecord).attempts, 5);
        assert.equal(await redis.call('PEXPIRETIME', fixture.key), expiry);
      }
    });

    await t.test('step-up exact command retries reuse one bounded receipt and never reuse an expired window identity', async () => {
      const calls: any[][] = [];
      const tracked = await isolated('stepupAttempts.ts', { 'node:crypto': crypto, './redis.js': { redis: {
        eval: async (...args: any[]) => { calls.push(args); return (redis.eval as any).apply(redis, args); },
      } } });
      const sub = subject(), key = 'stepup:fail:' + sub;
      const first = await tracked.reserveStepupAttempt(sub, 'totp'), command = calls.at(-1)!;
      const expiry = await redis.call('PEXPIRETIME', key);
      const replay = await (redis.eval as any).apply(redis, command);
      assert.equal(replay[0], 1); assert.equal(replay[1], first.window);
      assert.equal(await redis.hget(key, 'count'), '1'); assert.equal(await redis.hlen(key), 4);
      for (let n = 0; n < 4; n++) assert.equal((await stepup.reserveStepupAttempt(sub, 'password')).ok, true);
      for (let n = 0; n < 12; n++) assert.equal((await stepup.reserveStepupAttempt(sub, 'passkey')).ok, false);
      assert.equal(await redis.hlen(key), 8, 'only the five admitted calls retain receipt fields');
      assert.equal((await (redis.eval as any).apply(redis, command))[0], 1);
      assert.equal(await redis.hget(key, 'count'), '5'); assert.equal(await redis.hget(key, 'rank'), '3');
      assert.equal(await redis.call('PEXPIRETIME', key), expiry);

      const lateSub = subject(), lateKey = 'stepup:fail:' + lateSub;
      const old = await tracked.reserveStepupAttempt(lateSub, 'totp'), oldCommand = calls.at(-1)!;
      await redis.pexpire(lateKey, 20); await new Promise(r => setTimeout(r, 60));
      const afterExpiry = await (redis.eval as any).apply(redis, oldCommand);
      assert.equal(afterExpiry[0], 1); assert.notEqual(afterExpiry[1], old.window);
      assert.equal(await stepup.clearStepupAttempts(lateSub, old, 'passkey'), false);
      assert.equal(await redis.hget(lateKey, 'count'), '1');
      assert.equal(await redis.hlen(lateKey), 4);
    });

    await t.test('twenty simultaneous step-up requests admit only five without extending the window', async () => {
      const sub = subject(); const calls = await Promise.all(Array.from({ length: 20 }, () => stepup.reserveStepupAttempt(sub, 'totp')));
      assert.equal(calls.filter(x => x.ok).length, 5); assert.equal(calls.filter(x => !x.ok).length, 15);
      const key = 'stepup:fail:' + sub, expiry = await redis.call('PEXPIRETIME', key);
      assert.equal(await redis.hget(key, 'count'), '5'); assert.ok((await redis.pttl(key)) > 0);
      const blocked = await stepup.reserveStepupAttempt(sub, 'passkey');
      assert.equal(blocked.ok, false); assert.ok(blocked.retryAfter > 0 && blocked.retryAfter <= 120);
      assert.equal(await redis.call('PEXPIRETIME', key), expiry);
    });

    await t.test('password success cannot erase stronger attempts; a strong winner can clear its own window', async () => {
      const sub = subject(); for (let n = 0; n < 4; n++) await stepup.reserveStepupAttempt(sub, 'totp');
      const password = await stepup.reserveStepupAttempt(sub, 'password'); assert.equal(password.ok, true);
      assert.equal(await stepup.clearStepupAttempts(sub, password, 'password'), false);
      assert.equal((await stepup.reserveStepupAttempt(sub, 'totp')).ok, false);
      const other = subject(); await stepup.reserveStepupAttempt(other, 'totp');
      const strong = await stepup.reserveStepupAttempt(other, 'passkey');
      assert.equal(await stepup.clearStepupAttempts(other, strong, 'passkey'), true);
      assert.equal(await redis.exists('stepup:fail:' + other), 0);
    });

    await t.test('ordinary password-only success clears and an old success cannot clear a newer window', async () => {
      const sub = subject(); const first = await stepup.reserveStepupAttempt(sub, 'password');
      assert.equal(await stepup.clearStepupAttempts(sub, first, 'password'), true);
      const second = await stepup.reserveStepupAttempt(sub, 'password');
      assert.notEqual(second.window, first.window);
      assert.equal(await stepup.clearStepupAttempts(sub, first, 'passkey'), false);
      assert.equal(await redis.hget('stepup:fail:' + sub, 'count'), '1');
      assert.equal(await stepup.clearStepupAttempts(sub, second, 'password'), true);
    });

    await t.test('legacy counters keep count/deadline; missing TTL is repaired once without clearing attempts', async () => {
      const sub = subject(), key = 'stepup:fail:' + sub;
      await redis.set(key, '3', 'PX', 10_000); const expiry = await redis.call('PEXPIRETIME', key);
      const next = await stepup.reserveStepupAttempt(sub, 'password');
      assert.equal(next.ok, true); assert.equal(await redis.hget(key, 'count'), '4');
      assert.equal(await redis.call('PEXPIRETIME', key), expiry);
      assert.equal(await stepup.clearStepupAttempts(sub, next, 'password'), false);
      const broken = subject(), badKey = 'stepup:fail:' + broken;
      await redis.set(badKey, '5');
      assert.equal((await stepup.reserveStepupAttempt(broken, 'password')).ok, false);
      const deadline = await redis.call('PEXPIRETIME', badKey);
      assert.ok(Number(deadline) > Date.now());
      assert.equal((await stepup.reserveStepupAttempt(broken, 'password')).ok, false);
      assert.equal(await redis.call('PEXPIRETIME', badKey), deadline);
      const malformed = subject(), malformedKey = 'stepup:fail:' + malformed;
      await redis.set(malformedKey, '1.5', 'EX', 10);
      assert.equal((await stepup.reserveStepupAttempt(malformed, 'password')).ok, false);
      assert.equal(await redis.hget(malformedKey, 'count'), '5');
    });

    await t.test('wrong-type step-up keys fail closed with bounded expiry that denials do not renew', async () => {
      for (const initialTtl of [null, 600_000]) {
        const sub = subject(), key = 'stepup:fail:' + sub;
        await redis.rpush(key, 'synthetic-invalid-counter');
        if (initialTtl !== null) await redis.pexpire(key, initialTtl);
        const value = await redis.lrange(key, 0, -1);
        await assert.rejects(stepup.reserveStepupAttempt(sub, 'password'), /invalid_stepup_counter/);
        const ttl = await redis.pttl(key), deadline = await redis.call('PEXPIRETIME', key);
        assert.ok(ttl > 0 && ttl <= 120_000, 'a malformed key cannot outlive the existing 120-second policy');
        assert.equal(await redis.type(key), 'list'); assert.deepEqual(await redis.lrange(key, 0, -1), value);
        await assert.rejects(stepup.reserveStepupAttempt(sub, 'passkey'), /invalid_stepup_counter/);
        assert.equal(await redis.call('PEXPIRETIME', key), deadline);
        // Shorten only this owned fixture's deadline to observe actual Redis
        // expiry without waiting two minutes; a denial must not lengthen it.
        await redis.pexpire(key, 20); const shortDeadline = await redis.call('PEXPIRETIME', key);
        await assert.rejects(stepup.reserveStepupAttempt(sub, 'password'), /invalid_stepup_counter/);
        assert.equal(await redis.call('PEXPIRETIME', key), shortDeadline);
        await new Promise(resolve => setTimeout(resolve, 60)); assert.equal(await redis.exists(key), 0);
        assert.equal((await stepup.reserveStepupAttempt(sub, 'password')).ok, true);
        assert.equal(await redis.hget(key, 'count'), '1'); assert.equal(await redis.hget(key, 'rank'), '1');
      }
    });

    await t.test('an overlong hash deadline is capped once without dropping attempts, assurance or receipts', async () => {
      const sub = subject(), key = 'stepup:fail:' + sub;
      const original = await stepup.reserveStepupAttempt(sub, 'totp');
      for (let i = 0; i < 4; i++) assert.equal((await stepup.reserveStepupAttempt(sub, 'password')).ok, true);
      const before = await redis.hgetall(key); assert.equal(before.count, '5'); assert.equal(before.rank, '3');
      await redis.pexpire(key, 600_000);
      const denied = await stepup.reserveStepupAttempt(sub, 'passkey');
      assert.equal(denied.ok, false); assert.ok(denied.retryAfter > 0 && denied.retryAfter <= 120);
      assert.ok((await redis.pttl(key)) <= 120_000); assert.deepEqual(await redis.hgetall(key), before);
      const deadline = await redis.call('PEXPIRETIME', key);
      for (const method of ['password', 'totp', 'passkey']) {
        assert.equal((await stepup.reserveStepupAttempt(sub, method)).ok, false);
        assert.equal(await redis.call('PEXPIRETIME', key), deadline); assert.deepEqual(await redis.hgetall(key), before);
      }
      await redis.pexpire(key, 20); const shortDeadline = await redis.call('PEXPIRETIME', key);
      assert.equal((await stepup.reserveStepupAttempt(sub, 'password')).ok, false);
      assert.equal(await redis.call('PEXPIRETIME', key), shortDeadline);
      await new Promise(resolve => setTimeout(resolve, 60)); assert.equal(await redis.exists(key), 0);
      const fresh = await stepup.reserveStepupAttempt(sub, 'password'); assert.equal(fresh.ok, true);
      assert.notEqual(fresh.window, original.window);
      assert.equal(await stepup.clearStepupAttempts(sub, original, 'passkey'), false);
      assert.equal(await redis.hget(key, 'count'), '1'); assert.equal(await redis.hget(key, 'rank'), '1');
    });

    await t.test('proof admission caps comparisons before they run and all failures burn once', async () => {
      const fixture = await seed();
      const attempts = await Promise.all(Array.from({ length: 20 }, () => proofs.reserveProofAttempt(fixture.options)));
      const admitted = attempts.filter(x => x.ok); assert.equal(admitted.length, 5);
      assert.ok(attempts.filter(x => !x.ok).every(x => x.reason === 'pending'));
      const finished = await Promise.all(admitted.map(x => proofs.failProofAttempt(x.claim)));
      assert.equal(finished.filter(x => x.state === 'exhausted').length, 1);
      assert.equal(await redis.exists(fixture.key), 0);
      await transactions.updateTxn(fixture.id, fixture.record);
      assert.equal(await redis.exists(fixture.key), 0);
    });

    await t.test('the correct fifth claim survives earlier failures and the winner cannot be overwritten', async () => {
      const fixture = await seed(), expiry = await redis.call('PEXPIRETIME', fixture.key);
      const attempts = await Promise.all(Array.from({ length: 5 }, () => proofs.reserveProofAttempt(fixture.options)));
      assert.ok(attempts.every(x => x.ok));
      await Promise.all(attempts.slice(0, 4).map(x => proofs.failProofAttempt(x.claim)));
      assert.equal(await redis.exists(fixture.key), 1);
      const won = await proofs.claimProofAttemptSuccess(attempts[4].claim); assert.equal(won.ok, true);
      const loser = await proofs.claimProofAttemptSuccess(attempts[0].claim);
      assert.equal(loser.ok, false); assert.equal(loser.reason, 'completed');
      assert.equal((await proofs.failProofAttempt(attempts[0].claim)).state, 'ended');
      assert.equal(await transactions.updateTxn(fixture.id, fixture.record), false);
      won.record.kmsi = { sub: fixture.options.binding.sub, sid: crypto.randomUUID(), amr: ['pwd', 'otp'] };
      assert.equal(await transactions.updateTxn(fixture.id, won.record), true);
      assert.equal(await transactions.updateTxn(fixture.id, attempts[0].record), false);
      const final = await transactions.getTxn(fixture.id); assert.equal(final.mfa.attempts, 5); assert.ok(final.kmsi);
      assert.equal(await redis.call('PEXPIRETIME', fixture.key), expiry);
    });

    await t.test('two valid in-flight claims have exactly one winner; stale render retains reservations', async () => {
      const fixture = await seed();
      const [a, b] = await Promise.all([proofs.reserveProofAttempt(fixture.options), proofs.reserveProofAttempt(fixture.options)]);
      assert.equal(await transactions.updateTxn(fixture.id, fixture.record), true);
      const merged = await transactions.getTxn(fixture.id); assert.equal(merged.mfa.attempts, 2);
      assert.equal(Object.keys(merged.mfa._attemptState.pending).length, 2);
      const winners = await Promise.all([proofs.claimProofAttemptSuccess(a.claim), proofs.claimProofAttemptSuccess(b.claim)]);
      assert.equal(winners.filter(x => x.ok).length, 1);
    });

    await t.test('late old reset failure/cleanup never removes the new reset owner pointer', async () => {
      const fixture = await seed('root', 4), pointer = 'fixture:pointer:' + crypto.randomUUID();
      const challenge = 'fixture:challenge:' + crypto.randomUUID(), replacement = 'fixture:new:' + crypto.randomUUID();
      for (const key of [pointer, challenge, replacement]) owned.add(key);
      fixture.options.cleanup = { pointerKey: pointer, pointerValue: 'old-hash', challengeKey: challenge };
      await redis.set(pointer, 'old-hash', 'EX', 10); await redis.set(challenge, 'synthetic', 'EX', 10);
      const attempt = await proofs.reserveProofAttempt(fixture.options);
      await redis.set(pointer, 'new-hash', 'EX', 10); await redis.set(replacement, 'new-proof', 'EX', 10);
      assert.equal((await proofs.failProofAttempt(attempt.claim)).state, 'exhausted');
      assert.equal(await redis.get(pointer), 'new-hash'); assert.equal(await redis.get(replacement), 'new-proof');
      assert.equal(await redis.exists(challenge), 0);
      await proofs.consumeProofRecord(fixture.options);
      assert.equal(await redis.get(pointer), 'new-hash');
    });

    await t.test('expired, consumed or non-expiring proofs cannot finish or be recreated', async () => {
      for (const mode of ['expired', 'consumed', 'no-expiry']) {
        const fixture = await seed(), attempt = await proofs.reserveProofAttempt(fixture.options);
        if (mode === 'expired') { await redis.pexpire(fixture.key, 20); await new Promise(r => setTimeout(r, 60)); }
        if (mode === 'consumed') await redis.del(fixture.key);
        if (mode === 'no-expiry') await redis.persist(fixture.key);
        const late = await proofs.claimProofAttemptSuccess(attempt.claim);
        assert.equal(late.ok, false); assert.equal(late.reason, 'missing');
        assert.equal((await proofs.failProofAttempt(attempt.claim)).state, 'ended');
        assert.equal((await proofs.reserveProofAttempt(fixture.options)).ok, false);
        assert.equal(await transactions.getTxn(fixture.id), null);
        if (mode !== 'no-expiry') assert.equal(await redis.exists(fixture.key), 0);
      }
    });

    await t.test('different proof bindings and malformed counters do not reserve or consume a live proof', async () => {
      const fixture = await seed(), original = await redis.get(fixture.key);
      for (const binding of [
        { ...fixture.options.binding, sub: crypto.randomUUID() },
        { ...fixture.options.binding, loginFlowGeneration: '11' },
        { ...fixture.options.binding, csrf: 'wrong-csrf' },
      ]) {
        const options = { ...fixture.options, binding };
        assert.equal((await proofs.reserveProofAttempt(options)).ok, false);
        assert.equal(await proofs.consumeProofRecord(options), false);
        assert.equal(await redis.get(fixture.key), original);
      }
      const malformed = JSON.parse(original!); malformed.mfa.attempts = '4';
      await redis.set(fixture.key, JSON.stringify(malformed), 'KEEPTTL');
      assert.equal((await proofs.reserveProofAttempt(fixture.options)).ok, false);
      assert.equal(JSON.parse((await redis.get(fixture.key))!).mfa.attempts, '4');
    });

    await t.test('actual step-up handler retains strong failures after a correct password and sends Retry-After', async () => {
      const sub = subject(), sid = crypto.randomUUID(), handlers = new Map<string, Function[]>(), stamps: string[] = [];
      let stampAllowed = true;
      const context = await isolated('oidc/currentSession.ts', {});
      const noop = (_req: any, _res: any, next: Function) => next();
      const imports: Record<string, any> = {
        '../oidc/currentSession.js': context,
        express: { Router: () => ({ get() {}, post: (path: string, ...fns: Function[]) => handlers.set(path, fns) }) },
        argon2: { verify: async () => true }, '../redis.js': { redis },
        '../db.js': { pool: { query: async (sql: string) => ({ rows: sql.includes('password_hash')
          ? [{ password_hash: 'synthetic-hash' }] : [{ user_sub: sub }] }) } },
        '../resourceAuth.js': { requireScope: () => noop },
        '../oidc/sessions.js': { getStepupValidityMinutes: async () => 30, stampStepup: async (_sid: string, method: string) => { stamps.push(method); return stampAllowed; } },
        '../oidc/stepupPolicy.js': { acceptedStepupMethods: async () => ({ accepted: ['totp'] }) },
        '../settings.js': { getSetting: async () => null }, '../mfa.js': { verifyLoginTotp: async () => false },
        '../webauthn.js': { countPasskeys: async () => 0, loginAuthOptions: async () => ({}), verifyLoginAssertion: async () => ({ ok: false }) },
        '../emailOtp.js': { issueEmailOtp() { throw Error('not used'); }, verifyEmailOtp() { throw Error('not used'); }, maskEmail: () => '', otpValidityMinutes: 5, EmailOtpUnavailableError: class extends Error {} },
        '../oidc/loginFlow.js': { LoginFlowInvalidatedError: class extends Error {} },
        '../stepupAttempts.js': stepup, '../email.js': { sendEmail() { throw Error('not used'); } }, '../emailTemplates.js': { renderOtpEmail() {} },
      };
      await isolated('routes/stepup.ts', imports);
      const call = async (method: string) => {
        const res: any = { statusCode: 200, headers: {}, body: null, setHeader(k: string, v: string) { this.headers[k] = v; },
          status(n: number) { this.statusCode = n; return this; }, json(v: unknown) { this.body = v; return this; }, end() { return this; } };
        const req = { body: { sid, method, code: 'synthetic', password: 'synthetic' }, auth: { sid, sub } };
        const chain = handlers.get('/account/stepup/verify')!;
        const run = async (i: number): Promise<void> => { if (i >= chain.length) return; let downstream: Promise<void> | undefined;
          await chain[i](req, res, () => { downstream = run(i + 1); }); if (downstream) await downstream; };
        await run(0); return res;
      };
      for (let i = 0; i < 4; i++) assert.equal((await call('totp')).statusCode, 403);
      assert.equal((await call('password')).statusCode, 204);
      assert.equal(stamps.join(','), 'password');
      const denied = await call('totp'); assert.equal(denied.statusCode, 429);
      assert.equal(denied.headers['Retry-After'], String(denied.body.retry_after));
      assert.ok(denied.body.retry_after > 0 && denied.body.retry_after <= 120);
      assert.equal(await redis.hget('stepup:fail:' + sub, 'count'), '5');
      await redis.del('stepup:fail:' + sub); stampAllowed = false;
      assert.equal((await call('password')).statusCode, 401);
      assert.equal(await redis.hget('stepup:fail:' + sub, 'count'), '1', 'a rejected final stamp must not clear the budget');
    });

    await t.test('actual login challenge route admits only five verifier calls in a concurrent burst', async () => {
      const handlers = new Map<string, Function>(), sub = crypto.randomUUID();
      const id = await transactions.createTxn({ clientId: 'fixture-rp', redirectUri: 'https://rp.example.test/callback', scope: 'openid',
        mfa: { sub, methods: ['totp'], attempts: 0, userLabel: 'Synthetic' } });
      owned.add('txn:' + id); const txn = await transactions.getTxn(id);
      let compared = 0, effects = 0, release!: () => void, five!: () => void;
      const blocked = new Promise<void>(r => { release = r; }), firstFive = new Promise<void>(r => { five = r; });
      const imports: Record<string, any> = {
        '../oidc/scopes.js': { scopesAllowed: () => true },
        express: { Router: () => ({ get() {}, post: (path: string, fn: Function) => handlers.set(path, fn) }) },
        'node:crypto': crypto, '../db.js': { pool: { query: async () => ({ rows: [{ avatar: null }] }) } },
        '../oidc/transactions.js': transactions, '../proofAttempts.js': proofs,
        '../oidc/codes.js': { createCode: async () => { effects++; return 'synthetic'; } },
        '../oidc/sessions.js': { createSession: async () => { effects++; return { sid: crypto.randomUUID() }; },
          loadSession: async () => null, stampStepup: async () => { effects++; }, persistSession: async () => true,
          methodFromAmr: () => 'totp', clientGeo: () => ({}) },
        '../oidc/identities.js': { findByUsernameOrEmail: async () => null, verifyPassword: async () => false },
        '../mfa.js': { countAuthenticators: async () => 1, verifyLoginTotp: async () => { compared++; if (compared === 5) five(); await blocked; return false; } },
        '../webauthn.js': { countPasskeys: async () => 0, loginAuthOptions: async () => ({}), verifyLoginAssertion: async () => ({ ok: false }) },
        '../emailOtp.js': { issueEmailOtp() { throw Error('not used'); }, verifyEmailOtp() { throw Error('not used'); }, maskEmail: () => '', otpValidityMinutes: 5, EmailOtpUnavailableError: class extends Error {} },
        '../email.js': { sendEmail() { throw Error('not used'); } }, '../emailTemplates.js': { renderOtpEmail() {} },
        '../views.js': Object.fromEntries(['renderLoginPage', 'renderPasskeyLoginPage', 'renderChallengePage', 'renderKmsiPage', 'renderErrorPage', 'renderLoginInterruptedPage', 'renderStepupEnrollPage'].map(name => [name, () => name])),
        '../challengePage.js': { CHALLENGE_HTML: '' }, '../config.js': { config: { accountPortalUrl: 'https://account.example.test' } },
        '../settings.js': { getSetting: async (_name: string, fallback?: string) => fallback ?? 'Synthetic' },
        '../rbac/appRoles.js': { appAccessAllowed: async () => true },
        '../oidc/loginFlow.js': { assertLoginFlow: async () => {}, LoginFlowInvalidatedError: class extends Error {} },
      };
      await isolated('routes/authorize.ts', imports);
      const call = async () => {
        const res: any = { statusCode: 200, status(n: number) { this.statusCode = n; return this; },
          send() { return this; }, type() { return this; }, setHeader() {}, redirect() { this.statusCode = 302; } };
        await handlers.get('/login/challenge')!({ method: 'POST', headers: {}, body: { txn: id, csrf: txn.csrf, method: 'totp', code: 'synthetic' } }, res);
        return res;
      };
      const requests = Array.from({ length: 20 }, call);
      await firstFive; assert.equal(compared, 5); release();
      const responses = await Promise.all(requests);
      assert.equal(compared, 5); assert.equal(effects, 0);
      assert.equal(responses.filter(x => x.statusCode === 403).length, 1);
      assert.equal(await redis.exists('txn:' + id), 0);
    });
  } finally {
    if (owned.size) await redis.del(...owned).catch(() => {});
    await redis.quit().catch(() => redis.disconnect());
  }
});
