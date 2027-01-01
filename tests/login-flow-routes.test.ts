import assert from 'node:assert/strict';
import test from 'node:test';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';
import crypto from 'node:crypto';
import ts from 'typescript';

const SUB = '11111111-1111-4111-8111-111111111111';
const SID = '22222222-2222-4222-8222-222222222222';
function isolated(relative: string, imports: Record<string, unknown>) {
  const source = readFileSync(new URL('../src/' + relative, import.meta.url), 'utf8');
  const js = ts.transpileModule(source, { compilerOptions: { module: ts.ModuleKind.CommonJS,
    target: ts.ScriptTarget.ES2022, esModuleInterop: true } }).outputText;
  const exports: Record<string, any> = {};
  vm.runInNewContext(js, { exports, console, URL, Buffer, performance, require(name: string) {
    assert.ok(Object.hasOwn(imports, name), 'unexpected import ' + name); return imports[name];
  } }, { filename: relative, timeout: 2000 });
  return exports;
}
function response() {
  return { statusCode: 200, body: '', location: '', headers: {} as Record<string, string>, cookies: [] as unknown[],
    status(code: number) { this.statusCode = code; return this; },
    send(body: string) { this.body = body; return this; },
    type(type: string) { this.headers['Content-Type'] = type; return this; },
    setHeader(k: string, v: string) { this.headers[k] = v; },
    cookie(...args: unknown[]) { this.cookies.push(args); },
    redirect(location: string) { this.location = location; this.statusCode = 302; return this; } };
}
function fixture(options: any = {}) {
  const events: any[] = [], handlers = new Map<string, Function>();
  class EmailOtpUnavailableError extends Error {}
  class EmailOtpRecipientUnavailableError extends Error {}
  let cutoff = String(options.cutoff ?? '0'), status = options.status ?? 'active', dbFailure = false;
  let browserSession: any = { sid: SID, userSub: SUB }, consumed = false;
  let claimPending = false, claimWinner = false, reservations = 0;
  const pool = { query: async (sql: string) => {
    if (dbFailure) throw new Error('synthetic_database_unavailable');
    if (sql.includes('login_generation::text')) return { rows: [{ status, deleted_at: null, login_generation: cutoff }] };
    if (sql.includes('SELECT status, display_name, username')) return { rows: [{ status, display_name: 'Sample', username: 'sample' }] };
    if (sql.includes('SELECT avatar')) return { rows: [{ avatar: null }] };
    if (sql.includes('SELECT email')) return { rows: [{ email: 'sample@example.test' }] };
    throw new Error('unexpected query ' + sql);
  } };
  const flow = isolated('oidc/loginFlow.ts', { '../db.js': { pool } });
  const identity = { sub: SUB, status, username: 'sample', display_name: 'Sample', email: 'sample@example.test', mfa_enabled: !!options.mfa };
  const txn: any = { loginFlowGeneration: String(options.generation ?? '10'), clientId: 'sample-rp',
    redirectUri: 'https://rp.example.test/callback', codeChallenge: 'synthetic-challenge', codeChallengeMethod: 'S256',
    scope: 'openid', csrf: 'synthetic-csrf', passkey: 'synthetic-passkey-challenge' };
  if (options.challenge) txn.mfa = { sub: SUB, userLabel: 'sample', methods: ['totp', 'passkey', 'email'], attempts: 0,
    passkeyChallenge: 'synthetic-mfa-challenge', ...options.challenge };
  if (options.kmsi) txn.kmsi = { sid: SID, sub: SUB, userLabel: 'Sample', amr: ['pwd'], acr: 'urn:dreamsso:1fa', authTime: 1 };
  const render = (name: string) => (...args: any[]) => { events.push(['render', name]); return name + ':' + JSON.stringify(args.at(-1)); };
  const imports: Record<string, unknown> = {
    '../oidc/scopes.js': { scopesAllowed: () => true },
    express: { Router: () => ({ get: (p: string, h: Function) => handlers.set('GET ' + p, h), post: (p: string, h: Function) => handlers.set('POST ' + p, h) }) },
    'node:crypto': crypto, '../db.js': { pool },
    '../oidc/transactions.js': { createTxn: async () => 'created', getTxn: async () => consumed ? null : txn,
      consumeTxn: async (id: string) => { consumed = true; events.push(['consume', id]); },
      updateTxn: async (_id: string, value: any) => { events.push(['update', value.loginFlowGeneration]); } },
    // The real atomic Redis transitions are covered by auth-attempts.redis.test.
    // These adapters keep this suite focused on the route's lifecycle gates.
    '../proofAttempts.js': {
      reserveProofAttempt: async () => {
        if (claimWinner) return { ok: false, reason: 'completed' };
        events.push(['reserveProof']); reservations++; claimPending = true;
        return { ok: true, claim: { id: 'synthetic-claim' }, record: txn };
      },
      failProofAttempt: async () => {
        events.push(['failProof']);
        if (options.cleanupError) throw options.cleanupError;
        if (claimWinner || !claimPending) return { state: 'ended' };
        claimPending = false; return { state: 'retry', remaining: 4, record: txn };
      },
      claimProofAttemptSuccess: async () => {
        events.push(['claimProof']);
        if (options.claimWait) await options.claimWait;
        if (!claimPending) return { ok: false, reason: 'missing' };
        claimWinner = true; claimPending = false;
        if (options.claimReplyError) throw options.claimReplyError;
        return { ok: true, record: txn };
      },
    },
    '../oidc/codes.js': { createCode: async () => { events.push(['code']); return 'synthetic-code'; } },
    '../oidc/sessions.js': {
      createSession: async (res: ReturnType<typeof response>, s: any) => {
        events.push(['create', s.loginFlowGeneration]);
        options.beforeCreate?.(control);
        await flow.assertLoginFlow(pool, s.userSub, s.loginFlowGeneration);
        res.cookie('synthetic-session', 'not-a-real-token'); return { sid: SID };
      },
      loadSession: async () => { events.push(['loadSession']); return browserSession; },
      stampStepup: async () => {
        if (options.stampResult === false) { events.push(['stampRejected']); return false; }
        events.push(['stamp']); return true;
      },
      persistSession: async () => { events.push(['persist']); return options.persistResult !== false; },
      methodFromAmr: () => 'totp', clientGeo: () => ({}),
    },
    '../oidc/identities.js': {
      findByUsernameOrEmail: async () => options.missingIdentity ? null : { ...identity, status },
      verifyPassword: async () => { events.push(['password']); options.afterPassword?.(control); return options.passwordValid !== false; },
    },
    '../mfa.js': { countAuthenticators: async () => 1, verifyLoginTotp: async () => { events.push(['totp']); if (options.totpError) throw options.totpError; options.afterTotp?.(control); return options.totpValid !== false; } },
    '../webauthn.js': { countPasskeys: async () => 0,
      currentPasskeyDetails: async (sub: string) => {
        assert.equal(sub,SUB);
        if (options.detailsUnavailable) throw Error('unavailable');
        return options.passkeyUpdate ?? null;
      },
      loginAuthOptions: async () => { events.push(['options']); return { challenge: 'synthetic-new-challenge' }; },
      verifyLoginAssertion: async () => { events.push(['passkey']); if (options.passkeyError) throw options.passkeyError; options.afterPasskey?.(control); return { ok: true, sub: SUB }; } },
    '../emailOtp.js': { EmailOtpUnavailableError, EmailOtpRecipientUnavailableError, issueEmailOtp: async (_sub: string, _purpose: string, context: unknown) => {
      events.push(['issueEmail', context]);
      if (options.emailIssueDenied) throw new flow.LoginFlowInvalidatedError(options.emailIssueDenied);
      if (options.emailIssueUnavailable) throw new EmailOtpUnavailableError();
      return { ok: true, code: 'synthetic', recipient: 'sample@example.test', nextBackoff: 60, nextAllowedAt: Date.now() + 60_000, remaining: 19, canRetry: true };
    },
      verifyEmailOtp: async (_sub: string, _purpose: string, _code: string, context: unknown) => {
        events.push(['email', context]); options.afterEmail?.(control);
        return options.emailValid === false ? { valid: false, mustResend: true } : { valid: true };
      },
      maskEmail: () => 's***@example.test', otpValidityMinutes: 5 },
    '../email.js': { sendEmail: async () => { events.push(['sendEmail']); return { ok: true }; } },
    '../emailTemplates.js': { renderOtpEmail: () => ({ subject: 'Synthetic', text: 'Synthetic' }) },
    '../views.js': { renderLoginPage: render('login'), renderPasskeyLoginPage: render('passkey'), renderChallengePage: render('challenge'),
      renderKmsiPage: render('kmsi'), renderErrorPage: render('error'), renderLoginInterruptedPage: render('interrupted'),
      renderStepupEnrollPage: render('enroll'), AUTH_BG_SVG: '', FAVICON_SVG: '' },
    '../challengePage.js': { CHALLENGE_HTML: '' },
    '../config.js': { config: { accountPortalUrl: 'https://account.example.test' } },
    '../settings.js': { getSetting: async (_name: string, fallback?: string) => fallback ?? null },
    '../rbac/appRoles.js': { appAccessAllowed: async () => true }, '../oidc/loginFlow.js': flow,
  };
  const control = { txn, events, handlers, flow,
    claimState: () => ({ pending: claimPending, winner: claimWinner, reservations }),
    invalidate() { cutoff = '20'; status = 'disabled'; }, restore() { cutoff = '30'; status = 'active'; },
    session(value: any) { browserSession = value; }, outage() { dbFailure = true; },
    async request(path = '/login', body: any = {}, method = 'POST') {
      const handler = handlers.get(method + ' ' + path); assert.ok(handler, method + ' ' + path);
      const req = { method, body: { txn: 'synthetic-txn', csrf: txn.csrf, username: 'sample', password: 'synthetic', ...body },
        query: { txn: 'synthetic-txn' }, headers: { host: 'sso.example.test' }, ip: '127.0.0.1' };
      const res = response(); await handler(req, res); return res;
    } };
  isolated('routes/authorize.ts', imports);
  return control;
}

function denied(res: ReturnType<typeof response>, f: ReturnType<typeof fixture>, reason = 'login_invalidated', consumed = true) {
  assert.equal(res.statusCode, 403); assert.match(res.body, /^interrupted:/); assert.ok(res.body.includes(reason));
  assert.equal(res.cookies.length, 0); assert.equal(res.location, ''); assert.equal(f.events.some(e => e[0] === 'consume'), consumed);
  assert.ok(!f.events.some(e => ['stamp', 'code', 'persist'].includes(e[0])));
}

test('transaction marker is server-issued once, retained through updates, and legacy payloads fail closed', async () => {
  const values = new Map<string, string>(); let allocated = 0;
  const helpers = isolated('oidc/loginFlow.ts', { '../db.js': { pool: {} } });
  const tx = isolated('oidc/transactions.ts', {
    'node:crypto': crypto, '../redis.js': { redis: {
      set: async (key: string, value: string) => { values.set(key, value); }, get: async (key: string) => values.get(key), del: async (key: string) => values.delete(key),
      pttl: async (key: string) => values.has(key) ? 600000 : -2,
      eval: async (_script: string, _keys: number, key: string, value: string) => {
        if (!values.has(key)) return 0; values.set(key, value); return 1;
      },
    } }, './loginFlow.js': { ...helpers, startLoginFlow: async () => String(++allocated) },
  });
  const id = await tx.createTxn({ clientId: 'sample', loginFlowGeneration: '9999' });
  const stored = await tx.getTxn(id); assert.equal(stored.loginFlowGeneration, '1');
  stored.mfa = { sub: SUB }; await tx.updateTxn(id, stored); assert.equal(allocated, 1);
  assert.equal((await tx.getTxn(id)).loginFlowGeneration, '1');
  for (const generation of [undefined, 1, '0', '01', '-1', '9223372036854775808']) {
    values.set('txn:' + id, JSON.stringify({ loginFlowGeneration: generation })); assert.equal(await tx.getTxn(id), null);
  }
  values.set('txn:' + id, '{broken'); assert.equal(await tx.getTxn(id), null);
});

test('fresh password completion passes the unchanged flow marker to final session creation', async () => {
  const f = fixture(); const res = await f.request(); assert.equal(res.statusCode, 200); assert.match(res.body, /^kmsi:/);
  assert.equal(res.cookies.length, 1); assert.deepEqual(f.events.find(e => e[0] === 'create'), ['create', '10']);
});

for (const options of [{ status: 'disabled', passwordValid: false }, { passwordValid: false }, { missingIdentity: true }]) {
  test('anonymous unavailable/wrong credentials retain enumeration-safe login response ' + JSON.stringify(options), async () => {
    const f = fixture(options); const res = await f.request();
    assert.equal(res.statusCode, 401); assert.ok(res.body.includes('Invalid username or password.'));
    assert.equal(res.cookies.length, 0); assert.ok(!f.events.some(e => e[0] === 'create'));
  });
}

test('an old anonymous password page is rejected after disable and restore even with fresh valid credentials', async () => {
  const f = fixture(); f.invalidate(); f.restore(); const res = await f.request(); denied(res, f);
  assert.ok(f.events.some(e => e[0] === 'password')); assert.ok(!f.events.some(e => e[0] === 'create'));
});

test('suspension during password verification rejects completion without setting a cookie', async () => {
  const f = fixture({ afterPassword: (c: any) => c.invalidate() }); denied(await f.request(), f, 'account_unavailable');
});

test('disable/restore immediately before final INSERT cannot retag the old successful proof', async () => {
  const f = fixture({ beforeCreate: (c: any) => { c.invalidate(); c.restore(); } }); denied(await f.request(), f);
  assert.deepEqual(f.events.find(e => e[0] === 'create'), ['create', '10']);
});

for (const [method, path] of [['GET', '/login'], ['POST', '/login/challenge'], ['POST', '/login/challenge/send-email']]) {
  test('old MFA flow stops before render/proof/send at ' + method + ' ' + path, async () => {
    const f = fixture({ challenge: {} }); f.invalidate(); f.restore();
    denied(await f.request(path, { method: 'totp' }, method), f);
    assert.ok(!f.events.some(e => ['options', 'totp', 'issueEmail', 'sendEmail'].includes(e[0])));
  });
}

for (const proof of ['Totp', 'Email']) test('suspension/restore during ' + proof + ' verification rejects the old MFA proof', async () => {
  const f = fixture({ challenge: {}, ['after' + proof]: (c: any) => { c.invalidate(); c.restore(); } });
  denied(await f.request('/login/challenge', { method: proof.toLowerCase(), code: 'synthetic' }), f);
});

test('discoverable passkey lookup after restoration does not make an old anonymous challenge current', async () => {
  const f = fixture(); f.invalidate(); f.restore();
  denied(await f.request('/login/passkey', { credential: '{}' }), f); assert.ok(f.events.some(e => e[0] === 'passkey'));
});

test('suspension/restore while a passkey signature is being verified rejects its original marker', async () => {
  const f = fixture({ afterPasskey: (c: any) => { c.invalidate(); c.restore(); } });
  denied(await f.request('/login/passkey', { credential: '{}' }), f);
});

for (const challenge of [{ stepupSid: SID }, { stepupReturn: { sid: SID } }]) {
  test('existing-session challenge cannot complete for a removed or different browser SID ' + JSON.stringify(challenge), async () => {
    const f = fixture({ generation: '40', cutoff: '30', challenge }); f.session(null);
    denied(await f.request('/login/challenge', { method: 'totp' }), f, 'login_invalidated', false);
    assert.ok(!f.events.some(e => e[0] === 'totp'));
  });
}

test('KMSI cannot persist or issue a code after old flow invalidation', async () => {
  const f = fixture({ kmsi: true }); f.invalidate(); f.restore(); denied(await f.request('/login/stay', { choice: 'yes' }), f);
});

test('KMSI requires the original live browser SID even when its marker is newer than cutoff', async () => {
  const f = fixture({ generation: '40', cutoff: '30', kmsi: true }); f.session({ sid: 'different-sid', userSub: SUB });
  denied(await f.request('/login/stay', { choice: 'no' }), f, 'login_invalidated', false);
});

test('fresh login after restoration succeeds, including ordinary MFA', async () => {
  const f = fixture({ generation: '40', cutoff: '30', challenge: {} });
  const res = await f.request('/login/challenge', { method: 'totp' });
  assert.equal(res.statusCode, 200); assert.equal(res.cookies.length, 1); assert.deepEqual(f.events.find(e => e[0] === 'create'), ['create', '40']);
});

test('storage failures are not mislabeled as account suspension or successful authentication', async () => {
  const f = fixture({ challenge: {} }); f.outage(); await assert.rejects(f.request('/login/challenge', { method: 'totp' }), /synthetic_database_unavailable/);
  assert.ok(!f.events.some(e => ['create', 'code', 'stamp'].includes(e[0])));
});

test('password-to-MFA transition retains its pre-proof marker without creating a session', async () => {
  const f = fixture({ mfa: true }); const res = await f.request();
  assert.equal(res.statusCode, 200); assert.match(res.body, /^challenge:/);
  assert.equal(f.txn.loginFlowGeneration, '10'); assert.equal(f.txn.mfa.sub, SUB);
  assert.ok(f.events.some(e => e[0] === 'update' && e[1] === '10'));
  assert.ok(!f.events.some(e => e[0] === 'create')); assert.equal(res.cookies.length, 0);
});

test('a session removed before KMSI persistence completes cannot fall through to a code or redirect', async () => {
  const f = fixture({ kmsi: true, persistResult: false }); const res = await f.request('/login/stay', { choice: 'yes' });
  assert.equal(res.statusCode, 403); assert.ok(res.body.includes('login_invalidated')); assert.equal(res.location, '');
  assert.ok(f.events.some(e => e[0] === 'persist')); assert.ok(!f.events.some(e => e[0] === 'code'));
  assert.equal(res.cookies.length, 0);
});

for (const [name, challenge] of [['admin', { stepupSid: SID }], ['RP', { stepupReturn: { sid: SID } }]] as const) {
  test('fresh live browser-bound ' + name + ' step-up remains compatible without a new master session', async () => {
    const f = fixture({ generation: '40', cutoff: '30', challenge });
    const res = await f.request('/login/challenge', { method: 'totp' });
    assert.equal(res.statusCode, 302); assert.ok(res.location); assert.equal(res.cookies.length, 0);
    assert.ok(!f.events.some(e => e[0] === 'create')); assert.ok(f.events.some(e => e[0] === (name === 'admin' ? 'stamp' : 'code')));
  });
}


for (const [name, options, path, body] of [
  ['KMSI', { kmsi: true }, '/login/stay', { choice: 'no' }],
  ['admin step-up', { challenge: { stepupSid: SID } }, '/login/challenge', { method: 'totp' }],
  ['RP step-up', { challenge: { stepupReturn: { sid: SID } } }, '/login/challenge', { method: 'totp' }],
] as const) test('cookie-less GET and invalid-CSRF POST leave the legitimate ' + name + ' transaction usable', async () => {
  const f = fixture({ generation: '40', cutoff: '30', ...options });
  f.session(null);
  denied(await f.request('/login', {}, 'GET'), f, 'login_invalidated', false);
  // A POST from another browser is equally non-destructive, even before CSRF.
  denied(await f.request(path, { ...body, csrf: 'wrong-csrf' }), f, 'login_invalidated', false);
  f.session({ sid: SID, userSub: SUB });
  const csrfRejected = await f.request(path, { ...body, csrf: 'wrong-csrf' });
  assert.equal(csrfRejected.statusCode, 403); assert.equal(csrfRejected.body, 'Bad request.');
  assert.ok(!f.events.some(e => ['consume', 'code', 'stamp', 'persist'].includes(e[0])));
  const completed = await f.request(path, body);
  assert.equal(completed.statusCode, 302); assert.ok(completed.location);
  assert.ok(f.events.some(e => e[0] === 'consume'));
  assert.ok(f.events.some(e => e[0] === (name === 'admin step-up' ? 'stamp' : 'code')));
});


test('login OTP issuance receives the original transaction marker rather than a fresh marker', async () => {
  const f = fixture({ generation: '40', cutoff: '30', challenge: {} });
  const res = await f.request('/login/challenge/send-email');
  assert.equal(res.statusCode, 200); assert.match(res.body, /^challenge:/);
  const issued = f.events.find(e => e[0] === 'issueEmail');
  assert.equal(issued[1].loginFlowGeneration, '40');
  assert.ok(f.events.some(e => e[0] === 'sendEmail'));
});

test('OTP issuance invalidated after the early page check shows terminal denial without delivery', async () => {
  const f = fixture({ challenge: {}, emailIssueDenied: 'login_flow_expired' });
  denied(await f.request('/login/challenge/send-email'), f);
  assert.ok(!f.events.some(e => e[0] === 'sendEmail'));
});


test('email verification receives its original login marker before atomic attempt admission', async () => {
  const f = fixture({ generation: '40', cutoff: '30', challenge: {} });
  const res = await f.request('/login/challenge', { method: 'email', code: 'synthetic' });
  assert.equal(res.statusCode, 200); assert.match(res.body, /^kmsi:/);
  const verified = f.events.find(e => e[0] === 'email');
  assert.equal(verified[1].loginFlowGeneration, '40');
  assert.deepEqual(f.events.find(e => e[0] === 'create'), ['create', '40']);
});

test('a rejected email-attempt admission cannot create a session or send another code', async () => {
  const f = fixture({ challenge: {}, emailValid: false });
  const res = await f.request('/login/challenge', { method: 'email', code: 'synthetic' });
  assert.equal(res.statusCode, 401); assert.match(res.body, /^challenge:/); assert.equal(res.cookies.length, 0);
  assert.equal(f.events.find(e => e[0] === 'email')[1].loginFlowGeneration, '10');
  assert.ok(!f.events.some(e => ['create', 'code', 'stamp', 'issueEmail', 'sendEmail'].includes(e[0])));
});


test('a status cycle during rejected email admission renders terminal restart rather than a stale resend offer', async () => {
  const f = fixture({ challenge: {}, emailValid: false, afterEmail: (c: any) => { c.invalidate(); c.restore(); } });
  denied(await f.request('/login/challenge', { method: 'email', code: 'synthetic' }), f);
  assert.ok(!f.events.some(e => e[0] === 'render' && e[1] === 'challenge'));
  assert.ok(!f.events.some(e => ['create', 'issueEmail', 'sendEmail'].includes(e[0])));
});


for (const [name, challenge] of [['admin', { stepupSid: SID }], ['RP', { stepupReturn: { sid: SID } }]] as const) {
  test(name + ' step-up rejects email send and verification even if its methods accidentally include email', async () => {
    for (const path of ['/login/challenge/send-email', '/login/challenge']) {
      const f = fixture({ challenge });
      const res = await f.request(path, { method: 'email', code: 'synthetic' });
      assert.equal(res.statusCode, 403); assert.equal(res.body, 'Bad request.'); assert.equal(res.cookies.length, 0);
      assert.ok(!f.events.some(e => ['email', 'issueEmail', 'sendEmail', 'create', 'stamp', 'code'].includes(e[0])));
    }
  });
}


test('a correct password on a disabled account shows account refusal before MFA, mail or session creation', async () => {
  const f = fixture({ status: 'disabled', mfa: true });
  denied(await f.request(), f, 'account_unavailable');
  assert.ok(f.events.some(e => e[0] === 'password'));
  assert.ok(!f.events.some(e => ['create', 'options', 'totp', 'email', 'issueEmail', 'sendEmail'].includes(e[0])));
  assert.ok(!f.events.some(e => e[0] === 'render' && ['challenge', 'kmsi'].includes(e[1])));
});


test('a raced email code returns a retryable challenge without consuming or retagging the login flow', async () => {
  const options = { challenge: {}, emailIssueUnavailable: true }, f = fixture(options);
  const res = await f.request('/login/challenge/send-email');
  assert.equal(res.statusCode, 401); assert.match(res.body, /^challenge:/); assert.ok(res.body.includes('try again'));
  assert.equal(f.txn.loginFlowGeneration, '10');
  assert.ok(!f.events.some(e => ['consume', 'sendEmail', 'create', 'code'].includes(e[0])));
  options.emailIssueUnavailable = false;
  const retry = await f.request('/login/challenge/send-email');
  assert.equal(retry.statusCode, 200);
  assert.equal(f.events.filter(e => e[0] === 'sendEmail').length, 1);
  assert.ok(f.events.filter(e => e[0] === 'issueEmail').every(e => e[1].loginFlowGeneration === '10'));
});

test('a session lost at the final admin step-up stamp cannot report success', async () => {
  const f = fixture({ challenge: { stepupSid: SID }, stampResult: false });
  denied(await f.request('/login/challenge', { method: 'totp', code: 'synthetic' }), f);
  assert.ok(f.events.some(e => e[0] === 'stampRejected'));
});


for (const method of ['totp', 'passkey']) test('a thrown ' + method + ' verifier retires its pending claim without refund or authentication', async () => {
  const original = new Error('synthetic_verifier_unavailable');
  const f = fixture({ challenge: {}, [method + 'Error']: original });
  await assert.rejects(f.request('/login/challenge', { method, credential: '{}' }), error => error === original);
  assert.equal(f.claimState().pending, false); assert.equal(f.claimState().reservations, 1);
  assert.equal(f.events.filter(e => e[0] === 'failProof').length, 1);
  assert.ok(!f.events.some(e => ['create', 'code', 'stamp', 'claimProof'].includes(e[0])));
});

test('cleanup failure does not replace the original verifier error', async () => {
  const original = new Error('synthetic_verifier_unavailable');
  const f = fixture({ challenge: {}, totpError: original, cleanupError: new Error('synthetic_cleanup_failure') });
  await assert.rejects(f.request('/login/challenge', { method: 'totp' }), error => error === original);
  assert.equal(f.events.filter(e => e[0] === 'failProof').length, 1);
  assert.equal(f.claimState().reservations, 1);
  assert.ok(!f.events.some(e => ['create', 'code', 'stamp'].includes(e[0])));
});

test('a late non-consuming SID mismatch retires the admitted claim while preserving the transaction', async () => {
  const f = fixture({ challenge: { stepupSid: SID }, afterTotp: (c: any) => c.session(null) });
  denied(await f.request('/login/challenge', { method: 'totp' }), f, 'login_invalidated', false);
  assert.equal(f.claimState().pending, false); assert.equal(f.claimState().reservations, 1);
  assert.equal(f.events.filter(e => e[0] === 'failProof').length, 1);
  assert.ok(!f.events.some(e => ['create', 'code', 'stamp', 'claimProof'].includes(e[0])));
});

test('finally awaits a delayed success claim instead of prematurely failing it', async () => {
  let release!: () => void;
  const wait = new Promise<void>(resolve => { release = resolve; });
  const f = fixture({ challenge: {}, claimWait: wait });
  const pending = f.request('/login/challenge', { method: 'totp' });
  try {
    for (let i = 0; i < 20 && !f.events.some(e => e[0] === 'claimProof'); i++) await new Promise(resolve => setImmediate(resolve));
    assert.equal(f.events.some(e => e[0] === 'claimProof'), true);
    assert.equal(f.claimState().pending, true); assert.equal(f.events.some(e => e[0] === 'failProof'), false);
  } finally { release(); }
  const result = await pending; assert.equal(result.statusCode, 200); assert.equal(result.cookies.length, 1);
  assert.equal(f.claimState().winner, true); assert.equal(f.events.some(e => e[0] === 'failProof'), false);
});

test('unknown success reply keeps an already selected winner closed to replay', async () => {
  const original = new Error('synthetic_success_reply_lost');
  const f = fixture({ challenge: {}, claimReplyError: original });
  await assert.rejects(f.request('/login/challenge', { method: 'totp' }), error => error === original);
  assert.equal(f.claimState().winner, true); assert.equal(f.claimState().pending, false);
  assert.equal(f.events.filter(e => e[0] === 'failProof').length, 1);
  const repeated = await f.request('/login/challenge', { method: 'totp' }); assert.equal(repeated.statusCode, 409);
  assert.equal(f.claimState().reservations, 1); assert.ok(!f.events.some(e => ['create', 'code', 'stamp'].includes(e[0])));
});

test('an ordinary failed verification settles once and remains retryable', async () => {
  const f = fixture({ challenge: {}, totpValid: false });
  const result = await f.request('/login/challenge', { method: 'totp' });
  assert.equal(result.statusCode, 401); assert.match(result.body, /^challenge:/);
  assert.equal(f.events.filter(e => e[0] === 'failProof').length, 1); assert.equal(f.claimState().pending, false);
});

test('passkey updates stay on fresh authorized sign-in and never enter reusable transaction state',async()=>{
  const passkeyUpdate = { rpId:'example.test', userId:Buffer.from(SUB).toString('base64url'), name:'updated@example.test', displayName:'Demo' };
  const fresh=fixture({passkeyUpdate});
  const res=await fresh.request('/login/passkey',{credential:'{}'});
  assert.equal(res.statusCode,200);
  assert.match(res.body,/updated@example[.]test/);
  assert.equal(res.headers['Cache-Control'],'no-store');
  assert.doesNotMatch(JSON.stringify(fresh.txn),/updated@example[.]test/);
  assert.doesNotMatch((await fresh.request('/login',{},'GET')).body,/updated@example[.]test/);
  const rejected=fixture({passwordValid:false,passkeyUpdate});
  assert.doesNotMatch((await rejected.request()).body,/updated@example[.]test/);
  const unavailable=await fixture({detailsUnavailable:true}).request();
  assert.match(unavailable.body,/^kmsi:/);
  assert.equal(unavailable.cookies.length,1);
});
