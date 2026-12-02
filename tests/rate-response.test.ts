import assert from 'node:assert/strict';
import test from 'node:test';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';
import ts from 'typescript';

const ROOT = new URL('../', import.meta.url);
const SUB = '11111111-1111-4111-8111-111111111111';
const SID = '22222222-2222-4222-8222-222222222222';
const REQUEST = '33333333-3333-4333-8333-333333333333';
const PRIVATE_CODE = 'synthetic-private-code';
const PRIVATE_RECEIPT = 'synthetic-private-reservation';
const RECIPIENT = 'captured-recipient@example.test';
const START = Date.parse('2026-12-01T12:00:00Z');

function response() {
  return { statusCode: 200, body: undefined as any, headers: {} as Record<string, string>,
    status(code: number) { this.statusCode = code; return this; },
    setHeader(key: string, value: string) { this.headers[key.toLowerCase()] = String(value); },
    set(key: string, value: string) { this.setHeader(key, value); return this; },
    json(value: unknown) { this.body = JSON.parse(JSON.stringify(value)); return this; },
    send(value: unknown) { this.body = value; return this; },
    type(value: string) { this.setHeader('Content-Type', value); return this; },
    end() { this.body = undefined; return this; } };
}
function upstream(status: number, data: unknown, retryAfter?: string) {
  return { status, ok: status >= 200 && status < 300,
    headers: { get: (key: string) => key.toLowerCase() === 'retry-after' ? retryAfter ?? null : null },
    json: async () => structuredClone(data) };
}

// Run actual source helpers and callbacks. Transport, authentication and view
// rendering are synthetic; these tests verify response contracts, not browser
// authentication or any live provider response.
function extracted(file: string, options: { functions?: string[]; constants?: string[]; route?: [string, string] }, globals: any = {}) {
  const source = readFileSync(new URL(file, ROOT), 'utf8');
  const ast = ts.createSourceFile(file, source, ts.ScriptTarget.ES2022, true, ts.ScriptKind.TS);
  const statements: string[] = [];
  for (const name of options.functions ?? []) {
    const node = ast.statements.find(node => ts.isFunctionDeclaration(node) && node.name?.text === name);
    assert.ok(node, file + ':' + name); statements.push(node.getText(ast));
  }
  for (const name of options.constants ?? []) {
    const node = ast.statements.find(node => ts.isVariableStatement(node)
      && node.declarationList.declarations.some(d => ts.isIdentifier(d.name) && d.name.text === name));
    assert.ok(node, file + ':' + name); statements.push(node.getText(ast));
  }
  if (options.route) {
    let callback: ts.Node | undefined;
    const [method, path] = options.route;
    function find(node: ts.Node) {
      if (ts.isCallExpression(node) && ts.isPropertyAccessExpression(node.expression)
        && node.expression.name.text === method && ts.isStringLiteral(node.arguments[0]) && node.arguments[0].text === path) {
        callback = node.arguments.at(-1);
      }
      ts.forEachChild(node, find);
    }
    find(ast); assert.ok(callback, file + ':' + path);
    statements.push('export const handler = ' + callback.getText(ast));
  }
  if (options.functions?.length) statements.push('export { ' + options.functions.join(',') + ' };');
  const exports: Record<string, any> = {};
  const js = ts.transpileModule(statements.join('\n'), { compilerOptions: {
    target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.CommonJS } }).outputText;
  vm.runInNewContext(js, { exports, console: { error() {} }, URL, Buffer, ...globals });
  return exports;
}

function issuance(path: 'login' | 'stepup', issued: any, providerDelay = 0,
  wallClock: { skew?: number; jump?: number } = {}) {
  const clock = { at: START + (wallClock.skew ?? 0), elapsed: 12_345 }, events: any[] = [];
  class Clock extends Date { static now() { return clock.at; } }
  class LoginFlowInvalidatedError extends Error {}
  class EmailOtpUnavailableError extends Error {}
  class EmailOtpRecipientUnavailableError extends Error { constructor(readonly code: string) { super(code); } }
  const txn = { loginFlowGeneration: '10', redirectUri: 'https://rp.example.test/callback', csrf: 'synthetic-csrf',
    mfa: { sub: SUB, userLabel: 'sample', methods: ['email'], emailSent: false } };
  const globals = {
    Date: Clock, performance: { now: () => clock.elapsed }, LoginFlowInvalidatedError, EmailOtpUnavailableError, EmailOtpRecipientUnavailableError,
    currentLoginPhase: async () => true, getTxn: async () => txn, csrfOk: () => true,
    txnExpired: () => assert.fail('Unexpected expired transaction'),
    interruptedLogin: () => assert.fail('Unexpected interrupted login'),
    ownSession: async () => ({ user_sub: SUB }),
    pool: { query: async () => assert.fail('Recipient must come from the locked issuance snapshot, not a separate query') },
    issueEmailOtp: async (...args: unknown[]) => {
      events.push(['issue', args]);
      if (issued.recipientMissing) throw new EmailOtpRecipientUnavailableError(path === 'login' ? 'no_email' : 'no_verified_email');
      return { ...issued, ...(issued.ok ? { recipient: RECIPIENT } : {}) };
    },
    otpValidityMinutes: 5, maskEmail: (email: string) => { assert.equal(email, RECIPIENT); return 'ca•••••@example.test'; },
    renderOtpEmail: (value: any) => { assert.equal(value.code, PRIVATE_CODE); return { text: value.code }; },
    sendEmail: async (body: any) => {
      events.push(['provider', body]); clock.at += providerDelay + (wallClock.jump ?? 0);
      clock.elapsed += providerDelay; return { ok: true };
    },
    siteName: async () => 'Synthetic', updateTxn: async () => events.push(['update']),
    htmlPage: () => 'synthetic-nonce', avatarOf: async () => null,
    loginAuthOptions: async () => assert.fail('Email response must not start passkey work'),
    renderChallengePage: (options: any) => JSON.stringify(options),
  };
  const module = path === 'login'
    ? extracted('src/routes/authorize.ts', { functions: ['renderChallenge'], constants: ['qstr'], route: ['post', '/login/challenge/send-email'] }, globals)
    : extracted('src/routes/stepup.ts', { constants: ['STEPUP_OTP_PURPOSE'], route: ['post', '/account/stepup/send-email'] }, globals);
  return { events, run: async () => {
    const res = response();
    await module.handler({ auth: { sub: SUB }, body: { txn: 'synthetic-txn', csrf: txn.csrf, sid: SID } }, res);
    return res;
  } };
}

for (const path of ['login', 'stepup'] as const) {
  test(path + ' final-slot metadata uses the real deadline after provider delay without exposing code or receipt', async () => {
    const fixture = issuance(path, { ok: true, code: PRIVATE_CODE, remaining: 0, canRetry: false,
      nextBackoff: 82_800, nextAllowedAt: START + 82_800_000, receipt: PRIVATE_RECEIPT }, 11_500);
    const res = await fixture.run(); assert.equal(res.statusCode, 200);
    const body = typeof res.body === 'string' ? JSON.parse(res.body) : res.body;
    assert.equal(path === 'login' ? body.resendIn : body.resend_backoff, 82_789);
    assert.equal(fixture.events.filter(e => e[0] === 'provider').length, 1);
    assert.equal(fixture.events.find(e => e[0] === 'provider')[1].to, RECIPIENT);
    assert.equal(path === 'login' ? body.maskedEmail : body.masked_email, 'ca•••••@example.test');
    assert.equal(JSON.stringify(res.body).includes(RECIPIENT), false);
    assert.equal(JSON.stringify(res.body).includes(PRIVATE_CODE), false);
    assert.equal(JSON.stringify(res.body).includes(PRIVATE_RECEIPT), false);
    if (path === 'stepup') assert.deepEqual(Object.keys(body).sort(), ['masked_email', 'minutes', 'resend_backoff', 'sent']);
  });

  test(path + ' a deadline elapsed during provider work yields zero wait, never a negative delay', async () => {
    const res = await issuance(path, { ok: true, code: PRIVATE_CODE, nextBackoff: 60, nextAllowedAt: START + 60_000 }, 61_000).run();
    const body = typeof res.body === 'string' ? JSON.parse(res.body) : res.body;
    assert.equal(path === 'login' ? body.resendIn : body.resend_backoff, 0);
  });

  test(path + ' ignores app/database clock skew and wall-clock jumps while subtracting provider elapsed time', async () => {
    for (const skew of [-32_400_000, 32_400_000]) for (const jump of [-3_600_000, 3_600_000]) {
      const fixture = issuance(path, { ok: true, code: PRIVATE_CODE, nextBackoff: 60,
        nextAllowedAt: START + 60_000 }, 11_500, { skew, jump });
      const res = await fixture.run(); assert.equal(res.statusCode, 200);
      const body = typeof res.body === 'string' ? JSON.parse(res.body) : res.body;
      assert.equal(path === 'login' ? body.resendIn : body.resend_backoff, 49);
    }
  });

  for (const reason of ['cooldown', 'daily_limit']) test(path + ' ' + reason + ' returns429 plus matching Retry-After without provider work', async () => {
    const fixture = issuance(path, { ok: false, reason, retryAfter: reason === 'cooldown' ? 59 : 80_000 });
    const res = await fixture.run(); assert.equal(res.statusCode, 429);
    assert.equal(res.headers['retry-after'], reason === 'cooldown' ? '59' : '80000');
    const body = typeof res.body === 'string' ? JSON.parse(res.body) : res.body;
    assert.equal(path === 'login' ? body.resendIn : body.retry_after, Number(res.headers['retry-after']));
    assert.equal(fixture.events.some(e => e[0] === 'provider' || e[0] === 'update'), false);
  });

  test(path + ' a missing eligible recipient preserves its existing error flow and sends nothing', async () => {
    const fixture = issuance(path, { recipientMissing: true });
    const res = await fixture.run();
    assert.equal(res.statusCode, path === 'login' ? 401 : 422);
    if (path === 'login') assert.match(res.body, /No email address is available/);
    else assert.equal(res.body.error, 'no_verified_email');
    assert.equal(fixture.events.some(e => e[0] === 'provider' || e[0] === 'update'), false);
    assert.equal(res.headers['retry-after'], undefined);
  });
}

test('the actual StepUpModal adapter uses supplied delay and keeps the legacy60s fallback', async () => {
  const source = readFileSync(new URL('account/client/src/components/StepUpModal.jsx', ROOT), 'utf8');
  const js = ts.transpileModule(source, { compilerOptions: { module: ts.ModuleKind.CommonJS,
    target: ts.ScriptTarget.ES2022, jsx: ts.JsxEmit.ReactJSX, esModuleInterop: true } }).outputText;
  for (const [value, expected] of [[80_000, 80_000], [0, 0], [-1, 0], [undefined, 60], [null, 60], ['60', 60], [Infinity, 60]]) {
    const exports: any = {}, deps: any = { './ChallengeModal.jsx': { __esModule: true, default: 'challenge' },
      '../api.js': { stepupSendEmail: async () => ({ minutes: 5, resend_backoff: value }) },
      'react/jsx-runtime': { jsx: (type: any, props: any) => ({ type, props }) } };
    vm.runInNewContext(js, { exports, require: (name: string) => { assert.ok(Object.hasOwn(deps, name)); return deps[name]; } });
    const tree = exports.default({ status: { methods: ['email'] } });
    const result = await tree.props.sendEmail(); assert.equal(result.resendIn, expected); assert.equal(result.otpMinutes, 5);
  }
});

function mirrorHelpers() {
  return extracted('account/server/src/routes/reset.ts', { functions: ['copyRetryAfter', 'mirror'] });
}

test('the actual reset mirror forwards numeric429 headers and preserves public204 and client-auth error handling', async () => {
  const { mirror } = mirrorHelpers();
  const rate = response(); await mirror(rate, upstream(429, { error: 'rate_limited', retry_after: 120 }, '120'));
  assert.equal(rate.statusCode, 429); assert.equal(rate.headers['retry-after'], '120'); assert.equal(rate.body.retry_after, 120);
  const quiet = response(); await mirror(quiet, upstream(204, undefined, '120'));
  assert.equal(quiet.statusCode, 204); assert.equal(quiet.body, undefined); assert.equal(quiet.headers['retry-after'], undefined);
  const auth = response(); await mirror(auth, upstream(401, { error: 'invalid_client' }, '120'));
  assert.equal(auth.statusCode, 502); assert.equal(auth.headers['retry-after'], undefined); assert.equal(auth.body.error, 'upstream_unreachable');
});

for (const file of ['account/server/src/routes/reset.ts', 'account/server/src/routes/api.ts']) {
  test(file + ' Retry-After only forwards bounded unsigned numeric values', () => {
    const { copyRetryAfter } = extracted(file, { functions: ['copyRetryAfter'] });
    for (const [header, expected] of [['0', '0'], ['86400', '86400'], ['-1', undefined], ['1.5', undefined],
      ['01', undefined], ['Wed, 01 Dec 2026 12:00:00 GMT', undefined], ['1000000000', undefined], ['60\r\nSet-Cookie: x', undefined]]) {
      const res = response(); copyRetryAfter(res, upstream(429, {}, header)); assert.equal(res.headers['retry-after'], expected);
    }
  });
}

test('the actual registration BFF keeps rate metadata while filtering internal reservation data', async () => {
  const { copyRetryAfter } = mirrorHelpers();
  for (const status of [200, 429]) {
    const data = { request_id: REQUEST, resend_backoff: 80_000, retry_after: 80_000, can_retry: false,
      ...(status === 200 ? { result: 'sent', mail: { state: 'sent', at: null, error_code: null } } : { error: 'rate_limited' }),
      receipt: PRIVATE_RECEIPT, code: PRIVATE_CODE, window_id: PRIVATE_RECEIPT };
    const module = extracted('account/server/src/routes/register.ts', { constants: ['qstr', 'UUID_RE'], route: ['post', '/api/register/start'] }, {
      copyRetryAfter, SESSION_COOKIE: 'synthetic-session', enforceTurnstileGate: async () => true, getSession: async () => null,
      s2sPost: async () => upstream(status, data, '80000'),
    });
    const res = response(); await module.handler({ cookies: {}, body: { email: 'sample@example.test', code: 'ABCDEFGHIJKL', request_id: REQUEST } }, res);
    assert.equal(res.statusCode, status); assert.equal(res.headers['retry-after'], '80000');
    assert.equal(res.body.resend_backoff, 80_000); assert.equal(res.body.retry_after, 80_000); assert.equal(res.body.can_retry, false);
    assert.equal(JSON.stringify(res.body).includes(PRIVATE_RECEIPT), false); assert.equal(JSON.stringify(res.body).includes(PRIVATE_CODE), false);
  }
});

test('the actual Account BFF step-up route forwards rate metadata while binding the server-owned SID', async () => {
  const sends: any[] = [];
  const module = extracted('account/server/src/routes/api.ts', { functions: ['copyRetryAfter', 'forward'], route: ['post', '/api/stepup/send-email'] }, {
    config: { internal: 'https://sso.example.invalid' },
    s2sFetch: async (url: string, options: any) => { sends.push({ url, options }); return upstream(429, { error: 'daily_limit', retry_after: 80_000 }, '80000'); },
  });
  const res = response(); await module.handler({ session: { ssoSid: SID, accessToken: 'synthetic-access-token', accessExpiresAt: Math.floor(Date.now() / 1000) + 600 },
    body: { sid: 'not-the-current-SID' } }, res);
  assert.equal(res.statusCode, 429); assert.equal(res.headers['retry-after'], '80000'); assert.equal(res.body.retry_after, 80_000);
  assert.equal(sends.length, 1); assert.equal(JSON.parse(sends[0].options.body).sid, SID);
});

test('the actual Account BFF org forwarder preserves numeric limits on email and invitation mutations', async () => {
  const module = extracted('account/server/src/routes/api.ts', { functions: ['copyRetryAfter', 'forwardOrg'] }, {
    config: { internal: 'https://sso.example.invalid' }, s2sFetch: async () => upstream(429, { error: 'rate_limited', retry_after: 60 }, '60'),
  });
  const res = response(); await module.forwardOrg({ session: { ssoSid: SID, accessToken: 'synthetic-access-token', accessExpiresAt: Math.floor(Date.now() / 1000) + 600 } },
    res, 'POST', '/account/email-change/start', {});
  assert.equal(res.statusCode, 429); assert.equal(res.headers['retry-after'], '60'); assert.equal(res.body.retry_after, 60);
});
