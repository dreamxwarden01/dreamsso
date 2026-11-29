import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import ts from 'typescript';
import express from 'express';
import { createAccountAppsRouter, projectAppDirectory, safeAppLaunchUri } from '../src/routes/apps.js';
import { isTrustedMutation } from '../src/request-source.js';

const asset = 'a'.repeat(64) + '.webp';
const row = (client_id = 'videosite') => ({ client_id, name: 'Media Center', launch_uri: 'https://media.example.test/',
  description: 'Courses', icon_asset: asset, icon_source_uri: 'https://private-source.example', internal: 'not public' });
const payload = { apps: [row(), row('account')], welcome_dismissed: false };

// Load the actual existing session/renewal/CSRF guard with synthetic storage.
// No Redis or OIDC config/network is imported; new routes use real Express HTTP.
function sessionGuard() {
  const session = { sub: 'synthetic-sub', ssoSid: 'synthetic-master', accessToken: 'synthetic-access',
    accessExpiresAt: Math.floor(Date.now() / 1000) + 900, claims: {}, amr: [], createdAt: 1 };
  const dependencies: Record<string, unknown> = {
    express: { Router: () => Object.fromEntries(['get', 'post', 'patch', 'delete', 'use'].map(key => [key, () => {}])), raw: () => () => {} },
    '../session.js': { getSession: async (sid: string) => sid === 'fixture' ? { ...session } : null,
      updateSession: async () => true, destroySession: async () => {} },
    '../config.js': { config: { internal: 'https://sso.example.test', publicUrl: 'https://account.example.test', redirectUri: '' } },
    '../oidc.js': { s2sAssertion: async () => 'synthetic' },
    '../s2sFetch.js': { s2sFetch: async () => { throw Error('Unexpected renewal'); } },
    './auth.js': { SESSION_COOKIE: 'acct_sid' }, '../request-source.js': { isTrustedMutation },
  };
  const source = fs.readFileSync(new URL('../src/routes/api.ts', import.meta.url), 'utf8');
  const code = ts.transpileModule(source, { compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 } }).outputText;
  const exports: Record<string, any> = {};
  vm.runInNewContext(code, { exports, require: (id: string) => { assert.ok(id in dependencies, id); return dependencies[id]; }, Buffer, Uint8Array, AbortSignal, Date, console });
  return (req: any, res: any, next: any) => Promise.resolve(exports.requireSession(req, res, next));
}
async function fixture(response: (url: string, init?: RequestInit) => Promise<Response> | Response, run: (origin: string, calls: { url: string; init?: RequestInit }[]) => Promise<void>) {
  const calls: { url: string; init?: RequestInit }[] = [];
  const app = express(); app.disable('x-powered-by'); app.use(express.json());
  app.use((req, _res, next) => { (req as any).cookies = req.headers.cookie === 'acct_sid=fixture' ? { acct_sid: 'fixture' } : {}; next(); });
  app.use(createAccountAppsRouter({ requireSession: sessionGuard(), getConfig: () => ({ internal: 'https://sso.example.test', clientId: 'account' }),
    ssoFetch: async (url, init) => { calls.push({ url, init }); return response(url, init); } }));
  const server = await new Promise<ReturnType<typeof app.listen>>((resolve, reject) => {
    const running = app.listen(0, '127.0.0.1', (error?: Error) => error ? reject(error) : resolve(running)); running.once('error', reject);
  });
  try { await run('http://127.0.0.1:' + (server.address() as any).port, calls); }
  finally { server.closeAllConnections(); if (server.listening) await new Promise<void>((resolve, reject) => server.close(error => error ? reject(error) : resolve())); }
}
const auth = { cookie: 'acct_sid=fixture' };

test('projection removes Account and private metadata, rejecting unsafe launch targets', () => {
  const projected = projectAppDirectory(payload, 'account')!;
  assert.equal(projected.apps.length, 1); assert.deepEqual(Object.keys(projected.apps[0]).sort(), ['client_id', 'description', 'icon_asset', 'launch_uri', 'name']);
  for (const uri of ['javascript:alert(1)', 'http://example.test', 'https://user:pass@example.test', 'https://example.test/\nsecret', 'https://example.test\\@evil.test']) assert.equal(safeAppLaunchUri(uri), null);
  assert.equal(projectAppDirectory({ ...payload, apps: [row(), row()] }, 'account'), null);
  assert.equal(projectAppDirectory({ ...payload, apps: [{ ...row(), icon_asset: '../private' }] }, 'account'), null);
});

test('catalog requires actual session guard and forwards bearer only to fixed SSO path', async () => {
  await fixture(() => Response.json(payload), async (origin, calls) => {
    assert.equal((await fetch(origin + '/api/apps')).status, 401); assert.equal(calls.length, 0);
    const r = await fetch(origin + '/api/apps?target=https://evil.test', { headers: auth });
    assert.equal(r.status, 200); assert.equal(r.headers.get('cache-control'), 'no-store');
    const body = await r.json(); assert.equal(body.apps.length, 1); assert.equal(body.apps[0].icon_source_uri, undefined);
    assert.equal(calls[0].url, 'https://sso.example.test/account/apps');
    assert.equal((calls[0].init?.headers as any).authorization, 'Bearer synthetic-access'); assert.equal(calls[0].init?.redirect, 'manual');
  });
});

test('welcome preference write retains exact-origin CSRF and forwards only a validated boolean', async () => {
  await fixture(() => Response.json({ welcome_dismissed: true, ignored: 'secret' }), async (origin, calls) => {
    const request = (headers: Record<string, string>, body: object) => fetch(origin + '/api/apps/welcome', {
      method: 'PUT', headers: { ...auth, 'content-type': 'application/json', ...headers }, body: JSON.stringify(body),
    });
    assert.equal((await request({ origin: 'https://sibling.example.test' }, { dismissed: true })).status, 403); assert.equal(calls.length, 0);
    assert.equal((await request({ origin: 'https://account.example.test' }, { dismissed: true, sub: 'other' })).status, 400); assert.equal(calls.length, 0);
    const r = await request({ origin: 'https://account.example.test' }, { dismissed: true });
    assert.equal(r.status, 200); assert.deepEqual(await r.json(), { welcome_dismissed: true });
    assert.equal(calls[0].url, 'https://sso.example.test/account/apps/welcome'); assert.equal(calls[0].init?.body, '{"dismissed":true}');
  });
});

test('launch reauthorizes on every native navigation and never redirects a denial or outage', async () => {
  let allowed = true;
  await fixture(() => allowed ? Response.json({ launch_uri: 'https://media.example.test/courses' }) : Response.json({ error: '<unsafe-provider-body>' }, { status: 403 }), async (origin, calls) => {
    const first = await fetch(origin + '/api/apps/videosite/launch', { headers: auth, redirect: 'manual' });
    assert.equal(first.status, 303); assert.equal(first.headers.get('location'), 'https://media.example.test/courses');
    assert.equal(first.headers.get('referrer-policy'), 'no-referrer'); assert.equal(first.headers.get('cache-control'), 'no-store');
    allowed = false;
    const denial = await fetch(origin + '/api/apps/videosite/launch', { headers: auth, redirect: 'manual' });
    assert.equal(denial.status, 403); assert.equal(denial.headers.get('location'), null);
    const html = await denial.text(); assert.match(html, /App unavailable/); assert.match(html, /href="\/apps"/); assert.doesNotMatch(html, /unsafe-provider-body|synthetic-access/);
    assert.equal(calls.length, 2);
  });
});

test('unauthenticated launch gets safe HTML and Account self cannot be launched', async () => {
  await fixture(() => { throw Error('No call expected'); }, async (origin, calls) => {
    const missing = await fetch(origin + '/api/apps/videosite/launch'); assert.equal(missing.status, 401);
    assert.match(missing.headers.get('content-type') || '', /text\/html/); assert.match(await missing.text(), /Sign in to open/);
    const self = await fetch(origin + '/api/apps/account/launch', { headers: auth }); assert.equal(self.status, 404); assert.equal(calls.length, 0);
  });
});

test('upstream redirects, challenges, malformed JSON and unsafe launch URLs fail closed', async () => {
  const responses = [() => new Response(null, { status: 302, headers: { location: 'https://evil.test' } }),
    () => new Response('<html>challenge</html>', { headers: { 'content-type': 'text/html', 'cf-mitigated': 'challenge' } }),
    () => new Response('bad', { headers: { 'content-type': 'application/json' } }),
    () => Response.json({ launch_uri: 'javascript:alert(1)' })];
  for (const reply of responses) await fixture(reply, async origin => {
    const r = await fetch(origin + '/api/apps/videosite/launch', { headers: auth, redirect: 'manual' });
    assert.equal(r.status, 502); assert.equal(r.headers.get('location'), null);
  });
});

test('icons are authenticated fixed-name bounded WebP assets with private immutable caching', async () => {
  const bytes = Buffer.from('RIFF1234WEBPsynthetic');
  await fixture(() => new Response(bytes, { headers: { 'content-type': 'image/webp' } }), async (origin, calls) => {
    const anonymous = await fetch(origin + '/api/app-icons/' + asset); assert.equal(anonymous.status, 401); assert.equal(calls.length, 0);
    const bad = await fetch(origin + '/api/app-icons/other.svg', { headers: auth }); assert.equal(bad.status, 404); assert.equal(calls.length, 0);
    const r = await fetch(origin + '/api/app-icons/' + asset, { headers: auth });
    assert.equal(r.status, 200); assert.match(r.headers.get('cache-control') || '', /^private,.*immutable$/);
    assert.equal(r.headers.get('x-content-type-options'), 'nosniff'); assert.deepEqual(Buffer.from(await r.arrayBuffer()), bytes);
    assert.equal(calls[0].url, 'https://sso.example.test/account/app-icons/' + asset);
    assert.equal((calls[0].init?.headers as any).authorization, 'Bearer synthetic-access');
  });
});

test('icon HTML, redirects, invalid magic, overflow and missing object are never cached as images', async () => {
  const cases = [
    { reply: () => new Response('<svg onload="evil"/>', { headers: { 'content-type': 'image/svg+xml' } }), status: 502 },
    { reply: () => new Response('bad', { headers: { 'content-type': 'image/webp' } }), status: 502 },
    { reply: () => new Response(Buffer.alloc(256 * 1024 + 1), { headers: { 'content-type': 'image/webp' } }), status: 502 },
    { reply: () => new Response(null, { status: 302, headers: { location: 'https://evil.test/icon' } }), status: 502 },
    { reply: () => new Response(null, { status: 404 }), status: 404 },
  ];
  for (const c of cases) await fixture(c.reply, async origin => {
    const r = await fetch(origin + '/api/app-icons/' + asset, { headers: auth });
    assert.equal(r.status, c.status); assert.equal(r.headers.get('cache-control'), 'no-store'); assert.equal((await r.arrayBuffer()).byteLength, 0);
  });
});
