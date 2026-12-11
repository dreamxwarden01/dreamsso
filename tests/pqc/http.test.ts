import test from 'node:test';
import assert from 'node:assert/strict';
import { createServer, request as httpRequest, type IncomingHttpHeaders, type Server } from 'node:http';
import { once } from 'node:events';
import { createDirectoryHttpHandler, type DirectoryHttpOptions } from '../../src/pqc/http.js';
import { ChallengeBook } from '../../src/pqc/challenge.js';
import { verifyDirectoryReply } from '../../src/pqc/directory.js';
import { DIRECTORY_CHALLENGE_PATH } from '../../src/pqc/schema.js';
import { READINESS_PATH, PUBLIC_PQ_JWKS_PATH } from '../../src/pqc/runtime.js';
import { runtimePair } from './runtime-fixtures.js';

async function server(options: DirectoryHttpOptions, machineAllowed?: () => boolean) {
  const handler = createDirectoryHttpHandler(options);
  let businessCalls = 0;
  const app = createServer(async (request, response) => {
    // This fixture models a preceding trusted edge decision. It is never
    // inferred from the request body or from its self-declared requester ID.
    if (machineAllowed && [DIRECTORY_CHALLENGE_PATH, READINESS_PATH].includes(request.url ?? '') && !machineAllowed()) {
      response.statusCode = 403; response.end('fixture machine admission denied'); return;
    }
    if (await handler(request, response)) return;
    businessCalls++; response.statusCode = 418; response.end('business unavailable');
  });
  app.listen(0, '127.0.0.1'); await once(app, 'listening');
  return { app, port: (app.address() as { port: number }).port, get businessCalls() { return businessCalls; },
    close: async () => { app.closeAllConnections(); await new Promise<void>(resolve => app.close(() => resolve())); } };
}
async function send(port: number, path: string, options: { method?: string; type?: string; body?: string | Buffer;
  headers?: Record<string, string>; chunks?: Buffer[]; neverEnd?: boolean } = {}) {
  return new Promise<{ status: number; headers: IncomingHttpHeaders; body: string }>((resolve, reject) => {
    const request = httpRequest({ host: '127.0.0.1', port, path, method: options.method ?? 'POST', agent: false,
      headers: { 'content-type': options.type ?? 'application/json', ...options.headers } }, response => {
      const chunks: Buffer[] = [];
      response.on('data', value => chunks.push(value));
      response.on('end', () => resolve({ status: response.statusCode!, headers: response.headers, body: Buffer.concat(chunks).toString() }));
      response.on('error', reject);
    });
    request.on('error', reject);
    if (options.neverEnd) { request.write('{'); return; }
    if (options.chunks) for (const part of options.chunks) request.write(part);
    request.end(options.body);
  });
}

test('real HTTP challenge serves genuine pinned ML87 proof before any business/DB handler', async t => {
  const f = await runtimePair(); t.after(f.close);
  const app = await server({ runtime: f.a.runtime }); t.after(app.close);
  const book = new ChallengeBook(), pending = book.issue(f.a.issuer, f.b.issuer, f.clock.read());
  const response = await send(app.port, DIRECTORY_CHALLENGE_PATH, { body: JSON.stringify(pending.request) });
  assert.equal(response.status, 200); assert.equal(response.headers['content-type'], 'application/jose');
  assert.equal(response.headers['cache-control'], 'no-store');
  const verified = await verifyDirectoryReply(response.body, { anchor: { issuer: f.a.issuer, epoch: '1', publicKey: f.a.keys.directoryPublic },
    pending, challenges: book, clock: f.clock });
  assert.equal(verified.snapshot.issuer, f.a.issuer); assert.equal(app.businessCalls, 0);
  assert.equal(f.a.transports, 0); assert.equal(f.a.confirmed, 0);
  assert.equal((await send(app.port, '/auth', { method: 'GET' })).status, 418);
  assert.equal(app.businessCalls, 1);
});

test('HTTP methods, exact paths, media type, compression, UTF8 and chunked limits fail safely', async t => {
  const f = await runtimePair(); t.after(f.close);
  const app = await server({ runtime: f.a.runtime }); t.after(app.close);
  const cases = [
    { options: { method: 'GET' }, status: 405 },
    { options: { type: 'text/plain', body: '{}' }, status: 415 },
    { options: { headers: { 'content-encoding': 'gzip' }, body: '{}' }, status: 415 },
    { options: { body: 'not-json' }, status: 400 },
    { options: { body: Buffer.from([0xff, 0xff]) }, status: 400 },
    { options: { body: 'x'.repeat(1_025) }, status: 413 },
    { options: { chunks: [Buffer.alloc(600), Buffer.alloc(600)] }, status: 413 },
  ];
  for (const item of cases) {
    const response = await send(app.port, DIRECTORY_CHALLENGE_PATH, item.options);
    assert.equal(response.status, item.status); assert.equal(response.headers['cache-control'], 'no-store');
    assert.match(response.body, /^\{"error":"[a-z_]+"\}$/);
  }
  for (const path of [DIRECTORY_CHALLENGE_PATH + '/', DIRECTORY_CHALLENGE_PATH + '?secret=x']) {
    assert.equal((await send(app.port, path)).status, 418);
  }
});

test('HTTP slow/incomplete body has a finite deadline and does not invoke signer', async t => {
  const f = await runtimePair(); t.after(f.close);
  const app = await server({ runtime: f.a.runtime, bodyTimeoutMs: 20 }); t.after(app.close);
  const response = await send(app.port, DIRECTORY_CHALLENGE_PATH, { neverEnd: true });
  assert.equal(response.status, 408); assert.equal(response.headers.connection, 'close');
  assert.deepEqual(JSON.parse(response.body), { error: 'request_timeout' });
});

test('HTTP global and known-peer rates are bounded and reset only by process-monotonic window', async t => {
  const f = await runtimePair(); t.after(f.close);
  let instant = 0;
  const app = await server({ runtime: f.a.runtime, now: () => instant, globalPerMinute: 4, peerPerMinute: 2, publicPerMinute: 2 }); t.after(app.close);
  const value = { v: 1, issuer: f.a.issuer, requester: f.b.issuer, nonce: Buffer.alloc(32, 2).toString('base64url') };
  for (let index = 0; index < 2; index++) assert.equal((await send(app.port, DIRECTORY_CHALLENGE_PATH, { body: JSON.stringify(value) })).status, 200);
  const peerLimited = await send(app.port, DIRECTORY_CHALLENGE_PATH, { body: JSON.stringify(value) });
  assert.equal(peerLimited.status, 429); assert.equal(peerLimited.headers['retry-after'], '5');
  assert.equal((await send(app.port, PUBLIC_PQ_JWKS_PATH, { method: 'GET' })).status, 200);
  assert.equal((await send(app.port, PUBLIC_PQ_JWKS_PATH, { method: 'GET' })).status, 200);
  assert.equal((await send(app.port, PUBLIC_PQ_JWKS_PATH, { method: 'GET' })).status, 429);
  const self = { ...value, requester: f.a.issuer };
  assert.equal((await send(app.port, DIRECTORY_CHALLENGE_PATH, { body: JSON.stringify(self) })).status, 200);
  assert.equal((await send(app.port, DIRECTORY_CHALLENGE_PATH, { body: JSON.stringify(self) })).status, 429);
  instant = 60_000;
  assert.equal((await send(app.port, DIRECTORY_CHALLENGE_PATH, { body: JSON.stringify(value) })).status, 200);
});

test('exhausted public JWKS budget, including bad methods, cannot starve admitted machine challenges', async t => {
  const f = await runtimePair(); t.after(f.close); let admitted = false;
  const app = await server({ runtime: f.a.runtime, globalPerMinute: 4, peerPerMinute: 2, publicPerMinute: 2 }, () => admitted);
  t.after(app.close);
  const value = { v: 1, issuer: f.a.issuer, requester: f.b.issuer, nonce: Buffer.alloc(32, 9).toString('base64url') };
  assert.equal((await send(app.port, DIRECTORY_CHALLENGE_PATH, { body: JSON.stringify(value) })).status, 403);
  assert.equal((await send(app.port, PUBLIC_PQ_JWKS_PATH, { method: 'POST', body: '{}' })).status, 405);
  assert.equal((await send(app.port, PUBLIC_PQ_JWKS_PATH, { method: 'GET' })).status, 200);
  for (let index = 0; index < 8; index++) assert.equal((await send(app.port, PUBLIC_PQ_JWKS_PATH, { method: index % 2 ? 'GET' : 'POST' })).status, 429);
  admitted = true;
  const response = await send(app.port, DIRECTORY_CHALLENGE_PATH, { body: JSON.stringify(value) });
  assert.equal(response.status, 200); assert.equal(response.headers['content-type'], 'application/jose');
});

test('HTTP unknown requester, arbitrary JWT issuer and malformed proof never gain authority', async t => {
  const f = await runtimePair(); t.after(f.close);
  const app = await server({ runtime: f.a.runtime }); t.after(app.close);
  const value = { v: 1, issuer: f.a.issuer, requester: 'unknown', nonce: Buffer.alloc(32, 3).toString('base64url') };
  assert.equal((await send(app.port, DIRECTORY_CHALLENGE_PATH, { body: JSON.stringify(value) })).status, 400);
  const fake = Buffer.from('{}').toString('base64url') + '.' + Buffer.from('{"iss":"https://unconfigured.example"}').toString('base64url') + '.Zg';
  assert.equal((await send(app.port, READINESS_PATH, { type: 'application/jose', body: fake })).status, 400);
  assert.equal((await send(app.port, READINESS_PATH, { type: 'application/jose', body: 'x'.repeat(16_385) })).status, 413);
  assert.equal(f.a.transports, 0);
});

test('HTTP public JWKS manually projects keys; exceptions and malicious DTOs never expose private values', async t => {
  const f = await runtimePair(); t.after(f.close);
  let fault = false, malformed = false;
  const app = await server({ runtime: { issuer: f.a.issuer, hasPeer: value => f.a.runtime.hasPeer(value),
    answerReadiness: token => f.a.runtime.answerReadiness(token), answerChallenge: value => f.a.runtime.answerChallenge(value),
    publicJwks: async () => {
      if (fault) throw Object.assign(new Error('SECRET_INTERNAL_REASON'), { key: 'SECRET_KEY_BYTES' });
      if (malformed) return { keys: [{ ...f.a.keys.operationalPublic, priv: 'SECRET_KEY_BYTES' }] };
      return { ...(await f.a.runtime.publicJwks()), privateOptions: 'SECRET_OPTIONS' };
    } } }); t.after(app.close);
  const good = await send(app.port, PUBLIC_PQ_JWKS_PATH, { method: 'GET' });
  assert.equal(good.status, 200); assert.equal(good.body.includes('SECRET'), false);
  for (const mode of ['fault', 'malformed']) {
    fault = mode === 'fault'; malformed = mode === 'malformed';
    const response = await send(app.port, PUBLIC_PQ_JWKS_PATH, { method: 'GET' });
    assert.equal(response.status, 503); assert.deepEqual(JSON.parse(response.body), { error: 'trust_unavailable' });
    assert.equal(response.body.includes('SECRET'), false);
  }
});

test('HTTP readiness uses actual signed request/reply and returns a branded proof', async t => {
  const f = await runtimePair(); t.after(f.close);
  const app = await server({ runtime: f.b.runtime }); t.after(app.close);
  const pending = await f.a.runtime.prepareReadiness(f.b.issuer, 'active');
  const response = await send(app.port, READINESS_PATH, { type: 'application/jose', body: pending.requestToken });
  assert.equal(response.status, 200); assert.equal(response.headers['content-type'], 'application/jose');
  const proof = await f.a.runtime.completeReadiness(pending, response.body);
  assert.equal(proof.binding.phase, 'active'); assert.equal(proof.binding.peer, f.b.issuer);
  assert.equal(app.businessCalls, 0);
});
