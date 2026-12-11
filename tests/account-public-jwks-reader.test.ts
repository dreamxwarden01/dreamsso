import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import fs from 'node:fs';
import vm from 'node:vm';
import ts from 'typescript';
import type { AddressInfo } from 'node:net';
import crypto from 'node:crypto';
import { publicSsoJwks, fetchSsoPublicJwks, createSsoPublicJwks } from '../account/server/src/sso-public-jwks.js';

test('Account shared legacy resolver uses the bounded factory and retains lazy caching', () => {
    for (const [relative, names, importPath] of [
        ['account/server/src/oidc.ts', ['_jwks', 'jwks'], './sso-public-jwks.js'],
    ] as const) {
        const text = fs.readFileSync(new URL('../' + relative, import.meta.url), 'utf8');
        const source = ts.createSourceFile(relative, text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS);
        const boundedImport = source.statements.some(node => ts.isImportDeclaration(node)
            && ts.isStringLiteral(node.moduleSpecifier) && node.moduleSpecifier.text === importPath
            && node.importClause?.namedBindings && ts.isNamedImports(node.importClause.namedBindings)
            && node.importClause.namedBindings.elements.some(item => item.name.text === 'createSsoPublicJwks'));
        assert.equal(boundedImport, true, relative);
        let directRemoteCalls = 0;
        function walk(node: ts.Node) {
            if (ts.isCallExpression(node) && ts.isIdentifier(node.expression) && node.expression.text === 'createRemoteJWKSet') directRemoteCalls++;
            ts.forEachChild(node, walk);
        }
        walk(source); assert.equal(directRemoteCalls, 0, relative);
        const selected = source.statements.filter(node =>
            ts.isVariableStatement(node) && node.declarationList.declarations.some(declaration => ts.isIdentifier(declaration.name) && names.some(name => name === declaration.name.text))
            || ts.isFunctionDeclaration(node) && node.name && names.some(name => name === node.name!.text));
        assert.equal(selected.length, 2, relative);
        const code = ts.transpileModule(selected.map(node => node.getText(source)).join('\n') + `\nglobalThis.expose = ${names[1]};`, {
            compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.CommonJS },
        }).outputText;
        const config = { internal: '' }, calls: URL[] = [];
        const context: Record<string, any> = { config, URL, createSsoPublicJwks: (url: URL) => { calls.push(url); return createSsoPublicJwks(url); } };
        vm.runInNewContext(code, context);
        assert.equal(calls.length, 0, relative + ' must not construct until setup supplies a URL');
        config.internal = 'https://issuer.example.invalid';
        const first = context.expose();
        assert.equal(context.expose(), first); assert.equal(calls.length, 1);
        assert.equal(calls[0].href, config.internal + '/jwks');
    }
});


test('Account event and key-control production routes resolve the shared trusted policy, not another legacy resolver',()=>{
 for(const relative of ['account/server/src/routes/backchannel.ts','account/server/src/server.ts']){
  const source=fs.readFileSync(new URL('../'+relative,import.meta.url),'utf8');
  assert(source.includes('verification:purpose=>accountVerification(purpose)'));
  assert.equal(source.includes('createSsoPublicJwks(')||source.includes('createRemoteJWKSet('),false);
 }
});

test('Account factory refuses missing or incompatible customFetch rather than using an unbounded default', () => {
    const text = fs.readFileSync(new URL('../account/server/src/sso-public-jwks.ts', import.meta.url), 'utf8');
    const code = ts.transpileModule(text, { compilerOptions: {
        target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.CommonJS, esModuleInterop: true,
    } }).outputText;
    for (const customFetch of [undefined, 'unsupported-old-hook']) {
        let constructed = 0; const exports: Record<string, any> = {};
        vm.runInNewContext(code, { exports, URL, Buffer,
            require: (id: string) => { assert.equal(id, 'jose'); return { customFetch, createRemoteJWKSet: () => { constructed++; } }; },
        });
        assert.throws(() => exports.createSsoPublicJwks(new URL('https://issuer.example.invalid/jwks')), { code: 'sso_jwks_transport_unavailable' });
        assert.equal(constructed, 0);
    }
});

const pair = crypto.generateKeyPairSync('ed25519');
const key = { ...pair.publicKey.export({ format: 'jwk' }), kid: 'synthetic-key' };
const projected = { ...key, use: 'sig', alg: 'EdDSA' };
const invalid = /Invalid SSO public key set\./;

test('legacy reader publishes only explicit public fields and accepts its exact size boundaries', () => {
    const input = { keys: [{ ...key, key_ops: ['verify'], metadata: { ignored: true } }], ignored: true };
    assert.deepEqual(publicSsoJwks(input), { keys: [projected] });
    assert.equal(input.keys[0].metadata.ignored, true);
    const keys = Array.from({ length: 512 }, (_, index) => ({ ...key, kid: 'key-' + index }));
    assert.equal(publicSsoJwks({ keys }).keys.length, 512);
    assert.throws(() => publicSsoJwks({ keys: [...keys, { ...key, kid: 'overflow' }] }), invalid);
});

test('private members reject the whole set, including unused keys and null private values', () => {
    for (const field of ['d', 'p', 'q', 'dp', 'dq', 'qi', 'oth', 'k', 'priv']) {
        for (const value of ['synthetic-not-a-key', null]) {
            assert.throws(() => publicSsoJwks({ keys: [key, { ...key, kid: 'unused', [field]: value }] }), invalid, field);
        }
    }
});

test('key-input errors retain structured internal reason without raw response data', () => {
    const inputs = [
        ['malformed', { keys: [null] }],
        ['too_large', { keys: Array.from({ length: 513 }, () => key) }],
        ['private_member', { keys: [{ ...key, priv: 'synthetic-secret-marker' }] }],
        ['unsupported_key', { keys: [{ ...key, alg: 'ML-DSA-65' }] }],
    ];
    for (const [code, input] of inputs) assert.throws(() => publicSsoJwks(input), error => {
        assert.equal(error.name, 'SsoPublicJwksError'); assert.equal(error.code, code);
        assert.equal(error.message, 'Invalid SSO public key set.');
        assert.ok(!JSON.stringify(error).includes('synthetic-secret-marker')); return true;
    });
});

test('malformed or ambiguous key sets never reach jose key import', () => {
    for (const input of [null, [], {}, { keys: [] }, { keys: [null] }, { keys: [[]] }, { keys: [key, key] }]) {
        assert.throws(() => publicSsoJwks(input), invalid);
    }
    // The last base64url sextet of a 32-byte value has two unused low bits.
    const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
    const last = alphabet.indexOf(key.x.at(-1));
    const noncanonical = key.x.slice(0, -1) + alphabet[last | 1];
    assert.equal(Buffer.from(noncanonical, 'base64url').toString('base64url'), key.x);
    const bad = [
        { kty: 'AKP' }, { crv: 'Ed448' }, { x: noncanonical }, { x: key.x + '=' }, { x: 'A'.repeat(42) },
        { kid: '' }, { kid: 'x'.repeat(201) }, { kid: 'with space' }, { alg: 'ES256' }, { alg: null },
        { use: 'enc' }, { key_ops: ['sign'] }, { key_ops: ['verify', 'sign'] }, { key_ops: [] }, { key_ops: null },
    ];
    for (const patch of bad) assert.throws(() => publicSsoJwks({ keys: [{ ...key, ...patch }] }), invalid, JSON.stringify(patch));
});

test('public fetch preserves jose signal/headers, uses manual redirects and bounds streamed bytes', async () => {
    const signal = new AbortController().signal, headers = new Headers({ accept: 'application/json' });
    let cancelled = 0, captured;
    const body = new ReadableStream({ start(controller) { controller.enqueue(new Uint8Array(256 * 1024 + 1)); }, cancel() { cancelled++; } });
    const response = new Response(body, { status: 200 });
    await assert.rejects(fetchSsoPublicJwks('https://issuer.invalid/jwks', { signal, headers, method: 'GET', redirect: 'follow' }, async (_url, init) => {
        captured = init; return response;
    }), { name: 'SsoPublicJwksError', code: 'too_large', message: 'Invalid SSO public key set.' });
    assert.equal(captured.signal, signal); assert.equal(captured.headers, headers);
    assert.equal(captured.method, 'GET'); assert.equal(captured.redirect, 'manual');
    assert.equal(captured.dispatcher, undefined); assert.equal(headers.has('authorization'), false);
    assert.equal(cancelled, 1); assert.equal(response.body.locked, false);
    const json = JSON.stringify({ keys: [key] });
    const exact = json + ' '.repeat(256 * 1024 - Buffer.byteLength(json));
    const result = await fetchSsoPublicJwks('https://issuer.invalid/jwks', {}, async () => new Response(exact));
    assert.deepEqual(await result.json(), { keys: [projected] });
});

test('failed HTTP responses are returned without redirect following and their bodies are released', async () => {
    for (const status of [301, 302, 403, 500]) {
        let cancelled = 0;
        const response = new Response(new ReadableStream({ cancel() { cancelled++; } }), {
            status, headers: { location: 'https://other.invalid/private' },
        });
        const result = await fetchSsoPublicJwks('https://issuer.invalid/jwks', {}, async () => response);
        assert.equal(result, response); assert.equal(result.status, status); assert.equal(cancelled, 1);
    }
});

test('invalid UTF-8, JSON, key metadata and empty bodies fail without response-body leakage', async () => {
    for (const value of [new Uint8Array([0xff]), '{', JSON.stringify({ keys: [{ ...key, priv: 'synthetic-private-marker' }] })]) {
        const response = new Response(value);
        await assert.rejects(fetchSsoPublicJwks('https://issuer.invalid/jwks', {}, async () => response), error => {
            assert.equal(error.message, 'Invalid SSO public key set.'); return true;
        });
        assert.equal(response.body.locked, false);
    }
    await assert.rejects(fetchSsoPublicJwks('https://issuer.invalid/jwks', {}, async () => new Response(null)), invalid);
});

test('fetch and body-stream transport failures keep their identity instead of becoming invalid-key errors', async () => {
    const networkError = Object.assign(new Error('synthetic_transport_failure'), { code: 'ECONNRESET' });
    await assert.rejects(fetchSsoPublicJwks('https://issuer.invalid/jwks', {}, async () => { throw networkError; }), error => error === networkError);
    for (const error of [networkError, new DOMException('synthetic_timeout', 'TimeoutError'), new DOMException('synthetic_abort', 'AbortError')]) {
        const response = new Response(new ReadableStream({ start(controller) { controller.error(error); } }));
        await assert.rejects(fetchSsoPublicJwks('https://issuer.invalid/jwks', {}, async () => response), thrown => thrown === error);
        assert.equal(response.body.locked, false);
    }
});

async function serverFixture(handler: http.RequestListener, use: (url: URL) => Promise<void>) {
    const server = http.createServer(handler);
    await new Promise<void>((resolve, reject) => { server.once('error', reject); server.listen(0, '127.0.0.1', resolve); });
    try { return await use(new URL('http://127.0.0.1:' + (server.address() as AddressInfo).port + '/jwks')); }
    finally { server.closeAllConnections(); await new Promise<void>(resolve => server.close(() => resolve())); }
}

test('actual remote resolver retains cache/cooldown and cannot freshen cached keys after rejected input', async t => {
    const jose = await import('jose');
    let now = Date.now(), requests = 0, mode = 'initial';
    t.mock.method(Date, 'now', () => now);
    const extra = crypto.generateKeyPairSync('ed25519');
    const extraKey = { ...extra.publicKey.export({ format: 'jwk' }), kid: 'next-key' };
    async function signed(kid, privateKey) {
        return new jose.SignJWT({ nonce: 'n' }).setProtectedHeader({ alg: 'EdDSA', kid, typ: 'JWT' })
            .setIssuer('https://issuer.invalid').setAudience('videosite').setIssuedAt().setExpirationTime('2h').sign(privateKey);
    }
    const original = await signed(key.kid, pair.privateKey), next = await signed(extraKey.kid, extra.privateKey);
    const verifyOptions = { issuer: 'https://issuer.invalid', audience: 'videosite', algorithms: ['EdDSA'], typ: 'JWT' };
    await serverFixture((req, res) => {
        requests++; assert.equal(req.headers.authorization, undefined);
        res.setHeader('content-type', 'application/json');
        res.end(JSON.stringify(mode === 'invalid' ? { keys: [key, { ...extraKey, priv: 'synthetic-private-marker' }] }
            : { keys: mode === 'updated' ? [key, extraKey] : [key] }));
    }, async url => {
        // No timeout/cache/cooldown options: these are the same jose defaults
        // used by production lib/oidc.js (5s/600s/30s).
        const resolver = createSsoPublicJwks(url);
        await jose.jwtVerify(original, resolver, verifyOptions); assert.equal(requests, 1);
        const first = now;
        now = first + 29999;
        await assert.rejects(jose.jwtVerify(next, resolver, verifyOptions), { code: 'ERR_JWKS_NO_MATCHING_KEY' });
        await jose.jwtVerify(original, resolver, verifyOptions); assert.equal(requests, 1);
        assert.equal(resolver.coolingDown, true);
        mode = 'invalid'; now = first + 30001;
        await assert.rejects(jose.jwtVerify(next, resolver, verifyOptions), invalid); assert.equal(requests, 2);
        assert.deepEqual(resolver.jwks(), { keys: [projected] });
        now = first + 600001;
        assert.equal(resolver.fresh, false);
        await assert.rejects(jose.jwtVerify(original, resolver, verifyOptions), invalid); assert.equal(requests, 3);
        assert.equal(resolver.fresh, false);
        mode = 'updated';
        await jose.jwtVerify(next, resolver, verifyOptions); assert.equal(requests, 4);
        await jose.jwtVerify(original, resolver, verifyOptions); assert.equal(requests, 4);
        assert.equal(resolver.fresh, true);
    });
});

test('actual resolver does not follow a public JWKS redirect and still honors its abort signal', async () => {
    const jose = await import('jose'); let followed = 0, mode = 'redirect';
    await serverFixture((req, res) => {
        if (req.url === '/followed') { followed++; res.end(JSON.stringify({ keys: [key] })); return; }
        if (mode === 'redirect') { res.writeHead(302, { location: '/followed' }); res.end('redirect'); }
        else { res.writeHead(200, { 'content-type': 'application/json' }); res.write('{"keys":['); }
    }, async url => {
        const resolver = jose.createRemoteJWKSet(url, { [jose.customFetch]: fetchSsoPublicJwks, timeoutDuration: 100 });
        await assert.rejects(resolver({ alg: 'EdDSA', kid: key.kid }), /Expected 200 OK/);
        assert.equal(followed, 0); assert.equal(resolver.fresh, false);
        mode = 'stall';
        await assert.rejects(resolver({ alg: 'EdDSA', kid: key.kid }), { code: 'ERR_JWKS_TIMEOUT' });
        assert.equal(resolver.fresh, false); assert.equal(resolver.reloading, false);
    });
});
