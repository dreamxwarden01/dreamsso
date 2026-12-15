import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import ts from 'typescript';
import express from 'express';
import { randomUUID } from 'node:crypto';
import type { AddressInfo } from 'node:net';
import { operationId } from '../../src/pqc/preparedRotation.js';

test('actual SSO key admin routes retain session/role/stepup/CSRF guards and never accept HTTP rotation scope', async t => {
  const filename = new URL('../../src/routes/admin.ts', import.meta.url), text = fs.readFileSync(filename, 'utf8');
  const source = ts.createSourceFile('admin.ts', text, ts.ScriptTarget.Latest, true);
  const functions = new Set(['requireAdmin', 'requireCsrf', 'pqPortalKeyControl','assertDirectoryAdmin','directoryWrite','directoryError','keyMutationFailure','acceptedRotation']);
  const routes = new Set(['/admin/api/keys', '/admin/api/keys/rotate', '/admin/api/account-portal/client-key', '/admin/api/account-portal/rotate-client-key']);
  const nodes = source.statements.filter(statement => {
    if (ts.isClassDeclaration(statement)) return statement.name?.text==='DirectoryAuthError';
    if (ts.isFunctionDeclaration(statement)) return functions.has(statement.name?.text ?? '');
    if (ts.isVariableStatement(statement)) return statement.declarationList.declarations.some(value => ts.isIdentifier(value.name) && value.name.text === 'CSRF_KEY');
    if (!ts.isExpressionStatement(statement) || !ts.isCallExpression(statement.expression)) return false;
    const call = statement.expression;
    if (!ts.isPropertyAccessExpression(call.expression) || call.expression.expression.getText(source) !== 'adminRouter') return false;
    const first = call.arguments[0];
    return !!first && ts.isStringLiteral(first) && (routes.has(first.text) || call.expression.name.text === 'use' && first.text === '/admin/api');
  });
  assert.equal(nodes.length, 16);
  const router = express.Router(), ids: string[] = [], relayActions: string[] = [];
  let role = true, stepup = false, stepupFresh = false, legacy = false, legacyCalls = 0;
  let current: any = { profile: 'pq', issuer: 'sso', anchorEpoch: '1', revision: '1', keys: [], rotation: null };
  const runtime = { adminKeyStatus: async () => current, startRotation: async (...args: any[]) => {
    assert.equal(args.length,3);assert.equal(args[1],null);assert.equal(typeof args[2],'function');await args[2]();ids.push(args[0]); current = { ...current, rotation: { operationId: args[0], phase: 'prepared' } };
  }, peerOrigin: (peer: string) => { assert.equal(peer, 'account'); return 'https://account.example'; } };
  const scope = { adminRouter: router, operationId, currentPqRuntime: () => legacy ? null : runtime,
    loadSession: async (req: express.Request) => req.get('x-fixture-session') === 'yes' ? { sid: 'fixture', userSub: 'subject' } : null,
    hasPerm: async () => role, redis: { get: async () => 'fixture-csrf' },
    getSetting: async () => stepup ? 'true' : 'false', acceptedStepupMethods: async () => ({ accepted: ['fixture'] }),
    isStepupFresh: async () => stepupFresh, stepupSatisfies: (_accepted: unknown, _method: unknown, fresh: boolean) => fresh,
    config: { issuer: 'sso', accountClientId: 'account' },
    applicationTrust: () => ({ signer: async () => ({}), clientVerification: async () => ({ keys: async () => ({}), algorithms: ['ML-DSA-65'], assertCurrent() {} }) }),
    pool: { query: async () => ({ rows: [{ client_id: 'account', jwks_uri: null, jwks: null }] }) },
    s2sFetch: async () => { throw Error('Bare transport must not be accepted by PQ routes'); },
    relayKeyControl: async (input: any) => { relayActions.push(input.action); assert.equal(input.origin, 'https://account.example');
      await input.verification(); return { ...current, issuer: 'account' }; },
    rotateSigningKey: async () => { legacyCalls++; return { kid: 'old', state: 'active', rotated_at: null, rotation: null }; },
  };
  const code = ts.transpileModule(nodes.map(node => node.getText(source)).join('\n'),
    { compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.CommonJS } }).outputText;
  vm.runInNewContext(code, scope);
  const app = express(); app.use(express.json()); app.use(router);
  const server = app.listen(0, '127.0.0.1'); await new Promise<void>(resolve => server.once('listening', resolve));
  t.after(async () => { server.closeAllConnections(); await new Promise<void>(resolve => server.close(() => resolve())); });
  const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  const post = (headers: Record<string, string>, body: any = { operation_id: randomUUID() }) => fetch(base + '/admin/api/keys/rotate', {
    method: 'POST', headers: { 'content-type': 'application/json', ...headers }, body: JSON.stringify(body) });
  const authorized = { 'x-fixture-session': 'yes', 'x-csrf-token': 'fixture-csrf' };
  assert.equal((await post({})).status, 401);
  role = false; assert.equal((await post(authorized)).status, 403); role = true;
  assert.equal((await post({ 'x-fixture-session': 'yes' })).status, 403);
  stepup = true; assert.equal((await post(authorized)).status, 403); stepupFresh = true;
  assert.equal(ids.length, 0);
  assert.equal((await post(authorized, { operation_id: 'invalid' })).status, 400);
  const id = randomUUID(); const started = await post(authorized, { operation_id: id, peers: ['attacker'], purposes: ['key-readiness'] });
  assert.equal(started.status, 202); assert.equal((await started.json()).rotation.operationId, id); assert.deepEqual(ids, [id]);
  assert.equal((await fetch(base + '/admin/api/keys', { headers: authorized })).status, 200); assert.equal(ids.length, 1);
  assert.equal((await fetch(base + '/admin/api/account-portal/client-key', { headers: authorized })).status, 200);
  assert.equal((await fetch(base + '/admin/api/account-portal/rotate-client-key', { method: 'POST',
    headers: { ...authorized, 'content-type': 'application/json' }, body: JSON.stringify({ operation_id: randomUUID(), peers: ['attacker'] }) })).status, 202);
  assert.deepEqual(relayActions, ['status', 'rotate']);
  legacy = true; assert.equal((await post(authorized, {})).status, 200); assert.equal(legacyCalls, 1);
});
