import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import vm from 'node:vm';
import crypto from 'node:crypto';
import Redis from 'ioredis';
import ts from 'typescript';

const redisUrl = process.env.DREAMSSO_AUTH_TEST_REDIS_URL;

test('login transaction updates preserve TTL and never recreate ended flows', { skip: !redisUrl }, async t => {
  // This suite runs only in the existing disposable native-test Redis fixture.
  assert.match(redisUrl!, /^redis:\/\/127\.0\.0\.1:\d+\/15$/);
  const redis = new Redis(redisUrl!, { lazyConnect: true, maxRetriesPerRequest: 1 });
  const owned: string[] = [];
  let marker = 0;
  try {
    await redis.connect();
    const source = await readFile(new URL('../src/oidc/transactions.ts', import.meta.url), 'utf8');
    const imports: Record<string, unknown> = {
      'node:crypto': crypto,
      '../redis.js': { redis },
      // Marker allocation is unrelated to Redis SET semantics and is exercised
      // against real PostgreSQL by login-flow.database.test.ts.
      './loginFlow.js': {
        startLoginFlow: async () => String(++marker),
        isLoginFlowGeneration: (value: unknown) => typeof value === 'string' && /^[1-9][0-9]*$/.test(value),
      },
    };
    const exports: Record<string, any> = {};
    vm.runInNewContext(ts.transpileModule(source, { compilerOptions: { target: ts.ScriptTarget.ES2022,
      module: ts.ModuleKind.CommonJS, esModuleInterop: true } }).outputText,
    { exports, require: (name: string) => { assert.ok(Object.hasOwn(imports, name)); return imports[name]; } },
    { filename: 'transactions.ts', timeout: 2000 });
    const create = async () => {
      const id = await exports.createTxn({ clientId: 'fixture-rp' });
      owned.push('txn:' + id);
      return { id, key: 'txn:' + id, txn: await exports.getTxn(id) };
    };

    await t.test('an ordinary update changes the value while retaining the exact expiry', async () => {
      const { id, key, txn } = await create();
      const expiresBefore = await redis.call('PEXPIRETIME', key);
      assert.ok(Number(expiresBefore) > Date.now());
      txn.mfa = { sub: 'synthetic', attempts: 1 };
      await exports.updateTxn(id, txn);
      assert.equal((await exports.getTxn(id)).mfa.attempts, 1);
      assert.equal(await redis.call('PEXPIRETIME', key), expiresBefore);
    });

    await t.test('a delayed update after consumption leaves the key absent', async () => {
      const { id, key, txn } = await create();
      await exports.consumeTxn(id);
      await exports.updateTxn(id, txn);
      assert.equal(await redis.exists(key), 0);
      assert.equal(await redis.pttl(key), -2);
    });

    await t.test('a delayed update after actual Redis expiration cannot create an immortal key', async () => {
      const { id, key, txn } = await create();
      await redis.pexpire(key, 20);
      await new Promise(resolve => setTimeout(resolve, 60));
      assert.equal(await redis.exists(key), 0);
      await exports.updateTxn(id, txn);
      assert.equal(await redis.exists(key), 0);
      assert.equal(await redis.pttl(key), -2);
    });
  } finally {
    if (owned.length) await redis.del(...owned).catch(() => {});
    await redis.quit().catch(() => redis.disconnect());
  }
});
