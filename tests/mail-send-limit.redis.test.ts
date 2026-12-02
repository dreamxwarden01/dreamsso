import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import vm from 'node:vm';
import crypto from 'node:crypto';
import Redis from 'ioredis';
import ts from 'typescript';

const address = process.env.DREAMSSO_AUTH_TEST_REDIS_URL;
const REG = { maximum: 5, windowSeconds: 86_400, backoffs: [0, 60, 120, 180, 240] };
const RESET = { maximum: 3, windowSeconds: 86_400, backoffs: [0, 120, 120] };

test('mail-send reservations retain limits and fence compensation by slot and window', { skip: !address }, async t => {
  assert.match(address!, /^redis:\/\/127\.0\.0\.1:\d+\/15$/);
  const client = new Redis(address!, { lazyConnect: true, maxRetriesPerRequest: 1 });
  const owned: string[] = [];
  const key = (name: string) => { const value = 'mail-limit-test:' + crypto.randomUUID() + ':' + name; owned.push(value); return value; };
  const now = async () => { const [s, us] = await client.time(); return Number(s) * 1000 + Math.floor(Number(us) / 1000); };
  const clearedCooldown = (k: string) => client.hset(k, 'cooldown_until', '0');
  const expectNoRelease = (value: any) => {
    assert.equal(value.released, false); assert.equal(value.retryAfter, null);
    assert.equal(value.canRetry, null); assert.equal(value.remaining, null);
  };
  try {
    await client.connect();
    const source = await readFile(new URL('../src/mailSendLimit.ts', import.meta.url), 'utf8');
    const imports: Record<string, unknown> = { 'node:crypto': crypto, './redis.js': { redis: client } };
    const exports: Record<string, any> = {};
    vm.runInNewContext(ts.transpileModule(source, { compilerOptions: { target: ts.ScriptTarget.ES2022,
      module: ts.ModuleKind.CommonJS, esModuleInterop: true } }).outputText,
    { exports, require: (name: string) => { assert.ok(Object.hasOwn(imports, name), 'Unexpected helper dependency'); return imports[name]; },
      // The actual Lua must use Redis TIME, not a caller's wall clock.
      Date: { now: () => 0 } }, { filename: 'mailSendLimit.ts', timeout: 2000 });
    const reserve = exports.reserveMailSend, release = exports.releaseMailSend;

    const capture = async (k: string, policy = REG) => {
      let command: any[] = [];
      const result = await reserve(k, policy, { eval: async (...args: any[]) => {
        command = args; return (client.eval as any)(...args);
      } });
      return { result, command };
    };

    await t.test('lost first reply followed by the exact Redis command returns the already charged receipt', async () => {
      const k = key('reply-lost'); let once: any, firstState: any, deadline: any;
      const recovered = await reserve(k, REG, { eval: async (...args: any[]) => {
        once = await (client.eval as any)(...args);
        firstState = await client.hgetall(k); deadline = await client.call('PEXPIRETIME', k);
        return (client.eval as any)(...args); // Same encoded operation, not a fresh helper call/UUID.
      } });
      assert.equal(recovered.ok, true); assert.equal(recovered.receipt.windowId, once[4]);
      assert.equal(recovered.remaining, 4); assert.equal(await client.hget(k, 'count'), '1');
      assert.deepEqual(await client.hgetall(k), firstState); assert.equal(await client.call('PEXPIRETIME', k), deadline);
      assert.equal((await release(k, recovered.receipt)).released, true);
    });

    await t.test('exact replay succeeds before the full-window and cooldown checks without rewriting either', async () => {
      const k = key('full-replay'), first = await capture(k); let final = first;
      for (let i = 1; i < 5; i++) { await clearedCooldown(k); final = await capture(k); }
      const before = await client.hgetall(k), deadline = await client.call('PEXPIRETIME', k);
      for (const original of [first, final]) {
        const result = await (client.eval as any)(...original.command);
        assert.equal(result[0], 1); assert.equal(result[4], original.result.receipt.windowId);
        assert.equal(result[2], 0); assert.equal(result[3], 0); assert.ok(result[1] > 86_390);
        assert.deepEqual(await client.hgetall(k), before); assert.equal(await client.call('PEXPIRETIME', k), deadline);
      }
      await release(k, first.result.receipt);
      const remaining = await (client.eval as any)(...final.command);
      assert.equal(remaining[0], 1); assert.equal(remaining[2], 1); assert.equal(remaining[3], 1);
      assert.ok(remaining[1] <= 240); assert.equal(await client.hget(k, 'count'), '4');
    });

    await t.test('a reused reservation ID cannot cross request, policy or window ownership', async () => {
      const k = key('owned-replay'), seconds = Math.floor((await now()) / 1000);
      await client.hset(k, 'first', seconds - 5, 'count', 0, 'last', seconds - 5, 'cooldown_until', 0);
      const original = await capture(k), before = await client.hgetall(k), deadline = await client.call('PEXPIRETIME', k);
      for (const [index, value] of [[3, crypto.randomUUID()], [5, 1000], [6, 6], [8, 61_000]]) {
        const altered = [...original.command]; altered[index as number] = value;
        await assert.rejects((client.eval as any)(...altered), /mail_limit_reservation_mismatch/);
        assert.deepEqual(await client.hgetall(k), before); assert.equal(await client.call('PEXPIRETIME', k), deadline);
      }
      const foreign = key('foreign-window'); await reserve(foreign, REG);
      const receiptField = 'reservation:' + original.result.receipt.reservationId;
      await client.hset(foreign, receiptField, (await client.hget(k, receiptField))!);
      const foreignBefore = await client.hgetall(foreign), replay = [...original.command]; replay[2] = foreign;
      await assert.rejects((client.eval as any)(...replay), /mail_limit_reservation_mismatch/);
      expectNoRelease(await release(foreign, original.result.receipt));
      assert.deepEqual(await client.hgetall(foreign), foreignBefore);
    });

    await t.test('retry repairs only a missing TTL to the original absolute deadline', async () => {
      const k = key('replay-ttl'), original = await capture(k);
      const before = await client.hgetall(k), deadline = await client.call('PEXPIRETIME', k);
      await client.persist(k); assert.equal(await client.pttl(k), -1);
      const replay = await (client.eval as any)(...original.command); assert.equal(replay[0], 1);
      assert.deepEqual(await client.hgetall(k), before); assert.equal(await client.call('PEXPIRETIME', k), deadline);
    });

    await t.test('registration keeps its exact anchored expiry and advertises the exhausted daily window', async () => {
      const k = key('registration'), before = await now();
      let deadline: number | undefined, windowId: string | undefined;
      for (let n = 1; n <= 5; n++) {
        if (n > 1) await clearedCooldown(k); // Synthetic elapsed backoff, never production state.
        const admitted = await reserve(k, REG);
        assert.equal(admitted.ok, true); assert.equal(admitted.remaining, 5 - n);
        assert.equal(admitted.canRetry, n < 5);
        if (n < 5) assert.equal(admitted.nextBackoff, REG.backoffs[n]);
        else assert.ok(admitted.nextBackoff >= 86_390 && admitted.nextBackoff <= 86_400);
        const expiry = Number(await client.call('PEXPIRETIME', k));
        deadline ??= expiry; windowId ??= admitted.receipt.windowId;
        assert.equal(expiry, deadline); assert.equal(admitted.receipt.windowId, windowId);
      }
      assert.ok(Number(await client.hget(k, 'first_ms')) >= before);
      assert.equal(await client.hget(k, 'count'), '5');
      const denied = await reserve(k, REG);
      assert.equal(denied.ok, false); assert.equal(denied.canRetry, false); assert.equal(denied.remaining, 0);
      assert.ok(denied.retryAfter >= 86_390);
      assert.equal(Number(await client.call('PEXPIRETIME', k)), deadline);
    });

    await t.test('public-reset policy remains three slots and a 120-second cooldown', async () => {
      const k = key('reset');
      const first = await reserve(k, RESET);
      assert.equal(first.ok, true); assert.equal(first.nextBackoff, 120); assert.equal(first.remaining, 2);
      const denied = await reserve(k, RESET);
      assert.equal(denied.ok, false); assert.equal(denied.canRetry, true); assert.ok(denied.retryAfter > 118 && denied.retryAfter <= 120);
      await clearedCooldown(k); const second = await reserve(k, RESET);
      assert.equal(second.nextBackoff, 120); assert.equal(second.remaining, 1);
      await clearedCooldown(k); const third = await reserve(k, RESET);
      assert.equal(third.canRetry, false); assert.equal(third.remaining, 0); assert.ok(third.nextBackoff > 86_390);
    });

    await t.test('concurrent requests cannot overrun either the daily cap or the first cooldown', async () => {
      const k = key('cap'), noWait = { maximum: 5, windowSeconds: 60, backoffs: [0, 0, 0, 0, 0] };
      const attempts = await Promise.all(Array.from({ length: 30 }, () => reserve(k, noWait)));
      assert.equal(attempts.filter(r => r.ok).length, 5); assert.equal(await client.hget(k, 'count'), '5');
      assert.equal((await client.hkeys(k)).filter(field => field.startsWith('reservation:')).length, 5);
      const c = key('cooldown');
      const simultaneous = await Promise.all(Array.from({ length: 20 }, () => reserve(c, REG)));
      assert.equal(simultaneous.filter(r => r.ok).length, 1); assert.equal(await client.hget(c, 'count'), '1');
      assert.ok(simultaneous.filter(r => !r.ok).every(r => r.canRetry && r.retryAfter >= 59));
    });

    await t.test('refund is idempotent and cannot erase a later attempt cooldown, including when count reaches zero', async () => {
      const k = key('refund'), first = await reserve(k, REG);
      await clearedCooldown(k); const second = await reserve(k, REG);
      const cooldown = await client.hget(k, 'cooldown_until'), expiry = await client.call('PEXPIRETIME', k);
      const returned = await release(k, first.receipt);
      assert.equal(returned.released, true); assert.equal(returned.remaining, 4); assert.equal(returned.canRetry, true);
      assert.ok(returned.retryAfter > 118 && returned.retryAfter <= 120);
      assert.equal(await client.hget(k, 'cooldown_until'), cooldown);
      const duplicate = await release(k, first.receipt);
      assert.equal(duplicate.released, false); assert.equal(duplicate.canRetry, true); assert.equal(duplicate.remaining, 4);
      assert.ok(duplicate.retryAfter > 118 && duplicate.retryAfter <= 120);
      assert.equal(await client.hget(k, 'count'), '1');
      const last = await release(k, second.receipt);
      assert.equal(last.released, true); assert.equal(await client.hget(k, 'count'), '0');
      assert.equal(await client.call('PEXPIRETIME', k), expiry);
      assert.equal(await client.hget(k, 'window_id'), first.receipt.windowId);
      const denied = await reserve(k, REG);
      assert.equal(denied.ok, false); assert.equal(denied.canRetry, true); assert.ok(denied.retryAfter >= 118);
    });

    await t.test('refunding the final slot returns ordinary cooldown metadata rather than a false day-long block', async () => {
      const k = key('final-refund'); let final: any;
      for (let i = 0; i < 5; i++) { if (i) await clearedCooldown(k); final = await reserve(k, REG); }
      assert.ok(final.nextBackoff > 86_390);
      const returned = await release(k, final.receipt);
      assert.equal(returned.released, true); assert.equal(returned.canRetry, true); assert.equal(returned.remaining, 1);
      assert.ok(returned.retryAfter >= 238 && returned.retryAfter <= 240);
      const denied = await reserve(k, REG); assert.equal(denied.ok, false); assert.ok(denied.retryAfter <= 240);
    });

    await t.test('missing, foreign and duplicate receipts never create or decrement unrelated state', async () => {
      const a = key('a'), b = key('b'), first = await reserve(a, REG), other = await reserve(b, REG);
      const before = await client.hgetall(b);
      expectNoRelease(await release(b, first.receipt)); assert.deepEqual(await client.hgetall(b), before);
      expectNoRelease(await release(b, null)); expectNoRelease(await release(b, { windowId: 'not-a-window', reservationId: 'bad' }));
      await client.del(a); expectNoRelease(await release(a, first.receipt));
      assert.equal(await client.exists(a), 0); assert.equal(await client.pttl(a), -2);
      const refunded = await release(b, other.receipt); assert.equal(refunded.released, true);
      const duplicate = await release(b, other.receipt);
      assert.equal(duplicate.released, false); assert.equal(duplicate.canRetry, true); assert.equal(duplicate.remaining, 5);
      assert.equal(await client.hget(b, 'count'), '0');
    });

    await t.test('lost refund reply returns current ordinary wait and replay cannot subtract a newer admission', async () => {
      const k = key('refund-reply-lost'); let final: any;
      for (let i = 0; i < 5; i++) { if (i) await clearedCooldown(k); final = await reserve(k, REG); }
      assert.ok(final.nextBackoff > 86_390);
      let refundCommand: any[] = [], once: any, afterFirst: any;
      const returned = await release(k, final.receipt, { eval: async (...args: any[]) => {
        refundCommand = args; once = await (client.eval as any)(...args); afterFirst = await client.hgetall(k);
        return (client.eval as any)(...args);
      } });
      assert.equal(once[0], 1); assert.equal(returned.released, false); assert.equal(returned.canRetry, true);
      assert.equal(returned.remaining, 1); assert.ok(returned.retryAfter >= 238 && returned.retryAfter <= 240);
      assert.deepEqual(await client.hgetall(k), afterFirst); assert.equal(await client.hget(k, 'count'), '4');
      await clearedCooldown(k); const newer = await reserve(k, REG); assert.equal(newer.remaining, 0);
      const current = await client.hgetall(k), deadline = await client.call('PEXPIRETIME', k);
      const replay = await (client.eval as any)(...refundCommand);
      assert.equal(replay[0], 0); assert.equal(replay[2], 0); assert.equal(replay[3], 0); assert.ok(replay[1] > 86_390);
      assert.deepEqual(await client.hgetall(k), current); assert.equal(await client.call('PEXPIRETIME', k), deadline);
    });

    await t.test('a missing same-window receipt reports state without repairing or changing storage', async () => {
      const k = key('missing-live-slot'), original = await reserve(k, REG);
      await release(k, original.receipt); await client.persist(k);
      const current = await client.hgetall(k);
      const response = await release(k, original.receipt);
      assert.equal(response.released, false); assert.equal(response.remaining, 5); assert.equal(response.canRetry, true);
      assert.deepEqual(await client.hgetall(k), current); assert.equal(await client.pttl(k), -1);
    });

    await t.test('real expiry and a new window fence a delayed old refund', async () => {
      const k = key('expiry'), first = await reserve(k, RESET);
      await client.pexpire(k, 20); await new Promise(resolve => setTimeout(resolve, 60));
      assert.equal(await client.exists(k), 0);
      const next = await reserve(k, RESET); assert.notEqual(next.receipt.windowId, first.receipt.windowId);
      const state = await client.hgetall(k), expiry = await client.call('PEXPIRETIME', k);
      expectNoRelease(await release(k, first.receipt));
      assert.deepEqual(await client.hgetall(k), state); assert.equal(await client.call('PEXPIRETIME', k), expiry);
    });

    await t.test('an expired anchor without TTL starts a fresh window, while live lost-TTL usage is retained', async () => {
      const k = key('anchor'), first = await reserve(k, RESET), nowMs = await now();
      await client.hset(k, 'first_ms', String(nowMs - 86_401_000), 'first', String(Math.floor(nowMs / 1000) - 86_401));
      await client.persist(k);
      const fresh = await reserve(k, RESET); assert.equal(fresh.ok, true); assert.equal(await client.hget(k, 'count'), '1');
      assert.notEqual(fresh.receipt.windowId, first.receipt.windowId); expectNoRelease(await release(k, first.receipt));
      const expiry = await client.call('PEXPIRETIME', k); await client.persist(k);
      const denied = await reserve(k, RESET); assert.equal(denied.ok, false); assert.equal(await client.hget(k, 'count'), '1');
      assert.equal(await client.call('PEXPIRETIME', k), expiry);
      await client.persist(k); const refunded = await release(k, fresh.receipt);
      assert.equal(refunded.released, true); assert.equal(await client.call('PEXPIRETIME', k), expiry);
    });

    await t.test('legacy hashes retain charged slots and their anchor when adopted and TTL repaired', async () => {
      const k = key('legacy'), seconds = Math.floor((await now()) / 1000);
      await client.hset(k, 'first', String(seconds - 120), 'count', '2', 'last', String(seconds - 50));
      const denied = await reserve(k, REG);
      assert.equal(denied.ok, false); assert.equal(denied.canRetry, true); assert.ok(denied.retryAfter >= 69 && denied.retryAfter <= 70);
      assert.equal(await client.hget(k, 'count'), '2');
      assert.equal(await client.call('PEXPIRETIME', k), (seconds - 120 + 86_400) * 1000);
      await clearedCooldown(k); const fresh = await reserve(k, REG);
      assert.equal(fresh.remaining, 2); await release(k, fresh.receipt); assert.equal(await client.hget(k, 'count'), '2');
      const full = key('legacy-cap'); await client.hset(full, 'first', seconds, 'count', '5', 'last', seconds);
      const cap = await reserve(full, REG); assert.equal(cap.ok, false); assert.equal(cap.canRetry, false);
      assert.equal(await client.hget(full, 'count'), '5'); assert.ok((await client.pttl(full)) > 86_390_000);
    });

    await t.test('legacy removed timestamps keep one wait; corrupt clocks stay bounded without forgetting usage', async () => {
      const k = key('no-last'), seconds = Math.floor((await now()) / 1000);
      await client.hset(k, 'first', seconds - 30, 'count', 1);
      const denied = await reserve(k, REG); assert.equal(denied.ok, false); assert.equal(denied.retryAfter, 60);
      const cooldown = await client.hget(k, 'cooldown_until');
      await reserve(k, REG); assert.equal(await client.hget(k, 'cooldown_until'), cooldown);
      const future = key('future'); await client.hset(future, 'first', seconds + 1_000_000, 'count', 4, 'last', seconds + 1_000_000);
      await client.pexpire(future, 1800_000); const expires = Number(await client.call('PEXPIRETIME', future));
      const repaired = await reserve(future, REG); assert.equal(repaired.ok, false); assert.equal(await client.hget(future, 'count'), '4');
      assert.ok(Math.abs(Number(await client.call('PEXPIRETIME', future)) - expires) <= 2);
    });

    await t.test('old zero-count ghosts recover, but corrupt counters fail closed with a non-renewing expiry', async () => {
      const ghost = key('ghost'); await client.hset(ghost, 'count', 0);
      const fixed = await reserve(ghost, REG); assert.equal(fixed.ok, true); assert.equal(await client.hget(ghost, 'count'), '1');
      assert.ok((await client.pttl(ghost)) > 0);
      for (const invalid of ['hash', 'string']) {
        const k = key('corrupt-' + invalid);
        if (invalid === 'hash') await client.hset(k, 'count', 'invalid'); else await client.set(k, 'invalid');
        if (invalid === 'string') await client.pexpire(k, REG.windowSeconds * 2000);
        await assert.rejects(reserve(k, REG), /mail_limit_invalid_state/);
        const deadline = await client.call('PEXPIRETIME', k); assert.ok(Number(deadline) > await now());
        assert.ok((await client.pttl(k)) <= REG.windowSeconds * 1000);
        await assert.rejects(reserve(k, REG), /mail_limit_invalid_state/);
        assert.equal(await client.call('PEXPIRETIME', k), deadline);
      }
    });

    await t.test('concurrent duplicate compensations return exactly one slot', async () => {
      const k = key('release-race'), first = await reserve(k, RESET);
      const released = await Promise.all(Array.from({ length: 20 }, () => release(k, first.receipt)));
      assert.equal(released.filter(r => r.released).length, 1); assert.equal(await client.hget(k, 'count'), '0');
      assert.ok((await client.pttl(k)) > 0); assert.equal((await reserve(k, RESET)).ok, false);
    });

    await t.test('invalid policy is rejected before touching Redis', async () => {
      const k = key('invalid-policy');
      for (const policy of [{ ...REG, maximum: 0 }, { ...REG, windowSeconds: 0 }, { ...REG, backoffs: [0] }, { ...REG, backoffs: [0, -1, 1, 1, 1] }]) {
        await assert.rejects(reserve(k, policy), /Invalid mail-send policy/);
      }
      assert.equal(await client.exists(k), 0);
    });
  } finally {
    if (owned.length) await client.del(...owned).catch(() => {});
    await client.quit().catch(() => client.disconnect());
  }
});
