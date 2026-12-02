import test from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID, randomBytes } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import pg from 'pg';

function deferred<T = void>() {
  let resolve!: (value: T) => void;
  return { promise: new Promise<T>(yes => { resolve = yes; }), resolve };
}

test('mail quota compensation follows confirmed SQL outcomes and late real Redis settlement', async t => {
  const source = process.env.DREAMSSO_ROLE_SYNC_TEST_DATABASE_URL;
  const redisSource = process.env.DREAMSSO_AUTH_TEST_REDIS_URL;
  if (!source || !redisSource) throw Error('Generated local PostgreSQL and Redis fixtures required.');
  const url = new URL(source), redisUrl = new URL(redisSource);
  if (url.hostname !== '127.0.0.1' || url.pathname !== '/dreamsso_role_sync_test'
    || redisUrl.hostname !== '127.0.0.1' || redisUrl.pathname !== '/15') throw Error('Only generated loopback fixtures allowed.');
  const schema = 'mail_compensation_' + randomUUID().replaceAll('-', '');
  const admin = new pg.Pool({ connectionString: source, max: 2 });
  url.searchParams.set('options', `-c search_path=${schema},public`);
  process.env.DOTENV_CONFIG_PATH = '/dev/null'; process.env.DATABASE_URL = url.href; process.env.REDIS_URL = redisSource;
  process.env.KEY_ENCRYPTION_KEY = randomBytes(32).toString('hex');
  process.env.ISSUER = 'https://mail-compensation.example.invalid';
  const { pool } = await import('../src/db.js');
  const { redis } = await import('../src/redis.js');
  const { withRoleTransaction } = await import('../src/rbac/roleChanges.js');
  const { createInvitation } = await import('../src/invitations.js');
  const { queueInvitationMail } = await import('../src/invitationMail.js');
  const { reserveRegistrationSend, releaseRegistrationSend } = await import('../src/registration.js');
  const { issueEmailChange, getEmailChangeState } = await import('../src/emailChange.js');
  const { watchMailReservation, settleMailReservationCleanup } = await import('../src/mailReservationCleanup.js');
  const owned = new Set<string>(), gates: Array<() => void> = [];
  const actualEval = redis.eval.bind(redis);
  let created = false;
  const mailbox = (prefix = 'recipient') => `${prefix}-${randomUUID()}@example.invalid`;
  const own = (email: string) => { const key = 'reg:rl:' + email.toLowerCase(); owned.add(key); return key; };
  const count = async (email: string) => Number(await redis.hget(own(email), 'count'));
  const privateFree = (value: unknown) => assert.ok(!/sendReceipt|reservationId|windowId/.test(JSON.stringify(value)));
  const actor = randomUUID();
  const user = async () => {
    const sub = randomUUID(), email = mailbox('current');
    await pool.query(`INSERT INTO identities(sub,username,display_name,email,email_verified,password_hash)
      VALUES($1,$2,'Fixture member',$3,true,'synthetic-password-hash')`, [sub, 'member_' + sub.slice(0, 8), email]);
    await pool.query("INSERT INTO user_org_roles(user_sub,org_role_slug) VALUES($1,'member')", [sub]);
    return sub;
  };
  const queue = async (db: pg.PoolClient, email: string) => {
    own(email);
    const made = await createInvitation(db, actor, { request_id: randomUUID(), role_slug: 'member', email, delivery: 'email', validity_hours: 72 });
    const queued = await queueInvitationMail(db, made.invitation, { actorSub: actor, requestId: randomUUID() });
    privateFree(queued);
    return queued;
  };
  type Mode = 'commit_lost' | 'rollback_lost' | 'commit_rollback';
  function transport(mode: Mode) {
    const releases: Array<boolean | undefined> = [];
    const database = { connect: async () => {
      const client = await pool.connect();
      return {
        query: async (sql: any, values?: any) => {
          if (sql === 'COMMIT' && mode === 'commit_lost') {
            await client.query('COMMIT'); throw Object.assign(Error('Synthetic commit reply lost'), { code: 'ECONNRESET' });
          }
          if (sql === 'COMMIT' && mode === 'commit_rollback') return client.query('ROLLBACK');
          if (sql === 'ROLLBACK' && mode === 'rollback_lost') {
            await client.query('ROLLBACK'); throw Object.assign(Error('Synthetic rollback reply lost'), { code: 'ECONNRESET' });
          }
          return client.query(sql, values);
        },
        release: (discard?: boolean) => { releases.push(discard); client.release(discard); },
      };
    } } as unknown as pg.Pool;
    return { database, releases };
  }
  const sqlCount = async (table: 'invitation_codes' | 'invitation_mail_jobs', email: string) => Number(
    (await pool.query(`SELECT count(*)::int AS n FROM ${table} WHERE ${table === 'invitation_codes' ? 'bound_email' : 'email'}=$1`, [email])).rows[0].n);
  const expectRefunded = async (email: string) => {
    await settleMailReservationCleanup(); assert.equal(await count(email), 0);
    assert.ok((await redis.pttl(own(email))) > 0);
    const retry = await reserveRegistrationSend(email);
    assert.equal(retry.ok, false); if (!retry.ok) assert.ok(retry.retryAfter > 0 && retry.canRetry);
  };

  try {
    await admin.query('CREATE EXTENSION IF NOT EXISTS citext WITH SCHEMA public');
    await admin.query('CREATE EXTENSION IF NOT EXISTS pgcrypto WITH SCHEMA public');
    await admin.query(`CREATE SCHEMA ${schema}`); created = true;
    await pool.query((await readFile(new URL('../db/schema.sql', import.meta.url), 'utf8')).replace(/^CREATE EXTENSION[^\n]*$/gm, ''));
    await pool.query("INSERT INTO org_roles(slug,label,level) VALUES('admin','Fixture admin',10),('member','Fixture member',100)");
    await pool.query("INSERT INTO identities(sub,username,display_name) VALUES($1,'fixture_admin','Fixture admin')", [actor]);
    await pool.query("INSERT INTO user_org_roles(user_sub,org_role_slug) VALUES($1,'admin')", [actor]);
    for (const permission of ['org.invites.create', 'org.invites.view', 'org.invites.void']) {
      await pool.query("INSERT INTO role_permissions(role_slug,perm_key,effect) VALUES('admin',$1,'grant')", [permission]);
    }
    for (const permission of ['profile.email.add', 'profile.email.change']) {
      await pool.query("INSERT INTO role_permissions(role_slug,perm_key,effect) VALUES('member',$1,'grant')", [permission]);
    }
    await pool.query("INSERT INTO settings(key,value) VALUES('enable_registration','true'),('default_org_role','member')");

    await t.test('actual invitation INSERT failure returns its slot after rollback while preserving cooldown', async () => {
      const email = mailbox('reject-job'); own(email);
      await pool.query("ALTER TABLE invitation_mail_jobs ADD CONSTRAINT fixture_reject_job CHECK(email NOT LIKE 'reject-job-%') NOT VALID");
      try { await assert.rejects(withRoleTransaction(db => queue(db, email), pool)); }
      finally { await pool.query('ALTER TABLE invitation_mail_jobs DROP CONSTRAINT fixture_reject_job'); }
      assert.equal(await sqlCount('invitation_codes', email), 0); assert.equal(await sqlCount('invitation_mail_jobs', email), 0);
      await expectRefunded(email);
    });

    await t.test('committed invitation work stays charged and its public queue result has no receipt', async () => {
      const email = mailbox(); const result = await withRoleTransaction(db => queue(db, email), pool);
      await settleMailReservationCleanup(); assert.equal(result.queued, true); privateFree(result);
      assert.equal(await count(email), 1); assert.equal(await sqlCount('invitation_mail_jobs', email), 1);
      const job = (await pool.query('SELECT state FROM invitation_mail_jobs WHERE id=$1', [result.jobId])).rows[0];
      assert.equal(job.state, 'queued'); // No provider dispatch occurs in this fixture.
    });

    await t.test('an actual committed job with a lost COMMIT response is never refunded', async () => {
      const email = mailbox(), wrapped = transport('commit_lost');
      await assert.rejects(withRoleTransaction(db => queue(db, email), wrapped.database), /commit reply lost/);
      await settleMailReservationCleanup();
      assert.equal(await count(email), 1); assert.equal(await sqlCount('invitation_mail_jobs', email), 1);
    });

    await t.test('acknowledged ROLLBACK response to COMMIT is compensated, but unconfirmed rollback is retained', async () => {
      const known = mailbox(), acknowledged = transport('commit_rollback');
      await assert.rejects(withRoleTransaction(db => queue(db, known), acknowledged.database), /transaction_rolled_back/);
      assert.equal(await sqlCount('invitation_mail_jobs', known), 0); await expectRefunded(known);
      const unknown = mailbox(), lost = transport('rollback_lost');
      await assert.rejects(withRoleTransaction(async db => { await queue(db, unknown); throw Error('Synthetic operation failed'); }, lost.database));
      await settleMailReservationCleanup(); assert.equal(await sqlCount('invitation_mail_jobs', unknown), 0);
      assert.equal(await count(unknown), 1); assert.deepEqual(lost.releases, [true]);
    });

    await t.test('email-change INSERT failure restores revision and quota; a committed operation retains its slot privately', async () => {
      const sub = await user(), rejected = mailbox('reject-change'); own(rejected);
      await pool.query("ALTER TABLE email_change_operations ADD CONSTRAINT fixture_reject_change CHECK(new_email NOT LIKE 'reject-change-%') NOT VALID");
      try { await assert.rejects(issueEmailChange(sub, 'change', rejected, { requestId: randomUUID(), expectedRevision: '0' }, pool)); }
      finally { await pool.query('ALTER TABLE email_change_operations DROP CONSTRAINT fixture_reject_change'); }
      assert.equal((await getEmailChangeState(sub, pool))!.revision, '0');
      assert.equal((await getEmailChangeState(sub, pool))!.pending, null); await expectRefunded(rejected);
      const target = mailbox(); own(target);
      const result = await issueEmailChange(sub, 'change', target, { requestId: randomUUID(), expectedRevision: '0' }, pool);
      assert.ok(result.sendReceipt); assert.equal(await count(target), 1);
      privateFree(await getEmailChangeState(sub, pool));
    });

    await t.test('email-change ambiguous COMMIT retains quota for its actually committed operation', async () => {
      const sub = await user(), target = mailbox(); own(target);
      await assert.rejects(issueEmailChange(sub, 'change', target, { requestId: randomUUID(), expectedRevision: '0' }, transport('commit_lost').database));
      await settleMailReservationCleanup(); assert.equal(await count(target), 1);
      assert.equal((await getEmailChangeState(sub, pool))!.pending!.new_email, target);
    });

    await t.test('real email-change deadline rolls back SQL and compensates Redis admission that completes later', async () => {
      const sub = await user(), target = mailbox(), k = own(target), entered = deferred(), dispatch = deferred();
      gates.push(() => dispatch.resolve()); let blocked = false;
      (redis as any).eval = (...args: any[]) => {
        if (!blocked && args[2] === k && String(args[0]).includes('mail_limit_reservation_mismatch')) {
          blocked = true; entered.resolve(); return dispatch.promise.then(() => (actualEval as any)(...args));
        }
        return (actualEval as any)(...args);
      };
      const issuing = issueEmailChange(sub, 'change', target, { requestId: randomUUID(), expectedRevision: '0' }, pool);
      const rejection = assert.rejects(issuing, (error: any) => error.code === 'email_change_unavailable' && error.status === 503);
      await entered.promise; await rejection;
      assert.equal((await getEmailChangeState(sub, pool))!.revision, '0'); assert.equal(await redis.exists(k), 0);
      let drained = false; const cleanup = settleMailReservationCleanup().then(() => { drained = true; });
      await new Promise(resolve => setImmediate(resolve)); assert.equal(drained, false);
      dispatch.resolve(); await cleanup; (redis as any).eval = actualEval;
      await expectRefunded(target);
    });

    await t.test('actual invitation queue deadline tracks its real admission after SQL rollback', async () => {
      const target = mailbox(), k = own(target), entered = deferred(), dispatch = deferred();
      gates.push(() => dispatch.resolve()); let blocked = false;
      (redis as any).eval = (...args: any[]) => {
        if (!blocked && args[2] === k && String(args[0]).includes('mail_limit_reservation_mismatch')) {
          blocked = true; entered.resolve(); return dispatch.promise.then(() => (actualEval as any)(...args));
        }
        return (actualEval as any)(...args);
      };
      const issuing = withRoleTransaction(db => queue(db, target), pool);
      const rejection = assert.rejects(issuing, (error: any) => error.code === 'invitation_unavailable' && error.status === 503);
      await entered.promise; await rejection;
      assert.equal(await sqlCount('invitation_codes', target), 0); assert.equal(await sqlCount('invitation_mail_jobs', target), 0);
      assert.equal(await redis.exists(k), 0);
      dispatch.resolve(); await settleMailReservationCleanup(); (redis as any).eval = actualEval;
      await expectRefunded(target);
    });

    await t.test('lost Redis reply and an exact command retry still reveal the old slot for rollback compensation', async () => {
      const sub = await user(), target = mailbox(), k = own(target), admitted = deferred(), reply = deferred();
      gates.push(() => reply.resolve()); let intercepted = false;
      (redis as any).eval = async (...args: any[]) => {
        if (!intercepted && args[2] === k && String(args[0]).includes('mail_limit_reservation_mismatch')) {
          intercepted = true;
          await (actualEval as any)(...args); // Redis committed the admission; its reply was lost.
          admitted.resolve(); await reply.promise;
          return (actualEval as any)(...args); // Transport retries the same encoded command.
        }
        return (actualEval as any)(...args);
      };
      const issuing = issueEmailChange(sub, 'change', target, { requestId: randomUUID(), expectedRevision: '0' }, pool);
      const rejected = assert.rejects(issuing, (error: any) => error.code === 'email_change_unavailable');
      await admitted.promise;
      const originalWindow = await redis.hget(k, 'window_id'), cooldown = await redis.hget(k, 'cooldown_until');
      await rejected; assert.equal(await count(target), 1);
      assert.equal((await getEmailChangeState(sub, pool))!.pending, null);
      reply.resolve(); await settleMailReservationCleanup(); (redis as any).eval = actualEval;
      await expectRefunded(target);
      assert.equal(await redis.hget(k, 'window_id'), originalWindow);
      assert.equal(await redis.hget(k, 'cooldown_until'), cooldown);
    });

    await t.test('a late rollback receipt cannot subtract a later window or the reused SQL connection scope', async () => {
      const target = mailbox(), k = own(target), reply = deferred<any>(); gates.push(() => reply.resolve(null));
      const first = await reserveRegistrationSend(target); assert.equal(first.ok, true);
      if (!first.ok) throw Error('Expected first synthetic reservation');
      let previousConnection: pg.PoolClient | undefined;
      await assert.rejects(withRoleTransaction(async db => {
        previousConnection = db;
        watchMailReservation(db, reply.promise, value => value?.ok ? () => releaseRegistrationSend(target, value.receipt) : null);
        throw Error('Synthetic caller timeout');
      }, pool));
      await redis.del(k);
      const queued = await withRoleTransaction(db => { assert.equal(db, previousConnection); return queue(db, target); }, pool);
      assert.equal(queued.queued, true);
      const afterNew = await redis.hgetall(k);
      reply.resolve(first); await settleMailReservationCleanup();
      assert.deepEqual(await redis.hgetall(k), afterNew); assert.equal(await count(target), 1);
    });
  } finally {
    gates.forEach(release => release()); (redis as any).eval = actualEval;
    await settleMailReservationCleanup();
    if (owned.size) await redis.del(...owned).catch(() => {});
    await redis.quit().catch(() => redis.disconnect()); await pool.end().catch(() => {});
    if (created) await admin.query(`DROP SCHEMA ${schema} CASCADE`);
    await admin.end();
  }
});
