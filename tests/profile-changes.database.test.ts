import assert from 'node:assert/strict';
import test from 'node:test';
import { randomUUID, randomBytes, createHash } from 'node:crypto';
import { chmod, mkdtemp, readFile, realpath, rm, writeFile, link, unlink } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import pg from 'pg';

test('profile snapshots use current authority or a proven scoped login, independently of role versions', async t => {
  const source = process.env.DREAMSSO_ROLE_SYNC_TEST_DATABASE_URL;
  if (!source) throw Error('Use the isolated role-sync database fixture.');
  const url = new URL(source);
  if (url.hostname !== '127.0.0.1' || url.pathname !== '/dreamsso_role_sync_test') throw Error('Only generated loopback fixtures are allowed.');
  process.env.DOTENV_CONFIG_PATH = '/dev/null';
  process.env.DATABASE_URL = source;
  process.env.ACCOUNT_CLIENT_ID = 'portal-fixture';
  process.env.ISSUER = 'https://issuer.example.invalid';
  const { importRpLogins } = await import('../src/rbac/importRpLogin.js');
  const { pool: unusedPool } = await import('../src/db.js');
  const { withRoleTransaction, publishRoleChanges } = await import('../src/rbac/roleChanges.js');
  const { enqueueProfileChanges, currentProfilePayload, profileRecipients, recordRpLogin } = await import('../src/rbac/profileChanges.js');
  const schema = 'profile_changes_' + randomUUID().replaceAll('-', '');
  const admin = new pg.Pool({ connectionString: source, max: 1 });
  const db = new pg.Pool({ connectionString: source, max: 4, options: `-c search_path=${schema},public` });
  const tx = <T>(work: (c: pg.PoolClient) => Promise<T>) => withRoleTransaction(work, db);
  const sub = randomUUID(), email = 'member@example.invalid';
  const payload = (client: string) => currentProfilePayload(db, sub, client);
  const recipients = () => profileRecipients(db, sub);
  const revision = async () => (await db.query('SELECT profile_revision::text FROM identities WHERE sub=$1', [sub])).rows[0].profile_revision;
  const history = async () => (await db.query('SELECT client_id,granted_scopes FROM rp_login_history WHERE user_sub=$1 ORDER BY client_id', [sub])).rows;
  const register = async (id: string, scopes = ['openid','profile','email']) => {
    await db.query(`INSERT INTO oauth_clients(client_id,name,redirect_uris,events_uri,allowed_scopes)
      VALUES($1,$1,'{}','https://rp.example.invalid/events',$2)`, [id, scopes]);
  };
  try {
    await admin.query('CREATE EXTENSION IF NOT EXISTS citext WITH SCHEMA public');
    await admin.query('CREATE EXTENSION IF NOT EXISTS pgcrypto WITH SCHEMA public');
    await admin.query(`CREATE SCHEMA ${schema}`);
    await db.query((await readFile(new URL('../db/schema.sql', import.meta.url), 'utf8')).replace(/^CREATE EXTENSION[^\n]*$/gm, ''));
    await db.query("INSERT INTO identities(sub,display_name,email,email_verified) VALUES($1,'Member',$2,true)", [sub,email]);
    assert.equal(await revision(), '0');
    for (const client of ['live','retired','stale','former','no-catalog','portal-fixture','system','paused','no-uri',
      'current','org','override','denied','vanished','never-logged-in','empty']) await register(client);
    await db.query("UPDATE oauth_clients SET is_system=true WHERE client_id='system'");
    await db.query("UPDATE oauth_clients SET disabled_at=now() WHERE client_id='paused'");
    await db.query("UPDATE oauth_clients SET events_uri=NULL WHERE client_id='no-uri'");
    await db.query("UPDATE oauth_clients SET allowed_scopes='{openid}' WHERE client_id='empty'");

    await t.test('upgrade preserves surviving participant evidence with no guessed scopes and is replay safe', async () => {
      const migration = await readFile(new URL('../db/migrations/013-profile-changes.sql', import.meta.url), 'utf8');
      const sid = randomUUID();
      await db.query(`DROP TABLE rp_login_history; DROP TRIGGER trg_identity_profile_revision ON identities;
        DROP FUNCTION advance_profile_revision(); ALTER TABLE identities DROP COLUMN profile_revision`);
      await db.query(`INSERT INTO sessions(sid,user_sub,token_hash,expires_at,clients)
        VALUES ($1,$2,$3,now()+interval '1 hour','{live,missing,system,stale}')`, [sid,sub,randomBytes(32)]);
      await db.query("UPDATE oauth_clients SET created_at=now()+interval '1 hour' WHERE client_id='stale'");
      await db.query("INSERT INTO rp_retired_sessions(sid,client_id) VALUES($1,'retired')", [sid]);
      await tx(async c => { await c.query(migration);await c.query(migration); });
      assert.equal(await revision(), '0');
      assert.deepEqual(await history(), [{client_id:'live',granted_scopes:[]},{client_id:'retired',granted_scopes:[]}]);
      assert.deepEqual(await recipients(), []);
      await db.query('DELETE FROM sessions');
      assert.equal((await history()).length, 2);
    });

    await t.test('one revision per changed row, including case-only identifiers, with no manual jumps', async () => {
      await assert.rejects(db.query("INSERT INTO identities(sub,display_name,username,profile_revision) VALUES($1,'Other','other',12)", [randomUUID()]), {code:'23514'});
      await assert.rejects(db.query('UPDATE identities SET profile_revision=9 WHERE sub=$1', [sub]), {code:'23514'});
      const mutations = [
        "display_name='Member',password_changed_at=now(),mfa_enabled=true",
        "display_name='Updated',username='Member'",
        "username='member'",
        "email='Member@example.invalid'",
        "email_verified=false",
        "avatar=sub::text||'-0123456789abcdef.webp'",
        'avatar=NULL',
        'email=NULL',
      ];
      for (const [index, mutation] of mutations.entries()) {
        await db.query('UPDATE identities SET ' + mutation + ' WHERE sub=$1', [sub]);
        assert.equal(await revision(), String(index));
      }
      await db.query("UPDATE identities SET email=$2,email_verified=true WHERE sub=$1", [sub,email]);
      assert.equal(await revision(), '8');
    });

    await db.query("INSERT INTO org_roles(slug,label,level) VALUES('member','Member',100)");
    await db.query("INSERT INTO user_org_roles VALUES($1,'member')", [sub]);
    for (const id of ['current','org','override','denied','vanished','never-logged-in','former','empty','paused','no-uri','portal-fixture','system']) {
      await db.query("INSERT INTO app_roles(client_id,role_id,name,level) VALUES($1,2,'Member',100)", [id]);
      await db.query('INSERT INTO app_role_catalogs(client_id,default_role_id) VALUES($1,$2)', [id, id === 'org' ? null : 2]);
    }
    await db.query(`INSERT INTO org_role_app_defaults(role_slug,client_id,app_role_id) VALUES
      ('member','org',2),('member','override',NULL),('member','denied',NULL)`);
    await db.query(`INSERT INTO user_app_role_overrides(user_sub,client_id,app_role_id) VALUES
      ($1,'override',2),($1,'former',NULL),($1,'vanished',404)`, [sub]);

    const fields = { name:'Updated', preferred_username:'member', picture:null };
    const address = { email, email_verified:true };
    await t.test('active grants respect explicit denials and vanished roles, while a seed never implies login', async () => {
      assert.deepEqual(await recipients(), ['current','never-logged-in','org','override']);
      await tx(c => publishRoleChanges(c, ['never-logged-in','empty'], [sub]));
      const rows = (await db.query("SELECT target_client_id,payload FROM event_outbox WHERE kind='account.roles_change' ORDER BY target_client_id")).rows;
      assert.deepEqual(rows[0].payload.profile, {});
      assert.equal(Object.hasOwn(rows[0].payload, 'profile_revision'), false);
      assert.equal(rows[1].payload.profile_revision, '8');
      assert.deepEqual(rows[1].payload.profile, { ...fields,...address });
      await db.query("INSERT INTO user_app_role_overrides(user_sub,client_id,app_role_id) VALUES($1,'never-logged-in',NULL)", [sub]);
      assert.equal(await payload('never-logged-in'), null);
      assert.deepEqual(await recipients(), ['current','org','override']);
    });

    await t.test('historic scope union is bounded by the live registration and cannot regrant a role', async () => {
      for (const client of ['former','portal-fixture','system','no-uri','paused','empty']) {
        await recordRpLogin(db, sub, client, ['openid','profile']);
      }
      await recordRpLogin(db, sub, 'current', ['email']);
      assert.deepEqual((await payload('current'))?.profile, {...fields,...address});
      assert.deepEqual((await payload('former'))?.profile, fields);
      await db.query("UPDATE oauth_clients SET allowed_scopes='{openid,email}' WHERE client_id='former'");
      assert.equal(await payload('former'), null);
      await recordRpLogin(db, sub, 'former', ['email']);
      assert.deepEqual((await payload('former'))?.profile, address);
      assert.equal((await db.query("SELECT app_role_id FROM user_app_role_overrides WHERE user_sub=$1 AND client_id='former'", [sub])).rows[0].app_role_id, null);
      assert.equal((await history()).some(h => ['system','portal-fixture'].includes(h.client_id)), false);
      await Promise.all([recordRpLogin(db,sub,'no-catalog',['profile']),recordRpLogin(db,sub,'no-catalog',['email'])]);
      assert.deepEqual((await payload('no-catalog'))?.profile, {...fields,...address});
      assert.deepEqual(await recipients(), ['current','former','no-catalog','org','override']);
    });

    await t.test('changed scopes filter recipients without trimming authorized snapshots', async () => {
      await db.query("UPDATE oauth_clients SET allowed_scopes='{openid,profile}' WHERE client_id='org'");
      await assert.rejects(tx(async c => {
        assert.equal(await enqueueProfileChanges(c, sub, undefined, []), 0);
        assert.equal(await enqueueProfileChanges(c, sub, 'org', ['email']), 0);
        assert.equal(await enqueueProfileChanges(c, sub, 'former', ['profile']), 0);
        assert.equal(await enqueueProfileChanges(c, sub, undefined, ['email']), 4);
        assert.equal(await enqueueProfileChanges(c, sub, undefined, ['profile']), 4);
        assert.equal(await enqueueProfileChanges(c, sub, undefined, ['profile','email']), 5);
        const { rows } = await c.query(`SELECT payload FROM event_outbox
          WHERE kind='account.identity_change' AND target_client_id='current'`);
        assert.equal(rows.length, 3);
        for (const row of rows) assert.deepEqual(row.payload.profile, {...fields,...address});
        throw Error('end of scope fixture');
      }), /end of scope fixture/);
    });

    await t.test('enqueue and rollback cover the changed identity and all ordered destination snapshots', async () => {
      const outbox = async () => (await db.query(`SELECT target_client_id,payload,version::text FROM event_outbox
        WHERE kind='account.identity_change' ORDER BY sequence`)).rows;
      await assert.rejects(tx(async c => {
        await c.query("UPDATE identities SET display_name='Rollback' WHERE sub=$1", [sub]);
        assert.equal(await enqueueProfileChanges(c, sub), 5);
        throw Error('synthetic abort');
      }), /synthetic abort/);
      assert.equal(await revision(), '8');
      assert.deepEqual(await outbox(), []);
      await tx(async c => {
        await c.query("UPDATE identities SET display_name='Latest' WHERE sub=$1", [sub]);
        assert.equal(await enqueueProfileChanges(c, sub), 5);
      });
      const events = await outbox();
      assert.deepEqual(events.map(e => e.target_client_id), await recipients());
      for (const event of events) {
        assert.equal(event.version, '9');
        assert.deepEqual(event.payload, await payload(event.target_client_id));
        assert.deepEqual(Object.keys(event.payload).sort(), ['profile','profile_revision','sub']);
      }
      assert.equal(await tx(c => enqueueProfileChanges(c,sub,'former')), 1);
      assert.equal(await tx(c => enqueueProfileChanges(c,sub,'never-logged-in')), 0);
      assert.equal((await outbox()).length, 6);
      await db.query("UPDATE oauth_clients SET disabled_at=now() WHERE client_id='former'");
      assert.equal(await payload('former'), null);
    });

    await t.test('disabled and locked identities sync only to prior recipients, deletion always stops delivery', async () => {
      for (const status of ['disabled','locked']) {
        await db.query('UPDATE identities SET status=$2 WHERE sub=$1', [sub,status]);
        assert.deepEqual(await recipients(), ['current','no-catalog']);
        assert.deepEqual((await payload('current'))?.profile, address);
      }
      await db.query("DELETE FROM oauth_clients WHERE client_id='no-catalog'");
      await register('no-catalog');
      assert.equal(await payload('no-catalog'), null);
      await db.query('UPDATE identities SET deleted_at=now() WHERE sub=$1', [sub]);
      assert.deepEqual(await recipients(), []);
      assert.equal(await revision(), '9');
    });

    await t.test('private history preview binds a single registered destination and never sends on replay', async () => {
      const client = 'legacy-rp', ids = [randomUUID(),randomUUID()];
      await register(client,['openid','profile']);
      await db.query(`INSERT INTO identities(sub,display_name,email,email_verified,status) VALUES
        ($1,'Legacy member','first@example.invalid',true,'active'),($2,'Legacy member','second@example.invalid',true,'locked')`, ids);
      const directory = await mkdtemp(join(await realpath(tmpdir()),'profile-evidence-'));
      const file = join(directory,'subjects.txt'), manifest = join(directory,'attestation.json');
      const registered = (await db.query(`SELECT to_char(created_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS stamp
        FROM oauth_clients WHERE client_id=$1`, [client])).rows[0].stamp;
      const stage = async (subjects = ids, extra: Record<string, unknown> = {}) => {
        const text = subjects.join('\n')+'\n';
        await writeFile(file,text,{mode:0o600});
        await writeFile(manifest,JSON.stringify({v:1,source:'verified_successful_oidc_logins',issuer:process.env.ISSUER,
          client_id:client,registered_at:registered,granted_scopes:['profile','email'],
          subjects_sha256:createHash('sha256').update(text).digest('hex'),...extra})+'\n',{mode:0o600});
      };
      const run = (confirm?: string) => importRpLogins(db,client,directory,confirm);
      const evidence = async () => (await db.query('SELECT granted_scopes FROM rp_login_history WHERE client_id=$1',[client])).rows;
      const deliveries = async () => (await db.query(`SELECT target_client_id,payload FROM event_outbox
        WHERE kind='account.identity_change' AND payload->>'sub'=ANY($1::text[]) ORDER BY sequence`, [ids])).rows;
      try {
        for (const extra of [
          {issuer:'https://elsewhere.example.invalid'}, {client_id:'current'}, {registered_at:'1970-01-01T00:00:00.000000Z'},
          {source:'role_assignment'}, {granted_scopes:[]}, {granted_scopes:['email']}, {granted_scopes:['profile','unknown']},
          {subjects_sha256:'0'.repeat(64)}, {email:'not-allowed@example.invalid'},
        ]) {
          await stage(ids,extra);
          await assert.rejects(run(),/login_evidence_invalid/);
        }
        for (const subjects of [[ids[0],ids[0]],['A'+ids[0].slice(1)],[ids[0],randomUUID()],[sub]]) {
          await stage(subjects);
          await assert.rejects(run(),/login_evidence_invalid/);
        }
        await stage();
        await chmod(file,0o644);
        await assert.rejects(run());
        await chmod(file,0o600);
        const alias = join(directory,'alias');
        await link(file,alias);await assert.rejects(run());await unlink(alias);
        await chmod(directory,0o755);await assert.rejects(run());await chmod(directory,0o700);
        const preview = await run();
        assert.equal(preview.mode,'preview');assert.equal(preview.additions,2);assert.equal(preview.enqueued,0);
        assert.match(preview.confirmation,/^[0-9a-f]{64}$/);
        assert.ok(ids.every(id => !JSON.stringify(preview).includes(id)));
        assert.deepEqual(await evidence(),[]);assert.deepEqual(await deliveries(),[]);
        await assert.rejects(run('1'.repeat(64)),/login_evidence_invalid/);
        await stage(ids.slice(0,1));
        await assert.rejects(run(preview.confirmation),/login_evidence_invalid/);
        await stage();
        await db.query("UPDATE oauth_clients SET disabled_at=now() WHERE client_id=$1",[client]);
        await assert.rejects(run(preview.confirmation),/login_evidence_invalid/);
        await db.query("UPDATE oauth_clients SET disabled_at=NULL WHERE client_id=$1",[client]);
        await assert.rejects(run(preview.confirmation),/login_evidence_invalid/);
        const { confirmation } = await run();
        await db.query("ALTER TABLE event_outbox ADD CONSTRAINT refuse_fixture CHECK (target_client_id <> 'legacy-rp')");
        try { await assert.rejects(run(confirmation),{code:'23514'}); }
        finally { await db.query('ALTER TABLE event_outbox DROP CONSTRAINT refuse_fixture'); }
        assert.deepEqual(await evidence(),[]);
        const results = await Promise.all([run(confirmation),run(confirmation)]);
        assert.deepEqual(results.map(r=>r.enqueued).sort(),[0,2]);
        assert.deepEqual(await evidence(),ids.map(()=>({granted_scopes:['profile']})));
        assert.equal((await run(confirmation)).unchanged,2);
        assert.equal((await deliveries()).length,2);
        for (const r of await deliveries()) {
          assert.equal(r.target_client_id,client);
          assert.deepEqual(r.payload.profile,{name:'Legacy member', picture:null});
        }
        await db.query("UPDATE oauth_clients SET allowed_scopes='{openid,profile,email}' WHERE client_id=$1",[client]);
        await assert.rejects(run(confirmation),/login_evidence_invalid/);
        assert.equal((await deliveries()).length,2);
        assert.equal((await run((await run()).confirmation)).enqueued,2);
        assert.deepEqual(await evidence(),ids.map(()=>({granted_scopes:['profile','email']})));
        assert.equal((await deliveries()).length,4);
      } finally { await rm(directory,{recursive:true,force:true}); }
    });
  } finally {
    await db.end();await unusedPool.end();
    await admin.query(`DROP SCHEMA IF EXISTS ${schema} CASCADE`);await admin.end();
  }
});
