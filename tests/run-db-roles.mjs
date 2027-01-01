// Real PostgreSQL role, startup and release-job tests. No deployment URLs or
// archives are accepted. Cluster-wide roles require a fresh cluster per case.
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { randomBytes, randomUUID } from 'node:crypto';
import { cp, mkdtemp, readFile, realpath, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';

const context = process.env.DREAMSSO_TEST_DOCKER_CONTEXT || 'orbstack';
const image = 'postgres:17-alpine@sha256:742f40ea20b9ff2ff31db5458d127452988a2164df9e17441e191f3b72252193';
const database = 'sso_role_lab';
const base = process.cwd();
const cli = path.join(base, 'dist/scripts/migrate.js');
const admin = 'fixture_admin', runtime = 'dreamsso_runtime', migrator = 'dreamsso_migrator';
let stage = 'preparation';

for (const key of Object.keys(process.env)) {
  if (/^(PG[A-Z_]+|POSTGRES_.+|DREAMSSO_.+|PQC_.+|DATABASE_URL|REDIS_URL|KEY_ENCRYPTION_KEY|MIGRATIONS_DIR)$/.test(key))
    delete process.env[key];
}
process.env.DOTENV_CONFIG_PATH = '/dev/null';
const { default: pg } = await import('pg');
const { verifySchema, runMigrations } = await import('../dist/db/migrations.js');
const { legacyDatabaseTarget } = await import('../dist/setup/database.js');
const { startLoginFlow, assertLoginFlow } = await import('../dist/oidc/loginFlow.js');
const { invalidateClientSessions } = await import('../dist/rootReplacement.js');

// Never print subprocess output, argument lists, connection strings or SQL.
async function capture(binary, args, options = {}, input) {
  const proc = spawn(binary, args, { ...options, stdio: 'pipe' });
  let text = '';
  for (const pipe of [proc.stdout, proc.stderr]) pipe.on('data', bytes => { text += bytes.toString(); });
  proc.stdin.on('error', () => {});
  proc.stdin.end(input);
  const code = await new Promise((resolve, reject) => {
    proc.once('error', reject);
    proc.once('close', resolve);
  });
  return { code, text };
}

async function docker(args, input, success = true) {
  const result = await capture('docker', ['--context', context, ...args], {}, input);
  assert.equal(result.code === 0, success);
  return result.text.trim();
}

async function deny(client, sql) {
  await assert.rejects(client.query(sql), err => err.code === '42501');
}

async function exerciseBusinessAccess(app,dba,sub,generation) {
  await app.query("INSERT INTO org_roles(slug,label) VALUES ('member','Member'),('staff','Staff')");
  await app.query("INSERT INTO user_org_roles(user_sub,org_role_slug) VALUES ($1,'member')",[sub]);
  await app.query(`INSERT INTO user_org_roles(user_sub,org_role_slug) VALUES ($1,'staff')
    ON CONFLICT (user_sub) DO UPDATE SET org_role_slug=EXCLUDED.org_role_slug`,[sub]);
  assert.equal((await app.query('SELECT org_role_slug FROM user_org_roles WHERE user_sub=$1 FOR SHARE',[sub])).rows[0].org_role_slug,'staff');
  const audit=await app.query(`INSERT INTO org_audit_log(actor_sub,actor_label,target_sub,action)
    VALUES ($1,'Fixture',$1,'user.role_change') RETURNING id`,[sub]);
  assert.equal((await app.query('UPDATE org_audit_log SET cleared_at=now(),cleared_by=$1 WHERE id=$2',
    [sub,audit.rows[0].id])).rowCount,1);
  await deny(app,"UPDATE org_audit_log SET action='changed'");
  await deny(app,'DELETE FROM org_audit_log');

  // The device page is backed by active sessions. The legacy device cookie
  // table remains inaccessible. Only the DBA fixture seeds old refresh tokens.
  const client='fixture-rp';
  await app.query("INSERT INTO oauth_clients(client_id,name,redirect_uris) VALUES ($1,'Fixture',ARRAY['https://rp.example/callback'])",[client]);
  const session=await app.query(`INSERT INTO sessions(user_sub,token_hash,login_flow_generation,user_agent,clients,expires_at)
    VALUES ($1,$2,$3,'Fixture device',ARRAY[$4::text],now()+interval '1 hour') RETURNING sid`,
    [sub,randomBytes(32),generation,client]);
  const sid=session.rows[0].sid;
  await deny(app,'SELECT cookie_hash FROM devices');
  await dba.query(`INSERT INTO refresh_tokens(user_sub,client_id,sid,token_hash,expires_at)
    VALUES ($1,$2,$3,$4,now()+interval '1 hour')`,[sub,client,sid,randomBytes(32)]);
  await deny(app,'SELECT token_hash FROM refresh_tokens');
  await deny(app,'UPDATE refresh_tokens SET expires_at=now()');
  const db=await app.connect();
  try {
    await db.query('BEGIN');
    assert.equal(await invalidateClientSessions(db,client),1);
    await db.query('COMMIT');
  } finally { db.release(true); }
  assert.equal((await app.query('SELECT 1 FROM refresh_tokens WHERE client_id=$1 AND revoked_at IS NOT NULL',[client])).rowCount,1);
  assert.equal((await app.query("SELECT 1 FROM event_outbox WHERE target_client_id=$1 AND kind='logout'",[client])).rowCount,1);
  assert.equal((await app.query('SELECT 1 FROM rp_retired_sessions WHERE sid=$1 AND client_id=$2',[sid,client])).rowCount,1);
  assert.equal((await app.query('DELETE FROM sessions WHERE user_sub=$1 AND sid=$2',[sub,sid])).rowCount,1);
  await app.query('SELECT * FROM invitation_requests FOR UPDATE');
  await app.query('SELECT * FROM processed_events_v2_wire FOR UPDATE');
  await deny(app,"UPDATE processed_events_v2_wire SET payload_digest=decode('00','hex')");
}

async function cluster(fresh) {
  const scenario = fresh ? 'new installation' : 'existing installation';
  const set = label => { stage = scenario + ' / ' + label; };
  set('start');
  const name = 'dreamsso-role-split-' + randomUUID();
  const directory = await mkdtemp(path.join(await realpath(tmpdir()), 'dreamsso-role-split-'));
  const secrets = Object.fromEntries([admin, runtime, migrator].map(user => [user, randomBytes(24).toString('hex')]));
  const stub = path.join(directory, 'postgres.env');
  let created = false;
  try {
    await cp(path.join(base, 'db'), path.join(directory, 'db'), { recursive: true });
    await writeFile(stub, `POSTGRES_DB=${database}\nPOSTGRES_USER=${admin}\nPOSTGRES_PASSWORD=${secrets[admin]}\n`, {mode:0o600});
    await docker(['create', '--platform', 'linux/amd64', '--name', name, '--env-file', stub,
      '--restart', 'no', '--label', 'dreamsso.scope=role-split-test', '--log-driver', 'none',
      '--tmpfs', '/var/lib/postgresql/data:rw,size=512m', '--memory', '768m', '--cpus', '1',
      '--publish', '127.0.0.1::5432', image]);
    created = true;
    await docker(['start', name]);
    const address = await docker(['port', name, '5432/tcp']);
    const port = /^127\.0\.0\.1:(\d+)$/.exec(address)?.[1];
    assert.ok(port);
    const url = role => `postgresql://${role}:${secrets[role]}@127.0.0.1:${port}/${database}`;
    const pool = role => new pg.Pool({ connectionString: url(role), max: 1, connectionTimeoutMillis: 2500 });
    const roleScript = await readFile(path.join(directory, 'db/ops/bootstrap-roles.sql'));
    const provision = (target = database, ok = true) => docker(['exec','-i',name,'psql','-X',
      '-v','ON_ERROR_STOP=1','-v','target_database='+target,'-U',admin,'-d',database,'-f','-'],roleScript,ok);
    const files = {};
    for (const role of [admin, runtime, migrator]) {
      files[role] = path.join(directory, role + '.url');
      await writeFile(files[role],url(role),{mode:0o400});
    }
    const job = async (flag, expected = 'ready', role = migrator) => {
      const result = await capture(process.execPath,[cli,flag],{ cwd:directory,env:{
        DREAMSSO_DB_MODE:'split',DREAMSSO_MIGRATION_URL_FILE:files[role],
      } });
      assert.ok(!Object.values(secrets).some(secret => result.text.includes(secret)));
      const report=JSON.parse(result.text.trim().split('\n').find(line=>line.startsWith('{')));
      if (expected==='ready') {
        assert.equal(result.code,0);
        assert.equal(report.status,'ready');
        assert.equal(report.mode,flag.slice(2));
      } else {
        assert.equal(result.code,1);
        assert.equal(report.status,'stopped');
        assert.equal(report.reason,expected);
      }
      return report;
    };
    const candidate = async (db, ok) => {
      process.chdir(directory);
      try {
        if (ok) await verifySchema(db);
        else await assert.rejects(verifySchema(db));
      } finally { process.chdir(base); }
    };

    const initial = pool(admin);
    try {
      set('readiness');
      for (let attempt=0; ; attempt++) {
        try { await initial.query('SELECT 1'); break; }
        catch (error) { if (attempt>=119) throw error; await delay(250); }
      }
      delete process.env.DREAMSSO_DB_MODE;
      set('prepare');
      await initial.query('CREATE EXTENSION citext; CREATE EXTENSION pgcrypto');
      assert.deepEqual(await legacyDatabaseTarget(initial),{empty:true});
      if (!fresh) {
        await initial.query(await readFile(path.join(directory,'db/schema.sql'),'utf8'));
        await runMigrations({strict:true,pool:initial});
        await initial.query("INSERT INTO settings (key,value) VALUES ('preserved','present')");
        await verifySchema(initial);
      }
    } finally { await initial.end(); }

    set('provision and repeat');
    await provision('unrelated_database',false);
    await provision();
    await provision();
    const manager = pool(admin);
    try {
      for (const role of [runtime,migrator]) {
        // Generated hex only, on a disposable cluster with logging disabled.
        await manager.query(`ALTER ROLE ${role} PASSWORD '${secrets[role]}'`);
      }
      const me = (await manager.query('SELECT rolsuper,rolcanlogin FROM pg_roles WHERE rolname=current_user')).rows[0];
      assert.deepEqual(me,{rolsuper:true,rolcanlogin:true});
      await assert.rejects(legacyDatabaseTarget(manager));
      await assert.rejects(runMigrations({strict:true,pool:manager}));
    } finally { await manager.end(); }

    process.env.DREAMSSO_DB_MODE='split';
    set('wrong release identity');
    await job('--auto','migration_configuration_invalid',runtime);
    await job('--auto','migration_configuration_invalid',admin);
    set('first release');
    await job(fresh?'--bootstrap':'--maintenance');
    assert.equal((await job('--auto')).applied,0);
    await job('--bootstrap','bootstrap_requires_empty_database');
    await provision();

    const app=pool(runtime), owner=pool(migrator), dba=pool(admin);
    try {
      set('runtime verification');
      await app.query('SET default_transaction_read_only=on');
      await verifySchema(app);
      // Check the startup predicate directly. The route module also imports
      // the live Redis connector, which is outside this PostgreSQL-only lab.
      const {rows:[startup]}=await app.query(`SELECT EXISTS(
        SELECT FROM pg_trigger WHERE tgrelid='identities'::regclass AND tgname='trg_identity_email_operation'
          AND NOT tgisinternal AND tgenabled IN ('O','A') AND tgtype=19
          AND tgfoid='invalidate_email_change_operation()'::regprocedure) AS enabled,
          has_table_privilege(current_user,'email_change_operations','DELETE') AS can_delete`);
      assert.deepEqual(startup,{enabled:true,can_delete:true});
      await app.query('RESET default_transaction_read_only');
      await assert.rejects(verifySchema(dba));
      await assert.rejects(verifySchema(owner));
      await assert.rejects(legacyDatabaseTarget(app));
      if (!fresh) assert.equal((await app.query("SELECT value FROM settings WHERE key='preserved'")).rows[0]?.value,'present');
      set('permissions');
      for(const sql of [
        'CREATE TABLE public.forbidden(n int)', 'CREATE TEMP TABLE forbidden(n int)',
        'ALTER TABLE identities ADD COLUMN denied int', 'SET ROLE dreamsso_owner',
        'TRUNCATE settings', 'UPDATE schema_migrations SET applied_at=now()',
        'DELETE FROM dreamsso_role_profile', "SELECT setval('sso_login_flow_seq',1)",
      ]) await deny(app,sql);
      await deny(owner,'CREATE TABLE public.unscoped(n int)');
      await deny(owner,'SELECT * FROM settings');
      await deny(owner,'SET ROLE '+admin);
      await owner.query('SET ROLE dreamsso_owner');
      await deny(owner,'DELETE FROM dreamsso_role_profile');
      await owner.query('RESET ROLE');

      set('optional identity fields under runtime grants');
      const emailOnly = randomUUID();
      await app.query(`INSERT INTO identities(sub,display_name,email,email_verified)
        VALUES($1,'Email member','member@example.invalid',true)`, [emailOnly]);
      await assert.rejects(app.query('UPDATE identities SET email=NULL WHERE sub=$1', [emailOnly]), {code:'23514'});
      await app.query("UPDATE identities SET username='member' WHERE sub=$1 AND username IS NULL", [emailOnly]);
      await assert.rejects(app.query('UPDATE identities SET username=NULL WHERE sub=$1', [emailOnly]), {code:'23514'});
      const credential=await app.query(`INSERT INTO webauthn_credentials(user_sub,credential_id,public_key)
        VALUES($1,$2,$3) RETURNING label_source`, [emailOnly,randomBytes(32),randomBytes(32)]);
      assert.equal(credential.rows[0].label_source,'legacy');
      await app.query("UPDATE webauthn_credentials SET label_source='email' WHERE user_sub=$1",[emailOnly]);

      set('profile history and revision under runtime grants');
      assert.equal((await app.query('SELECT profile_revision::text FROM identities WHERE sub=$1',[emailOnly])).rows[0].profile_revision,'1');
      await assert.rejects(app.query('UPDATE identities SET profile_revision=0 WHERE sub=$1',[emailOnly]),{code:'23514'});
      await app.query("INSERT INTO oauth_clients(client_id,name,redirect_uris) VALUES ('history-rp','History','{}')");
      await app.query("INSERT INTO rp_login_history(user_sub,client_id) VALUES($1,'history-rp')",[emailOnly]);
      await app.query("UPDATE rp_login_history SET granted_scopes='{email}' WHERE user_sub=$1",[emailOnly]);
      assert.deepEqual((await app.query('SELECT granted_scopes FROM rp_login_history WHERE user_sub=$1',[emailOnly])).rows[0].granted_scopes,['email']);
      await deny(app,'DELETE FROM rp_login_history');
      set('profile projection requeue under runtime grants');
      const {insertEvents,PostgresOutboxStore}=await import('../dist/events/outboxStore.js');
      await app.query("UPDATE oauth_clients SET events_uri='https://example.invalid/events' WHERE client_id='history-rp'");
      const [old]=await insertEvents(app,'history-rp',[{type:'account.identity_change',payload:{sub:emailOnly,
        profile_revision:'0',profile:{name:'Old',picture:null,email:'old@example.invalid',email_verified:false}}}]);
      const store=new PostgresOutboxStore(app);
      const claim=await store.claim('history-rp');
      assert.ok(claim && claim.events.length===1);
      assert.notEqual(claim.events[0].id,old);
      assert.equal(claim.events[0].type,'account.identity_change');
      assert.deepEqual(claim.events[0].payload.profile,{email:'member@example.invalid',email_verified:true});
      assert.equal(await store.renew(claim),true);
      assert.equal(await store.settle(claim,[claim.events[0].id],{kind:'delivered'}),true);


      set('runtime CRUD and session ordering');
      await app.query("INSERT INTO settings(key,value) VALUES ('sample','one')");
      const changed=await app.query("UPDATE settings SET value='two' WHERE key='sample' RETURNING value");
      assert.equal(changed.rows[0].value,'two');
      assert.equal((await app.query("DELETE FROM settings WHERE key='sample'")).rowCount,1);
      const sub=randomUUID();
      await app.query("INSERT INTO identities(sub,username,display_name) VALUES ($1,'example','Example')",[sub]);
      const generation=await startLoginFlow(app);
      await assertLoginFlow(app,sub,generation,{lock:true});
      await app.query("UPDATE identities SET status='disabled' WHERE sub=$1",[sub]);
      await app.query("UPDATE identities SET status='active' WHERE sub=$1",[sub]);
      await assert.rejects(assertLoginFlow(app,sub,generation),/login_flow_expired/);
      const current=await startLoginFlow(app);
      await assertLoginFlow(app,sub,current);
      set('roles, audit, devices and refresh token revocation');
      await exerciseBusinessAccess(app,dba,sub,current);
      const event=await app.query("INSERT INTO event_outbox(kind,payload) VALUES('test','{}') RETURNING id,sequence");
      assert.ok(BigInt(event.rows[0].sequence)>0n);
      await app.query('DELETE FROM event_outbox WHERE id=$1',[event.rows[0].id]);
      if (fresh) return;

      const create = (name,sql) => writeFile(path.join(directory,'db/migrations',name),sql+'\n');
      const applied = async () => (await app.query('SELECT filename,applied_at FROM schema_migrations ORDER BY filename')).rows;
      const history=await applied();
      const online='-- dreamsso: online\n';
      const first='900-online-fixture.sql';
      const schemaSQL='CREATE TABLE public.role_fixture_probe(id integer PRIMARY KEY);';
      set('unclassified change blocked before rollout');
      await create(first,schemaSQL);
      await candidate(app,false);
      await job('--auto','offline_migration_required');
      await verifySchema(app);
      assert.deepEqual(await applied(),history);
      set('failed batch leaves existing schema intact');
      await create(first,online+schemaSQL);
      await create('901-followup-fixture.sql',online+'SELECT 1/0;');
      await job('--auto','migration_not_confirmed');
      assert.equal((await app.query("SELECT to_regclass('public.role_fixture_probe') AS t")).rows[0].t,null);
      assert.deepEqual(await applied(),history);
      await candidate(app,false);
      await verifySchema(app);
      set('concurrent online rollout');
      await create('901-followup-fixture.sql',online+'INSERT INTO public.role_fixture_probe VALUES(1);');
      const parallel=await Promise.all([job('--auto'),job('--auto')]);
      assert.deepEqual(parallel.map(r=>r.applied).sort(),[0,2]);
      await candidate(app,true);
      await verifySchema(app);
      await deny(app,'SELECT * FROM public.role_fixture_probe');
      assert.equal((await dba.query('SELECT count(*)::int AS n FROM public.role_fixture_probe')).rows[0].n,1);
      const after=await applied();
      assert.equal(after.length,history.length+2);
      assert.equal((await job('--auto')).applied,0);
      set('changed history or older candidate blocked');
      await create(first,online+schemaSQL+'\n-- changed');
      await job('--auto','database_migration_drift');
      await candidate(app,false);
      await create(first,online+schemaSQL);
      await rm(path.join(directory,'db/migrations','901-followup-fixture.sql'));
      await job('--auto','candidate_older_than_database');
      assert.deepEqual(await applied(),after);
    } finally { await Promise.all([app.end(),owner.end(),dba.end()]); }
  } finally {
    try { if (created) await docker(['rm','--force','--volumes',name]); }
    finally { await rm(directory,{recursive:true,force:true}); }
  }
}

try {
  assert.equal(process.argv.length,2);
  assert.ok((await docker(['context','inspect',context,'--format','{{.Endpoints.docker.Host}}'])).startsWith('unix://'));
  for (const fresh of [false,true]) {
    await cluster(fresh);
    console.log(fresh ? 'Fresh database bootstrap passed.' : 'Database role cutover and migration recovery passed.');
  }
} catch (error) {
  const code = /^[A-Z0-9]{5}$/.test(error.code) ? error.code : 'check';
  console.error('Database role integration failed',stage,code);
  process.exitCode=1;
}
