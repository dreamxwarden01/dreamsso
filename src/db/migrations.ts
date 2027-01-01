import fs from 'node:fs';
import path from 'node:path';
import type pg from 'pg';
import { createHash } from 'node:crypto';
import { controlLease, currentGeneration, KEK_DRAIN_LOCK, KEK_LOCK, present, stored } from '../ops/kekAdmission.js';
import { canonicalJson } from '../pqc/canonical.js';

// Schema migrations for the SSO's Postgres.
//
// Files live in db/migrations/ and are recorded in schema_migrations in lexical
// order. Split releases use a single transaction. Legacy upgrades commit per file.
// Only that directory is ever executed — migrate/ next door holds one-time data
// scripts (the user import, the user_id->sub rewrite) and videosite's MariaDB
// patches, none of which may ever run automatically.
//
// TO ADD A MIGRATION: drop a file in db/migrations/ named NNN-what-it-does.sql
// (numeric prefix so ordering is explicit) and touch nothing else. Keep it
// IDEMPOTENT — ADD COLUMN IF NOT EXISTS, CREATE TABLE IF NOT EXISTS, guarded
// constraint adds — because a fresh install applies db/schema.sql (which already
// contains everything) and then runs the migration anyway.
//
// Also update db/schema.sql. Unlike videosite, schema.sql here is NOT a frozen
// baseline: it stays the readable current-state definition applied to empty
// databases. Idempotent migrations are what make the two paths converge.
const legacyDir = process.env.MIGRATIONS_DIR || path.resolve('db/migrations');

// Migrations that predate this runner. They were applied by hand to every
// existing database, and db/schema.sql already contains their effects for fresh
// ones — so on first adoption they are STAMPED, never executed.
//
// This is not tidiness, it is required: several cannot be safely replayed.
// sso-event-channel and sso-mfa-toggle RENAME COLUMN (errors once renamed), and
// sso-org-management-2 does DROP TABLE org_role_app_defaults followed by CREATE
// — replaying it against a live database would silently discard every app-role
// default. Never add to this list; anything new must simply be idempotent.
const BASELINE = new Set([
  'sso-add-session-devices.sql',
  'sso-avatar.sql',
  'sso-clients-disable.sql',
  'sso-email-otp.sql',
  'sso-event-channel.sql',
  'sso-kmsi.sql',
  'sso-mfa-toggle.sql',
  'sso-org-management-2.sql',
  'sso-org-management.sql',
  'sso-rbac.sql',
  'sso-registration-2.sql',
  'sso-registration.sql',
  'sso-settings.sql',
  'sso-stepup-method.sql',
  'sso-stepup.sql',
  'sso-system-client.sql',
]);

// Legacy installation lock. Several explicit upgrade invocations (or one racing the
// installer) would otherwise run the same file twice — the tracking INSERT is
// not enough on its own, since both would read "not applied" before either
// commits. Advisory locks are connection-scoped and released on unlock/disconnect.
const LOCK_KEY = 8_246_113; // arbitrary, fixed: identifies THIS lock

export interface MigrationResult {
  applied: string[];
  baselined: string[];
}

export async function runMigrations(
  { strict = false, pool }: { strict?: boolean; pool?: pg.Pool } = {},
): Promise<MigrationResult> {
  const result: MigrationResult = { applied: [], baselined: [] };
  const DIR = legacyDir;
  const client = await (pool ?? (await import('../db.js')).pool).connect();
  try {
    requireDb((await client.query('SELECT pg_try_advisory_lock_shared($1::bigint) AS ok',[KEK_LOCK])).rows[0].ok,'kek_admission_required');
    await client.query('SELECT pg_advisory_lock($1)', [LOCK_KEY]);
    await checkProfile(client, 'legacy');
    await client.query(`
      CREATE TABLE IF NOT EXISTS schema_migrations (
        filename    text PRIMARY KEY,
        applied_at  timestamptz NOT NULL DEFAULT now()
      )`);

    const { rows } = await client.query<{ filename: string }>('SELECT filename FROM schema_migrations');
    const done = new Set(rows.map((r) => r.filename));

    let files: string[] = [];
    try {
      files = fs.readdirSync(DIR).filter((f) => f.endsWith('.sql')).sort();
    } catch {
      if (strict) throw new Error('Migration directory is unavailable.');
      // Preserve the historical best-effort behavior only for lenient callers.
      return result;
    }

    for (const file of files) {
      if (done.has(file)) continue;
      if (BASELINE.has(file)) {
        // Pre-runner history: record as applied without executing.
        await client.query('INSERT INTO schema_migrations (filename) VALUES ($1) ON CONFLICT DO NOTHING', [file]);
        result.baselined.push(file);
        continue;
      }
      const sql = fs.readFileSync(path.join(DIR, file), 'utf8');
      // Per-migration transaction: a failure leaves that file unrecorded and its
      // statements rolled back, so a fixed rerun starts from a clean slate.
      await client.query('BEGIN');
      try {
        await client.query(sql);
        await client.query('INSERT INTO schema_migrations (filename) VALUES ($1)', [file]);
        await client.query('COMMIT');
        result.applied.push(file);
        console.log(`migration applied: ${file}`);
      } catch (err) {
        await client.query('ROLLBACK').catch(() => {});
        throw new Error(`migration ${file} failed: ${(err as Error).message}`);
      }
    }

    if (result.baselined.length) {
      console.log(`migrations: baselined ${result.baselined.length} pre-existing (not executed)`);
    }
    return result;
  } catch (err) {
    console.error('migrations:', (err as Error).message);
    if (strict) throw err;
    return result;
  } finally {
    // Never return either session-level lease to the pool.
    client.release(true);
  }
}

type Caller = 'legacy' | 'runtime' | 'migrator';
type Job = 'bootstrap' | 'maintenance' | 'auto';
function requireDb(value: unknown, reason = 'database_profile_invalid'): asserts value {
  if (!value) throw Error(reason);
}

async function checkProfile(client: pg.PoolClient, caller: Caller) {
  const { rows: [target] } = await client.query(`
    SELECT session_user = current_user AS direct, current_user AS login,
           current_schema() = 'public' AS primary_schema,
           to_regclass('public.dreamsso_role_profile') IS NOT NULL AS split,
           to_regclass('public.sso_kek_epochs') IS NOT NULL AS enrolled`);
  requireDb(target?.direct && process.env.DREAMSSO_KEK_MAINTENANCE_URL===undefined
    && process.env.DREAMSSO_KEK_MAINTENANCE_URL_FILE===undefined && process.env.DREAMSSO_KEK_INVENTORY_URL===undefined
    && process.env.DREAMSSO_KEK_INVENTORY_URL_FILE===undefined);
  if (caller === 'legacy') {
    requireDb(!target.split && !target.enrolled && !process.env.DREAMSSO_DB_MODE
      && process.env.DREAMSSO_KEK_CONTROL===undefined
      && !['dreamsso_runtime','dreamsso_owner','dreamsso_migrator','dreamsso_kek_reader','dreamsso_kek_maintainer'].includes(target.login));
    return;
  }
  requireDb(target.primary_schema && target.split && target.login === 'dreamsso_' + caller);
  const { rows: [role] } = await client.query(`
    SELECT NOT (rolsuper OR rolinherit OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls)
      AND NOT has_schema_privilege('public','CREATE')
      AND NOT has_database_privilege(current_database(),'CREATE,TEMP')
      AND NOT EXISTS (SELECT FROM pg_auth_members m WHERE m.member=r.oid
        AND NOT ($1::boolean AND m.roleid='dreamsso_owner'::regrole AND m.set_option
                 AND NOT m.admin_option AND NOT m.inherit_option))
      AND (SELECT count(*)=1 AND bool_and(profile='split-v1') FROM public.dreamsso_role_profile)
      AS ok FROM pg_roles r WHERE r.rolname=current_user`, [caller==='migrator']);
  requireDb(role?.ok);
  await checkKekAdmission(client, target.enrolled, caller === 'migrator');
  if (caller === 'runtime') {
    const { rows: [access] } = await client.query(`
      SELECT count(*)=2 AND bool_and(has_table_privilege(c.oid,'SELECT')
        AND NOT has_table_privilege(c.oid,'INSERT,UPDATE,DELETE,TRUNCATE,TRIGGER,REFERENCES,MAINTAIN')
        AND NOT has_any_column_privilege(c.oid,'INSERT,UPDATE,REFERENCES')) AS ok
      FROM pg_class c WHERE c.relnamespace='public'::regnamespace
        AND c.relname IN ('schema_migrations','dreamsso_role_profile') AND c.relkind='r'`);
    requireDb(access?.ok, 'database_runtime_permissions');
  }
}

// A migration never receives a KEK. Compare the two files against the
// DBA-owned ledger before assuming the schema owner. The runtime also
// authenticates the ticket with its selected key in guardKekStartup.
async function checkKekAdmission(client:pg.PoolClient, enrolled:boolean, migrating:boolean) {
  const control=process.env.DREAMSSO_KEK_CONTROL;
  requireDb(enrolled === (control!==undefined), 'kek_admission_required');
  if (!enrolled) return;
  try {
    const {rows:[access]}=await client.query(`
      SELECT has_table_privilege('public.sso_kek_epochs','SELECT')
        AND NOT has_table_privilege('public.sso_kek_epochs','INSERT,UPDATE,DELETE,TRUNCATE,TRIGGER,REFERENCES,MAINTAIN')
        AND NOT has_any_column_privilege('public.sso_kek_epochs','INSERT,UPDATE,REFERENCES') AS ok`);
    const record=await currentGeneration(client);
    requireDb(access?.ok && record?.released && control && path.isAbsolute(control) && fs.realpathSync(control)===control);
    const check=() => requireDb(!present(path.join(control,'intent.json')) && (!migrating || !present(path.join(control,'drain'))));
    check();
    const {ticket,releaseTag}=record;
    requireDb(canonicalJson(stored(path.join(control,'active.json')))===canonicalJson(ticket));
    requireDb(canonicalJson(stored(path.join(control,'released.json')))===canonicalJson({
      epoch:ticket.epoch,operation:ticket.operation,tag:releaseTag,
    }));
    check();
  } catch { throw Error('kek_admission_required'); }
}

function manifest(split: boolean) {
  const dir = split ? path.resolve('db/migrations') : legacyDir;
  const files = fs.readdirSync(dir).filter(f => f.endsWith('.sql')).sort();
  requireDb([...BASELINE, '011-rp-retired-sessions.sql', '012-optional-username.sql', '013-profile-changes.sql'].every(name => files.includes(name)), 'migration_manifest_incomplete');
  return files.map(name => {
    const sql = fs.readFileSync(path.join(dir,name),'utf8');
    requireDb(sql.trim(), 'migration_file_empty');
    return {name,sql,digest:createHash('sha256').update(sql).digest('hex')};
  });
}

/** Application startup never creates objects, takes a migration lock, stamps
 * history, or consumes deployment credentials. Older compatible binaries can
 * run after a forward-only release that adds objects they don't yet require. */
export async function verifySchema(pool?: pg.Pool) {
  const split = process.env.DREAMSSO_DB_MODE === 'split';
  requireDb(!process.env.DREAMSSO_DB_MODE || split);
  if (split) requireDb(!['POSTGRES_USER','POSTGRES_PASSWORD','POSTGRES_PASSWORD_FILE',
    'DREAMSSO_MIGRATION_URL','DREAMSSO_MIGRATION_URL_FILE'].some(k => process.env[k] !== undefined));
  const required = manifest(split);
  const client = await (pool ?? (await import('../db.js')).pool).connect();
  try {
    await client.query('BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY');
    await client.query("SET LOCAL statement_timeout='10s'");
    await checkProfile(client,split?'runtime':'legacy');
    const {rows} = await client.query(split
      ? 'SELECT filename, script_sha256 FROM public.schema_migrations'
      : 'SELECT filename FROM public.schema_migrations');
    const installed = new Map(rows.map(row => [row.filename, row.script_sha256]));
    for (const file of required) {
      requireDb(installed.has(file.name), 'database_migration_required');
      if (split) requireDb(installed.get(file.name) === file.digest, 'database_migration_drift');
    }
  } finally {
    try { await client.query('ROLLBACK'); } finally { client.release(true); }
  }
}

// SQL is reviewed with its image. Execute inside a procedure block so a file
// cannot accidentally commit a partial batch or run transaction-external DDL.
async function applySql(client: pg.PoolClient, sql: string) {
  const tag = '$dreamsso_migration_body$', literal = '$dreamsso_migration_sql$';
  requireDb(!sql.includes(tag) && !sql.includes(literal), 'migration_delimiter_reserved');
  await client.query('DO '+tag+' BEGIN EXECUTE '+literal+sql+literal+'; END '+tag);
}

export async function migrateSplit(pool: pg.Pool, job: Job): Promise<MigrationResult> {
  requireDb(process.env.DREAMSSO_DB_MODE === 'split' && ['bootstrap','maintenance','auto'].includes(job));
  const files = manifest(true), grants=fs.readFileSync(path.resolve('db/ops/runtime-grants.sql'),'utf8');
  const result: MigrationResult = {applied:[],baselined:[]};
  const client = await pool.connect();
  let lease:number|undefined;
  try {
    if (process.env.DREAMSSO_KEK_CONTROL!==undefined) {
      try { lease=controlLease(process.env.DREAMSSO_KEK_CONTROL,true); }
      catch { throw Error('kek_admission_required'); }
    }
    await client.query('BEGIN');
    await client.query("SET LOCAL lock_timeout='5s'");
    await client.query("SET LOCAL statement_timeout='90s'");
    await client.query("SET LOCAL search_path=public");
    await client.query('SET LOCAL synchronous_commit=on');
    // Ordinary migrations serialize with each other. A maintenance window
    // or concurrent drain must instead stop the job without queuing it.
    requireDb((await client.query('SELECT pg_try_advisory_xact_lock_shared($1::bigint) AS ok',[KEK_LOCK])).rows[0].ok,'kek_admission_required');
    await client.query('SELECT pg_advisory_xact_lock($1::bigint)',[LOCK_KEY]);
    requireDb((await client.query('SELECT pg_try_advisory_xact_lock($1::bigint) AS ok',[KEK_DRAIN_LOCK])).rows[0].ok,'kek_admission_required');
    await checkProfile(client,'migrator');
    await client.query('SET LOCAL ROLE dreamsso_owner');
    const {rows:[state]} = await client.query(`
      SELECT NOT EXISTS (SELECT FROM pg_catalog.pg_class WHERE relnamespace='public'::regnamespace
        AND relkind IN ('r','p','f','S','v','m') AND relname <> 'dreamsso_role_profile') AS empty,
        to_regclass('public.schema_migrations') IS NOT NULL AS tracked`);
    if (job==='bootstrap') {
      requireDb(state.empty, 'bootstrap_requires_empty_database');
      await applySql(client,fs.readFileSync(path.resolve('db/schema.sql'),'utf8'));
      await client.query('CREATE TABLE public.schema_migrations(filename text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now(), script_sha256 text NOT NULL)');
    } else {
      requireDb(state.tracked, 'migration_history_required');
      if (job==='maintenance') await client.query('ALTER TABLE public.schema_migrations ADD COLUMN IF NOT EXISTS script_sha256 text');
    }
    const {rows} = await client.query('SELECT filename,script_sha256 FROM public.schema_migrations');
    const applied = new Map(rows.map(row=>[row.filename,row.script_sha256]));
    requireDb(rows.every(row=>files.some(f=>f.name===row.filename)), 'candidate_older_than_database');
    for (const f of files) {
      if (applied.has(f.name)) {
        if (applied.get(f.name)===null && job==='maintenance') {
          await client.query('UPDATE public.schema_migrations SET script_sha256=$1 WHERE filename=$2 AND script_sha256 IS NULL',[f.digest,f.name]);
        } else requireDb(applied.get(f.name)===f.digest, 'database_migration_drift');
        continue;
      }
      if (BASELINE.has(f.name)) {
        requireDb(job==='bootstrap', 'historical_migration_missing');
        result.baselined.push(f.name);
      } else {
        if (job==='auto') requireDb(/^-- dreamsso: online\r?\n/.test(f.sql), 'offline_migration_required');
        await applySql(client,f.sql);
        result.applied.push(f.name);
      }
      await client.query('INSERT INTO public.schema_migrations(filename,script_sha256) VALUES ($1,$2)',[f.name,f.digest]);
    }
    if (job==='maintenance') await client.query('ALTER TABLE public.schema_migrations ALTER COLUMN script_sha256 SET NOT NULL');
    await applySql(client,grants);
    requireDb((await client.query('COMMIT')).command==='COMMIT','migration_not_confirmed');
    return result;
  } catch (error) {
    await client.query('ROLLBACK').catch(()=>{});
    throw error;
  } finally {
    client.release(true);
    if (lease!==undefined) fs.closeSync(lease);
  }
}
