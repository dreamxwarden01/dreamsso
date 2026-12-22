/**
 * Offline snapshot inventory. No application startup, setup, ORM or .env.
 * Only aggregate results leave this process. The rehearsal additionally
 * checks the backup boundary, Redis and the independently held manifest.
 */
import fs from 'node:fs';
import path from 'node:path';
import { operatorPool } from '../ops/kekConnection.js';
import { confirmRelease, currentGeneration, KEK_LOCK, verifySelection, releaseReceipt, present } from '../ops/kekAdmission.js';
import { inspectKekDatabase } from '../ops/kekDatabase.js';
import { inspectKekFiles } from '../ops/kekFiles.js';
import { readOperatorFile } from '../pqc/operatorApplication.js';

const tables = ['signing_keys', 'totp_credentials', 'email_otps', 'email_change_operations',
  'invitation_mail_jobs', 'settings', 'registration_completions'];

function requireInput(value: unknown): asserts value {
  if (!value) throw Error('inventory_input_invalid');
}

function inputDirectory(name: string) {
  requireInput(path.isAbsolute(name) && fs.realpathSync(name) === name && fs.lstatSync(name).isDirectory());
  return name;
}

function readKey(file: string, snapshot: string) {
  requireInput(path.isAbsolute(file) && fs.realpathSync(file) === file && !file.startsWith(snapshot + '/'));
  const stat = fs.lstatSync(file);
  requireInput(stat.isFile() && stat.nlink === 1 && [0o400, 0o600].includes(stat.mode & 0o777));
  const bytes = readOperatorFile(file, 65);
  try {
    requireInput(bytes.length === 64 || bytes.length === 65 && bytes[64] === 10);
    const hex = bytes.subarray(0,64);
    requireInput(hex.every(b => (b >= 48 && b <= 57) || (b >= 65 && b <= 70) || (b >= 97 && b <= 102)));
    requireInput(hex.some(b => b !== 48));
    return Buffer.from(hex.toString('ascii'), 'hex');
  } finally { bytes.fill(0); }
}

async function database(socket: string, key: Buffer, root:string, issuer:string) {
  const pool = operatorPool('inventory',socket);
  pool.on('error',()=>{});
  try {
    const db = await pool.connect();
    try {
      await db.query('BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY');
      const {rows: [role]} = await db.query(`
        SELECT current_user = 'dreamsso_kek_reader' AND current_user=session_user
          AND NOT (rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls)
          AND NOT EXISTS (SELECT 1 FROM pg_auth_members WHERE member = r.oid)
          AND NOT has_database_privilege(current_database(), 'CREATE,TEMP')
          AND NOT has_schema_privilege('public', 'CREATE')
          AND NOT EXISTS (
            SELECT 1 FROM pg_class WHERE relnamespace = 'public'::regnamespace
              AND relkind IN ('r','p','v','m','f') AND (
                has_table_privilege(oid,'INSERT,UPDATE,DELETE,TRUNCATE,TRIGGER,REFERENCES,MAINTAIN')
                OR has_any_column_privilege(oid,'INSERT,UPDATE,REFERENCES')
                OR (has_any_column_privilege(oid,'SELECT') AND relname <> ALL($1::text[]))))
          AS restricted
        FROM pg_roles r WHERE rolname = current_user`, [[...tables,'dreamsso_role_profile','sso_kek_epochs']]);
      if (!role?.restricted) return {counts:{}, blockers:['db_reader_required']};
      const {rows:[lease]}=await db.query('SELECT pg_try_advisory_xact_lock_shared($1::bigint) AS ok',[KEK_LOCK]);
      requireInput(lease.ok);
      const current=await currentGeneration(db);
      const control=path.join(root,'control');
      if (current) {
        requireInput(current.released);
        await verifySelection(control, {file:path.join(root,'trust/pins.json'),stateDirectory:path.join(root,'state')},issuer,key,current.ticket);
        confirmRelease(control,key,current.ticket);
        requireInput(!present(path.join(control,'intent.json')) && !present(path.join(control,'drain')));
        requireInput(current.releaseTag===releaseReceipt(key,current.ticket).tag);
      } else requireInput(!present(control));
      return await inspectKekDatabase(db, key);
    } finally {
      try { await db.query('ROLLBACK'); } finally { db.release(true); }
    }
  } finally { await pool.end(); }
}

async function inspect() {
  const [snapshot, socket, keyFile, issuer, ...extra] = process.argv.slice(2);
  requireInput(snapshot && socket && keyFile && issuer && !extra.length && process.platform === 'linux');
  const root = inputDirectory(snapshot);
  requireInput(root !== '/');
  const key = readKey(keyFile, root);
  try {
    const files = await inspectKekFiles({ file: path.join(root,'trust/pins.json'),
      stateDirectory: path.join(root,'state') }, issuer, key);
    const data = await database(socket, key, root, issuer);
    const blockers = [...new Set([...files.blockers, ...data.blockers])].sort();
    return { counts: { ...data.counts, ...files.counts }, blockers };
  } finally { key.fill(0); }
}

function finish(counts: Record<string, number>, blockers: string[]) {
  const waiting = new Set(['db_registration_retry_active', 'db_invitation_sending', 'db_signing_rotation_pending',
    'pq_rotation_pending', 'pq_rollout_pending', 'pq_witness_pending', 'pq_publisher_floor_pending',
    'pq_managed_rotation_pending']);
  const status = !blockers.length ? 'checked' : blockers.every(b => waiting.has(b)) ? 'blocked' : 'incomplete';
  process.exitCode = status === 'checked' ? 0 : status === 'blocked' ? 2 : 1;
  console.log(JSON.stringify({ version: 1, scope: 'offline-sso-kek', snapshotConsistency: 'external', status, counts, blockers }));
}

try {
  const { counts, blockers } = await inspect();
  finish(counts, blockers);
} catch {
  finish({}, ['inventory_unavailable']);
}
