import { config, isConfigured } from '../config.js';
import { pool } from '../db.js';
import { getStatus, installCert, outboundIdentity, startSetup } from '../mtls.js';
import { readMigrationAdmission } from '../pqc/migrationAdmission.js';
import { freshInstallRequested, requireEmptyInstallation } from './pqInstall.js';

// One-shot command in a stopped, empty installation. Never log certificate
// contents, private state, configuration, database errors or provider messages.
function assertHeld() {
  const env = process.env;
  if (!freshInstallRequested(env) || !isConfigured() || /^0+$/.test(config.keyEncryptionKey)
    || readMigrationAdmission(env.PQC_MIGRATION_FILE ?? '/pq-migration/admission.json',
      env.PQC_MIGRATION_OPERATION ?? '').phase !== 'attest') throw Error();
}

async function run() {
  assertHeld();
  const operation = process.argv[2];
  if (process.argv.length !== 3 || !['request', 'install'].includes(operation)) throw Error();
  let certificate = '';
  if (operation === 'install') {
    for await (const chunk of process.stdin) {
      certificate += chunk.toString('utf8');
      if (certificate.length > 65536) throw Error();
    }
  }
  const db = await pool.connect();
  try {
    const {rows} = await db.query(`SELECT current_schema() AS schema_name, current_database() AS db_name,
      pg_try_advisory_lock(hashtext('dreamsso-pq-transport-setup')) AS locked`);
    if (!rows[0]?.locked || rows[0].schema_name !== 'public'
      || rows[0].db_name !== decodeURIComponent(new URL(config.databaseUrl).pathname.slice(1))) throw Error();
    await requireEmptyInstallation(db);
    const existing = (await db.query("SELECT key FROM settings WHERE left(key,5)='mtls_'")).rows;
    assertHeld();
    if (operation === 'request') {
      if (existing.length !== 0) throw Error();
      process.stdout.write((await startSetup()).csr + '\n');
    } else {
      if (existing.some(row => !['mtls_pending_key', 'mtls_pending_cn'].includes(row.key))
        || !(await getStatus()).pending || !(await installCert(certificate)).ok || !await outboundIdentity())
        throw Error();
      process.stdout.write('Client certificate installed.\n');
    }
  } finally {
    db.release(true);
  }
}

try { await run(); }
catch { process.stderr.write('First-run transport setup refused. Inspect the installation state.\n'); process.exitCode = 1; }
finally { await pool.end(); }
