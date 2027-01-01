import fs from 'node:fs';
import pg from 'pg';
import { config } from '../config.js';
import { verifySchema } from '../db/migrations.js';
import { admitConfiguredKek } from '../ops/kekEntrypoint.js';
import { deploymentLease } from '../ops/kekAdmission.js';
import { importRpLogins } from '../rbac/importRpLogin.js';

// One-shot, on the SSO host under the existing operator-held update gate.
// node dist/scripts/import-rp-login-history.js CLIENT PRIVATE_DIR [--apply PREVIEW_DIGEST]
async function main() {
  const [client, directory, action, confirmation, ...extra] = process.argv.slice(2);
  if (!client || !directory || extra.length || (action !== undefined &&
    (action !== '--apply' || !confirmation || !/^[0-9a-f]{64}$/.test(confirmation))) ||
    process.env.DREAMSSO_DB_MODE !== 'split' || !process.env.ISSUER || !config.databaseUrl) throw Error('invalid_request');
  const lease = deploymentLease('/run/maintenance/update.lock','/run/maintenance/admission');
  try {
    const release = await admitConfiguredKek(config);
    try {
      const db = new pg.Pool({ connectionString: config.databaseUrl, max: 1,
        connectionTimeoutMillis: 5000, statement_timeout: 15000, application_name: 'dreamsso_login_import' });
      db.on('error', () => {});
      try {
        await verifySchema(db);
        return await importRpLogins(db, client, directory, confirmation);
      } finally { await db.end(); }
    } finally { await release(); }
  } finally { fs.closeSync(lease); }
}
try { console.log(JSON.stringify(await main())); }
catch { console.error('login_history_import_not_confirmed');process.exitCode = 1; }
