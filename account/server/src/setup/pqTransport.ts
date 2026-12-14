import fs from 'node:fs';
import path from 'node:path';
import { config, isConfigured } from '../config.js';
import { getStatus, installCert, outboundIdentity, startSetup } from '../mtls.js';
import { readMigrationAdmission } from '../pqc/migrationAdmission.js';
import { readOperatorFile } from '../pqc/operatorApplication.js';

// Run before starting the Account listener. Only create a new pending
// identity or complete that identity. A partial or installed store stays intact.
function assertHeld() {
  if (!config.pqFreshInstall || !isConfigured()
    || readMigrationAdmission(process.env.PQC_MIGRATION_FILE ?? '/pq-migration/admission.json',
      process.env.PQC_MIGRATION_OPERATION ?? '').phase !== 'attest') throw Error();
}

async function run() {
  assertHeld();
  const operation = process.argv[2], file = process.env.MTLS_STATE_FILE;
  if (process.argv.length !== 3 || !['request', 'install'].includes(operation) || !file
    || !path.isAbsolute(file) || path.normalize(file) !== file) throw Error();
  const parent = path.dirname(file), dir = fs.lstatSync(parent);
  if (!dir.isDirectory() || fs.realpathSync(parent) !== parent || dir.uid !== process.getuid?.()
    || dir.mode & 0o077) throw Error();
  let certificate = '';
  if (operation === 'install') {
    for await (const chunk of process.stdin) {
      certificate += chunk.toString('utf8');
      if (certificate.length > 65536) throw Error();
    }
  }
  const lock = file + '.initial.lock';
  fs.mkdirSync(lock, {mode: 0o700});
  try {
    assertHeld();
    if (operation === 'request') {
      if (fs.lstatSync(file, {throwIfNoEntry: false})) throw Error();
      process.stdout.write((await startSetup()).csr + '\n');
    } else {
      const bytes = readOperatorFile(file, 128 * 1024);
      try {
        const state = JSON.parse(bytes.toString('utf8'));
        if (Object.keys(state).sort().join(',') !== 'pendingCn,pendingKey'
          || !getStatus().pending || !installCert(certificate).ok || !outboundIdentity()) throw Error();
      } finally { bytes.fill(0); }
      process.stdout.write('Client certificate installed.\n');
    }
  } finally {
    fs.rmdirSync(lock);
  }
}

try { await run(); }
catch { process.stderr.write('First-run transport setup refused. Inspect the installation state.\n'); process.exitCode = 1; }
