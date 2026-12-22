import fs from 'node:fs';
import path from 'node:path';
import pg from 'pg';
import { readOperatorFile } from '../pqc/operatorApplication.js';
import { requireGate } from './kekAdmission.js';

type Purpose = 'inventory' | 'maintenance';

// Never inherit application credentials. The existing socket form is for
// the offline rehearsal. A separate mounted login file is an explicit choice.
export function operatorPool(purpose: Purpose, endpoint: string): pg.Pool {
  const variable = 'DREAMSSO_KEK_' + purpose.toUpperCase() + '_URL_FILE';
  const role = purpose==='inventory' ? 'dreamsso_kek_reader' : 'dreamsso_kek_maintainer';
  const fromFile = endpoint==='--connection-file';
  requireGate(!Object.keys(process.env).some(name =>
    /^(PG[A-Z_]+|POSTGRES_.+|DATABASE_URL|KEY_ENCRYPTION_KEY|REDIS_URL|PQC_.+|DREAMSSO_(KEK|MIGRATION)_.+)$/.test(name)
      && !(name===variable && fromFile)));
  const options = '-c search_path=pg_catalog -c lock_timeout=3000 -c idle_session_timeout=0' +
    (purpose==='inventory' ? ' -c default_transaction_read_only=on' : '');
  const common = {options, max:1, connectionTimeoutMillis:5000, statement_timeout:30000,
    application_name:'dreamsso_kek_'+purpose};
  if (!fromFile) {
    requireGate(path.isAbsolute(endpoint) && fs.realpathSync(endpoint)===endpoint
      && fs.lstatSync(path.join(endpoint,'.s.PGSQL.5432')).isSocket());
    return new pg.Pool({...common, host:endpoint, port:5432, database:'sso_kek_inventory', user:role, ssl:false});
  }
  const file = process.env[variable];
  requireGate(process.env.DREAMSSO_DB_MODE==='split' && file && path.isAbsolute(file)
    && fs.realpathSync(file)===file && [0o400,0o600].includes(fs.lstatSync(file).mode & 0o777));
  const raw=readOperatorFile(file,4096);
  try {
    const connectionString = raw.toString('utf8').replace(/\r?\n$/,'');
    const url = new URL(connectionString);
    requireGate(['postgresql:','postgres:'].includes(url.protocol) && url.username===role && url.password
      && url.hostname && /^\/[\w-]+$/.test(url.pathname) && !url.search && !url.hash && !/\s/.test(connectionString));
    return new pg.Pool({...common, connectionString});
  } finally { raw.fill(0); }
}
