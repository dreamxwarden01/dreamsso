// Standalone deployment job. Importing the server's config or dotenv here
// would deliver unrelated SSO secrets to a DDL-capable process.
import fs from 'node:fs';
import path from 'node:path';
import pg from 'pg';
import { migrateSplit } from '../db/migrations.js';

function readUrl(): string {
  const file=process.env.DREAMSSO_MIGRATION_URL_FILE;
  if (!file || !path.isAbsolute(file) || fs.realpathSync(file)!==file ||
    ['DATABASE_URL','DREAMSSO_MIGRATION_URL','KEY_ENCRYPTION_KEY','REDIS_URL','POSTGRES_PASSWORD',
     'POSTGRES_USER','DREAMSSO_KEK_MAINTENANCE_URL_FILE','DREAMSSO_KEK_MAINTENANCE_URL',
     'DREAMSSO_KEK_INVENTORY_URL_FILE','DREAMSSO_KEK_INVENTORY_URL','MIGRATIONS_DIR','PGPASSWORD','PGSERVICE','PGOPTIONS']
      .some(name => process.env[name]!==undefined)) throw Error('migration_configuration_invalid');
  const fd=fs.openSync(file,fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK);
  try {
    const info=fs.fstatSync(fd);
    if (!info.isFile() || info.nlink!==1 || info.uid!==process.getuid?.() ||
      ![0o400,0o600].includes(info.mode&0o777) || info.size<1 || info.size>4096) throw Error('migration_configuration_invalid');
    const raw=fs.readFileSync(fd);
    try {
      const value=raw.toString('utf8').replace(/\r?\n$/,'');
      const u=new URL(value);
      if (!['postgresql:','postgres:'].includes(u.protocol) || u.username!=='dreamsso_migrator' ||
        !u.password || !u.hostname || u.pathname.length<=1 || u.hash || u.search || /\s/.test(value))
        throw Error('migration_configuration_invalid');
      return value;
    } finally { raw.fill(0); }
  } finally { fs.closeSync(fd); }
}

const [arg,...extra]=process.argv.slice(2);
const mode=arg==='--bootstrap'?'bootstrap':arg==='--maintenance'?'maintenance':arg==='--auto'?'auto':null;
try {
  if (!mode || extra.length || process.env.DREAMSSO_DB_MODE!=='split') throw Error('migration_configuration_invalid');
  const pool=new pg.Pool({connectionString:readUrl(),max:1,connectionTimeoutMillis:6000,application_name:'dreamsso_migration'});
  pool.on('error',()=>{});
  try {
    const result=await migrateSplit(pool,mode);
    console.log(JSON.stringify({status:'ready',mode,applied:result.applied.length,baselined:result.baselined.length}));
  } finally { await pool.end(); }
} catch (e) {
  const reason=(e as Error)?.message;
  const known=['offline_migration_required','migration_history_required','database_migration_drift',
    'historical_migration_missing','candidate_older_than_database','bootstrap_requires_empty_database',
    'kek_admission_required','database_profile_invalid','migration_configuration_invalid'];
  console.error(JSON.stringify({status:'stopped',reason:known.includes(reason)?reason:'migration_not_confirmed'}));
  process.exitCode=1;
}
