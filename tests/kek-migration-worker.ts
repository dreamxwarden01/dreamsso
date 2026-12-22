// Runs in its own networkless container. Only the PostgreSQL socket and
// read-only control volume are shared. Never mount key files in this job.
import fs from 'node:fs';
import pg from 'pg';
import { migrateSplit } from '../src/db/migrations.js';

const [mode] = process.argv.slice(2);
const pool = new pg.Pool({ host:'/run/pg', database:'sso_kek_inventory',
  user:'dreamsso_migrator', max:1, connectionTimeoutMillis:3000 });
process.env.DREAMSSO_DB_MODE='split';
if (mode!=='bootstrap' && mode!=='without-control') process.env.DREAMSSO_KEK_CONTROL='/control';
try {
  if (fs.existsSync('/work/vault') || fs.existsSync('/bundle/state') || fs.existsSync('/work/test-key')) throw Error();
  const result = await migrateSplit(pool, mode==='bootstrap'?'bootstrap':'auto');
  console.log('ready',result.applied.length);
} catch(error) {
  const message = error instanceof Error && error.message==='kek_admission_required'?'blocked':'failed';
  console.log(message);
  process.exitCode=1;
} finally {
  await pool.end();
}
