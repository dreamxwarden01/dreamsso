// Test-only. No application environment or external connection strings.
import fs from 'node:fs';
import pg from 'pg';
import { createKekFixture } from './fixtures/kek-rehearsal.js';
import { seedKekDatabase } from './fixtures/kek-database.js';

if (process.env.DOTENV_CONFIG_PATH !== '/dev/null' || process.env.DATABASE_URL ||
    process.env.KEY_ENCRYPTION_KEY || !fs.existsSync('/work/.synthetic-lab')) throw Error('test_lab_required');
const db = new pg.Client({ host: '/run/pg', port: 5432, database: 'sso_kek_inventory', user: 'postgres' });
const key = Buffer.from(fs.readFileSync('/work/test-key', 'ascii'), 'hex');
try {
  await db.connect();
  fs.chmodSync('/bundle', 0o700);
  const initial = fs.mkdtempSync('/bundle/new-');
  await createKekFixture(initial, key);
  for (const name of ['trust','state']) fs.renameSync(initial+'/'+name,'/bundle/'+name);
  fs.rmdirSync(initial);
  await seedKekDatabase(db, key);
} finally {
  key.fill(0);
  await db.end();
}
