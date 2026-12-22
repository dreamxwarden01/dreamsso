// Apply pending schema migrations by hand.
//
// Explicit legacy upgrades only. Configured startup verifies the schema.
// Split databases use the compiled, isolated migration job instead.
//
// Run: npx tsx scripts/migrate.ts
import { runMigrations } from '../src/db/migrations.js';
import { pool } from '../src/db.js';
import { config } from '../src/config.js';
import { admitConfiguredKek } from '../src/ops/kekEntrypoint.js';
import { splitDatabaseMode } from '../src/setup/database.js';

async function migrate() {
  if (splitDatabaseMode(process.env) || !config.databaseUrl) throw Error('legacy_migration_database_required');
  const release = await admitConfiguredKek(config);
  try { return await runMigrations({ strict: true }); }
  finally { try { await pool.end(); } finally { await release(); } }
}

const { applied, baselined } = await migrate();

if (baselined.length) {
  console.log(`baselined (recorded, NOT executed — applied before this runner existed): ${baselined.length}`);
  for (const f of baselined) console.log(`  · ${f}`);
}
if (applied.length) {
  console.log(`applied: ${applied.length}`);
  for (const f of applied) console.log(`  ✓ ${f}`);
} else {
  console.log('applied: none — schema already up to date');
}
