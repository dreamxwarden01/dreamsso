import type pg from 'pg';

// This process must never receive the separate deployment job's credentials.
export function splitDatabaseMode(env: NodeJS.ProcessEnv): boolean {
  if (['DREAMSSO_MIGRATION_URL', 'DREAMSSO_MIGRATION_URL_FILE',
    'DREAMSSO_KEK_MAINTENANCE_URL', 'DREAMSSO_KEK_MAINTENANCE_URL_FILE',
    'DREAMSSO_KEK_INVENTORY_URL', 'DREAMSSO_KEK_INVENTORY_URL_FILE'].some(k => env[k] !== undefined))
    throw Error('migration_credentials_in_runtime');
  if ((env.DREAMSSO_DB_MODE !== undefined || env.DREAMSSO_KEK_CONTROL !== undefined) && env.DREAMSSO_DB_MODE !== 'split')
    throw Error('database_mode_invalid');
  return env.DREAMSSO_DB_MODE === 'split';
}

// Only the legacy, token-gated installer may initialize an empty database.
// A missing profile on a reserved connection must not reopen the wizard.
export async function legacyDatabaseTarget(pool: Pick<pg.Pool, 'query'>) {
  const { rows: [row] } = await pool.query(`
    SELECT current_schema() = 'public'
       AND pg_catalog.to_regclass('public.dreamsso_role_profile') IS NULL
       AND pg_catalog.to_regclass('public.sso_kek_epochs') IS NULL
       AND session_user::text <> ALL ($1::text[])
       AND current_user::text <> ALL ($1::text[]) AS allowed,
      pg_catalog.to_regclass('public.identities') IS NOT NULL AS initialized,
      NOT EXISTS (SELECT FROM pg_catalog.pg_class
                   WHERE relnamespace='public'::regnamespace AND relkind IN ('r','p','v','m','f','S')) AS empty`,
    [['dreamsso_owner', 'dreamsso_migrator', 'dreamsso_runtime', 'dreamsso_kek_maintainer', 'dreamsso_kek_reader']]);
  if (row?.allowed !== true || (!row.initialized && !row.empty)) throw Error('database_setup_unavailable');
  return { empty: row.empty === true };
}
