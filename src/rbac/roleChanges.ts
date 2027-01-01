import type pg from 'pg';
import { pool } from '../db.js';
import { insertEvents } from '../events/outboxStore.js';
import { invalidateIneligibleInvitations } from '../invitations.js';
import { provisioningProfile, type ProvisioningIdentity } from './provisioningProfile.js';
import { beginMailReservationScope, finishMailReservationScope } from '../mailReservationCleanup.js';

const ROLE_WRITE_LOCK = 1_145_624_915;
export interface RoleSyncState {
  client_id: string;
  catalog_mode: 'legacy' | 'revisioned';
  catalog_epoch: string | null;
  catalog_revision: string | null;
  catalog_digest: Buffer | null;
  last_sync_iat: string;
  authority_epoch: string;
  authority_revision: string;
}

/** Caller already owns a transaction; all role writers share its lock and budgets. */
export async function lockRoleWrites(db: pg.PoolClient): Promise<void> {
  await db.query("SET LOCAL lock_timeout='5s'");
  await db.query("SET LOCAL statement_timeout='15s'");
  await db.query('SELECT pg_advisory_xact_lock($1)', [ROLE_WRITE_LOCK]);
}

/** Serialize role writers, including a first catalog racing a membership change. */
export async function withRoleTransaction<T>(work: (db: pg.PoolClient) => Promise<T>, database: pg.Pool = pool, requireCommitTag=false): Promise<T> {
  const db = await database.connect();
  beginMailReservationScope(db);
  let commitAttempted = false, discard = false;
  let outcome: 'committed' | 'rolled_back' | 'unknown' = 'unknown';
  try {
    await db.query('BEGIN ISOLATION LEVEL READ COMMITTED');
    await lockRoleWrites(db);
    const result = await work(db);
    await invalidateIneligibleInvitations(db);
    commitAttempted = true;
    const commit = await db.query('COMMIT');
    if (commit.command === 'ROLLBACK') { outcome = 'rolled_back'; throw new Error('transaction_rolled_back'); }
    if(requireCommitTag&&commit.command!=='COMMIT')throw new Error('transaction_commit_unavailable');
    outcome = 'committed';
    return result;
  } catch (error) {
    try { await db.query('ROLLBACK'); if (!commitAttempted) outcome = 'rolled_back'; }
    catch { discard = true; if(requireCommitTag)throw new Error('transaction_rollback_unavailable'); }
    throw error;
  } finally {
    const cleanup = finishMailReservationScope(db, outcome);
    db.release(discard || undefined);
    await cleanup;
  }
}

export async function ensureRoleSyncState(db: pg.PoolClient, clientId: string): Promise<RoleSyncState> {
  await db.query(`INSERT INTO app_role_sync_state(client_id,last_sync_iat)
    SELECT c.client_id,COALESCE(cat.last_sync_iat,0) FROM oauth_clients c
    LEFT JOIN app_role_catalogs cat USING(client_id) WHERE c.client_id=$1
    ON CONFLICT(client_id) DO NOTHING`, [clientId]);
  const { rows: [state] } = await db.query<RoleSyncState>(`SELECT client_id,catalog_mode,catalog_epoch,
    catalog_revision::text,catalog_digest,last_sync_iat::text,authority_epoch,authority_revision::text
    FROM app_role_sync_state WHERE client_id=$1 FOR UPDATE`, [clientId]);
  if (!state) throw new Error('Role authority client is unavailable.');
  return state;
}

interface EffectiveRow extends ProvisioningIdentity {
  profile_revision: string;
  role_id: number | null;
  managed: boolean;
  known: boolean;
  previous_role: number | null;
  previous_managed: boolean | null;
  account_status: 'active' | 'disabled' | 'locked' | 'deleted';
  previous_account_status: 'active' | 'disabled' | 'locked' | 'deleted' | null;
}

/** The state mutation, authority revision, ledger and delivery intent share one transaction. */
export async function publishRoleChanges(db: pg.PoolClient, clientIds: string[], subjects?: readonly string[] | null,
  options: { force?: boolean; forceSubjects?: readonly string[]; allowedOnly?: boolean; inheritedFrom?: string;
    /** Only ordinary edits supply the raw role at the affected layer before the edit. */
    previousRoles?: ReadonlyMap<string, number | null> } = {}): Promise<number> {
  let count = 0;
  const forcedSubjects = new Set(options.forceSubjects ?? []);
  for (const clientId of [...new Set(clientIds)].sort()) {
    const state = await ensureRoleSyncState(db, clientId);
    const { rows: [client] } = await db.query<{ allowed_scopes: string[] }>(
      'SELECT allowed_scopes FROM oauth_clients WHERE client_id=$1', [clientId]);
    if (!client) throw new Error('Role authority client is unavailable.');
    // A vanished role and an explicit denial both mean no access. Do not
    // announce a first denial between them. Preserve any outstanding grant
    // in the ledger and genuine revocations even without a prior snapshot.
    const previousRole = options.previousRoles?.get(clientId);
    const { rows } = await db.query<EffectiveRow>(`WITH effective AS(
      SELECT i.sub AS user_sub,i.username::text,i.display_name,i.avatar,i.email::text,i.email_verified,i.profile_revision::text,
        CASE WHEN ov.user_sub IS NOT NULL THEN ov.app_role_id
        WHEN od.role_slug IS NOT NULL THEN od.app_role_id ELSE cat.default_role_id END AS raw_role,
        cat.client_id IS NOT NULL AS managed,
        CASE WHEN i.deleted_at IS NOT NULL THEN 'deleted' ELSE i.status END AS account_status
      FROM identities i JOIN app_role_catalogs cat ON cat.client_id=$1
      LEFT JOIN user_app_role_overrides ov ON ov.user_sub=i.sub AND ov.client_id=$1
      LEFT JOIN user_org_roles ur ON ur.user_sub=i.sub
      LEFT JOIN org_role_app_defaults od ON od.role_slug=ur.org_role_slug AND od.client_id=$1
      WHERE ($2::uuid[] IS NULL OR i.sub=ANY($2::uuid[]))
        AND ($3::text IS NULL OR (ur.org_role_slug=$3 AND ov.user_sub IS NULL))
        AND (i.deleted_at IS NULL OR $2::uuid[] IS NOT NULL OR EXISTS(
          SELECT 1 FROM app_role_effective prior WHERE prior.client_id=$1 AND prior.user_sub=i.sub)))
      SELECT e.user_sub,e.username,e.display_name,e.avatar,e.email,e.email_verified,e.profile_revision,
        r.role_id,e.managed,e.account_status,p.user_sub IS NOT NULL AS known,
        p.role_id AS previous_role,p.managed AS previous_managed,p.account_status AS previous_account_status
      FROM effective e LEFT JOIN app_roles r ON r.client_id=$1 AND r.role_id=e.raw_role
      LEFT JOIN app_role_effective p ON p.client_id=$1 AND p.user_sub=e.user_sub
      WHERE $4::boolean OR r.role_id IS NOT NULL OR p.role_id IS NOT NULL
        OR EXISTS (SELECT 1 FROM app_roles old_role WHERE old_role.client_id=$1 AND old_role.role_id=$5)
      ORDER BY e.user_sub`, [clientId, subjects ? [...new Set(subjects)] : null, options.inheritedFrom ?? null,
      previousRole === undefined, previousRole ?? null]);
    // Explicit operator reconciliation can seed existing eligible users without
    // changing unrelated denied-user snapshots or resetting any queued work.
    const changed = rows.filter(row => (!options.allowedOnly || row.account_status === 'active' && row.role_id !== null)
      && (options.force || forcedSubjects.has(row.user_sub)
        || !row.known || row.role_id !== row.previous_role || row.managed !== row.previous_managed
        || row.account_status !== row.previous_account_status));
    if (!changed.length) continue;
    const { rows: [advanced] } = await db.query<{ revision: string }>(`UPDATE app_role_sync_state
      SET authority_revision=authority_revision+1 WHERE client_id=$1 AND authority_revision<9223372036854775807
      RETURNING authority_revision::text AS revision`, [clientId]);
    if (!advanced) throw new Error('Role authority revision is exhausted.');
    for (let offset = 0; offset < changed.length; offset += 100) {
      const part = changed.slice(offset, offset + 100);
      await insertEvents(db, clientId, part.map(row => {
        const profile = row.account_status === 'active' && row.role_id !== null
          ? provisioningProfile(row, client.allowed_scopes) : undefined;
        return { type: 'account.roles_change', version: advanced.revision,
          payload: { sub: row.user_sub, role_id: row.role_id, account_status: row.account_status,
            authority_epoch: state.authority_epoch, authority_revision: advanced.revision,
            ...(profile ? { profile } : {}),
            ...(profile && Object.keys(profile).length ? { profile_revision: row.profile_revision } : {}) } };
      }));
      await db.query(`INSERT INTO app_role_effective(client_id,user_sub,role_id,managed,account_status,authority_revision)
        SELECT $1,v.user_sub,v.role_id,v.managed,v.account_status,$2::bigint
        FROM jsonb_to_recordset($3::jsonb) AS v(user_sub uuid,role_id integer,managed boolean,account_status text)
        ON CONFLICT(client_id,user_sub) DO UPDATE SET role_id=excluded.role_id,managed=excluded.managed,
          account_status=excluded.account_status,authority_revision=excluded.authority_revision`, [clientId, advanced.revision,
        JSON.stringify(part.map(row => ({ user_sub: row.user_sub, role_id: row.role_id, managed: row.managed, account_status: row.account_status })))]);
    }
    count += changed.length;
  }
  return count;
}

/** Caller owns the role-write transaction and has inserted identity + membership. */
export async function publishInitialUserAccess(db: pg.PoolClient, subject: string): Promise<number> {
  const clients = (await db.query<{ client_id: string }>(
    'SELECT client_id FROM app_role_catalogs ORDER BY client_id')).rows.map(row => row.client_id);
  // A newly created identity has no existing RP sessions to revoke. Do not
  // disclose it to an RP it cannot access; later grants publish normally.
  return publishRoleChanges(db, clients, [subject], { allowedOnly: true });
}
