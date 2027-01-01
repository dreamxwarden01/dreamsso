import type pg from 'pg';
import { pool } from './db.js';
import { withRoleTransaction } from './rbac/roleChanges.js';
import { enqueueProfileChanges } from './rbac/profileChanges.js';

interface LockedProfile {
  avatar: string | null; username: string | null; display_name: string;
  email: string | null; email_verified: boolean;
}
const columns = 'username::text,display_name,avatar,email::text,email_verified';

// Use the role writer's lock order. The edit, revision and delivery intent
// commit together, while HTTP delivery always happens outside the transaction.
export async function editProfile<T>(
  sub: string, write: (db: pg.PoolClient, before: LockedProfile) => Promise<T>,
  database: pg.Pool = pool,
): Promise<T | null> {
  return withRoleTransaction(async db => {
    const before = (await db.query<LockedProfile>(
      `SELECT ${columns} FROM identities WHERE sub=$1 AND deleted_at IS NULL FOR UPDATE`,
      [sub])).rows[0];
    if (!before) return null;
    const result = await write(db,before);
    const {rows:[after]} = await db.query<LockedProfile>(`SELECT ${columns} FROM identities WHERE sub=$1`,[sub]);
    if (!after) throw Error('profile_update_unconfirmed');
    const changed: ('profile'|'email')[] = [];
    if (after.username !== before.username || after.display_name !== before.display_name || after.avatar !== before.avatar) changed.push('profile');
    if (after.email !== before.email || after.email_verified !== before.email_verified) changed.push('email');
    if (changed.length) await enqueueProfileChanges(db,sub,undefined,changed);
    return result;
  },database,true);
}
