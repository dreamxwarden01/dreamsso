import type pg from 'pg';
import { config } from '../config.js';
import { insertEvents, type EventQuery } from '../events/outboxStore.js';
import { scopesAllowed } from '../oidc/scopes.js';
import { provisioningProfile, type ProvisioningIdentity, type ProvisioningProfile } from './provisioningProfile.js';

export type ProfileChangePayload = {
  sub: string;
  profile_revision: string;
  profile: ProvisioningProfile;
};

/** Only for a successful code exchange or independently verified historical
 * evidence. The caller binds the existing registration and owns the transaction.
 * Never record authorization from a role, an attempted login or a session cookie. */
export async function recordRpLogin(db: EventQuery, sub: string, clientId: string, scopes: readonly string[]): Promise<void> {
  if (clientId === config.accountClientId) return;
  const granted = ['profile', 'email'].filter(scope => scopes.includes(scope));
  await db.query(`INSERT INTO rp_login_history(user_sub,client_id,granted_scopes)
    SELECT $1,client_id,$3::text[] FROM oauth_clients WHERE client_id=$2 AND NOT is_system
    ON CONFLICT (user_sub,client_id) DO UPDATE SET granted_scopes=ARRAY(
      SELECT scope FROM unnest(ARRAY['profile','email']) AS s(scope)
      WHERE scope=ANY(rp_login_history.granted_scopes || EXCLUDED.granted_scopes))
    WHERE NOT rp_login_history.granted_scopes @> EXCLUDED.granted_scopes`, [sub, clientId, granted]);
}

interface Recipient extends ProvisioningIdentity {
  profile_revision: string;
  client_id: string;
  allowed_scopes: string[];
  granted_scopes: string[] | null;
  current_grant: boolean;
}

// One statement for both the identity and the authority snapshot. Match
// accessStateStore's override → org default → catalog default, including an
// explicit NULL override and a role that disappeared from the catalog.
// An unmanaged RP's ability to accept logins is not a grant to all identities.
const recipientsSql = `
SELECT i.sub AS user_sub, i.username::text, i.display_name, i.avatar, i.email::text, i.email_verified,
       i.profile_revision::text, c.client_id, c.allowed_scopes, h.granted_scopes,
       (i.status='active' AND cat.client_id IS NOT NULL AND ar.role_id IS NOT NULL) AS current_grant
  FROM identities i CROSS JOIN oauth_clients c
  LEFT JOIN rp_login_history h ON h.user_sub=i.sub AND h.client_id=c.client_id
  LEFT JOIN app_role_catalogs cat ON cat.client_id=c.client_id
  LEFT JOIN user_org_roles ur ON ur.user_sub=i.sub
  LEFT JOIN org_role_app_defaults od ON od.role_slug=ur.org_role_slug AND od.client_id=c.client_id
  LEFT JOIN user_app_role_overrides ov ON ov.user_sub=i.sub AND ov.client_id=c.client_id
  LEFT JOIN app_roles ar ON ar.client_id=cat.client_id AND ar.role_id=CASE
    WHEN ov.user_sub IS NOT NULL THEN ov.app_role_id
    WHEN od.role_slug IS NOT NULL THEN od.app_role_id
    ELSE cat.default_role_id END
 WHERE ($1::uuid[] IS NULL OR i.sub=ANY($1)) AND i.deleted_at IS NULL AND c.disabled_at IS NULL
   AND NOT c.is_system AND c.client_id<>$2 AND NULLIF(btrim(c.events_uri),'') IS NOT NULL
   AND ($3::text IS NULL OR c.client_id=$3)
   AND (h.user_sub IS NOT NULL OR ar.role_id IS NOT NULL)`;

function project(row: Recipient): ProfileChangePayload | null {
  if (!scopesAllowed('openid', row.allowed_scopes)) return null;
  // A former member's record is restricted to the intersection of the
  // scopes previously granted and those the client may still receive.
  const scopes = row.current_grant ? row.allowed_scopes
    : row.allowed_scopes.filter(scope => row.granted_scopes?.includes(scope));
  if (!scopes.includes('profile') && !scopes.includes('email')) return null;
  const profile = provisioningProfile(row,scopes);
  return Object.keys(profile).length ? { sub:row.user_sub, profile_revision:row.profile_revision, profile } : null;
}

async function projections(db: EventQuery, sub: string, onlyClientId?: string) {
  const {rows} = await db.query(recipientsSql, [[sub],config.accountClientId,onlyClientId ?? null]);
  const result = new Map<string,ProfileChangePayload>();
  for (const row of rows as Recipient[]) {
    const payload = project(row);
    if (payload) result.set(row.client_id,payload);
  }
  return result;
}

/** Resolve one destination's bounded batch together. A null subject list is
 * reserved for explicit reconciliation of that single registration. */
export async function clientProfiles(db: EventQuery, clientId: string, subjects: readonly string[] | null, grantsIncluded = false) {
  if (!clientId) throw Error('missing_profile_destination');
  const result = new Map<string,ProfileChangePayload>();
  if (subjects?.length===0) return result;
  const {rows} = await db.query(recipientsSql,[subjects,config.accountClientId,clientId]);
  for (const row of rows as Recipient[]) {
    if (grantsIncluded && row.current_grant) continue; // already projected by the forced role snapshot
    const payload = project(row);
    if (payload) result.set(row.user_sub,payload);
  }
  return result;
}

export async function profileRecipients(db: EventQuery, sub: string): Promise<string[]> {
  return [...(await projections(db, sub)).keys()].sort();
}

/** Recompute at delivery/recovery time without trusting a stale queued grant. */
export async function currentProfilePayload(db: EventQuery, sub: string, clientId: string): Promise<ProfileChangePayload | null> {
  return (await projections(db, sub, clientId)).get(clientId) ?? null;
}

/** Caller owns the role-write transaction and the identity update lock.
 * Acquire destinations in the same order as other outbox writers. */
export async function enqueueProfileChanges(db: pg.PoolClient, sub: string, onlyClientId?: string,
  changed?: readonly ('profile' | 'email')[]): Promise<number> {
  const snapshots = await projections(db, sub, onlyClientId);
  let sent = 0;
  for (const client of [...snapshots.keys()].sort()) {
    const payload = snapshots.get(client)!;
    // Do not signal changes to a group this RP cannot see. For an eligible
    // recipient keep the full scoped snapshot, including explicit nulls.
    if (changed && !changed.some(scope => Object.hasOwn(payload.profile, scope === 'profile' ? 'name' : 'email'))) continue;
    await insertEvents(db, client, [{ type: 'account.identity_change', version: payload.profile_revision, payload }]);
    sent++;
  }
  return sent;
}
