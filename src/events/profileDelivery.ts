import { isDeepStrictEqual } from 'node:util';
import { clientProfiles, type ProfileChangePayload } from '../rbac/profileChanges.js';
import type { EventQuery, WireEvent } from './outboxStore.js';

const subject = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i;
const hasProfile = (event: WireEvent) =>
  event.type === 'account.identity_change' || event.type === 'account.profile_change'
  || (event.type === 'account.roles_change' && Object.hasOwn(event.payload,'profile'));

function resolveBatch(db:EventQuery, client:string, events:readonly WireEvent[]) {
  const subjects = events.filter(hasProfile).map(e=>e.payload.sub)
    .filter((sub): sub is string => typeof sub==='string' && subject.test(sub));
  return clientProfiles(db,client,[...new Set(subjects)]);
}

// Keep the original authority facts and the destination. Re-check the current
// field grant even on retries. A profile alone never authorizes a new account.
function projection(event: WireEvent, cache: Map<string,ProfileChangePayload>) {
  const original = event.payload;
  const sub = typeof original.sub === 'string' ? original.sub.toLowerCase() : '';
  if (!subject.test(sub)) return null;
  const current = cache.get(sub);
  if (event.type === 'account.roles_change') {
    const {profile: _old, profile_revision: _revision, ...role} = original;
    const payload = current && original.account_status === 'active' && Number.isInteger(original.role_id)
      ? {...role,profile:current.profile,profile_revision:current.profile_revision}
      : {...role,profile:{}};
    return {type:'account.roles_change' as const,payload};
  }
  if (!current || event.type==='account.profile_change' && !Object.hasOwn(current.profile,'name')) return null;
  return {type:'account.identity_change' as const,payload:current};
}

// Only the holder of the destination row lock may replace pending work.
// Move the superseded receipt out of the FIFO slot, retaining its ID and
// immutable bytes. New content always gets a fresh ID in the original slot.
export async function refreshQueuedProfiles(db: EventQuery, client: string, events: readonly WireEvent[]) {
  const cache = await resolveBatch(db,client,events);
  let changed = false, retained = events.length;
  for (const event of events) {
    if (!hasProfile(event)) continue;
    const next = projection(event,cache);
    if (next?.type===event.type && isDeepStrictEqual(next.payload,event.payload)) continue;
    if (!next && event.type==='account.roles_change') throw Error('invalid_role_subject');
    const {rows:[previous]} = await db.query(`SELECT sequence::text,version::text FROM event_outbox
      WHERE target_client_id=$1 AND id=$2 AND status='pending' FOR UPDATE`,[client,event.id]);
    if (!previous) throw Error('profile_claim_changed');
    await db.query(`UPDATE event_outbox SET status='dead',last_error_code='superseded_by_reconcile',sequence=DEFAULT
      WHERE target_client_id=$1 AND id=$2 AND status='pending'`,[client,event.id]);
    if (next) {
      const version = next.type==='account.roles_change' ? previous.version : next.payload.profile_revision;
      await db.query(`INSERT INTO event_outbox(kind,target_client_id,payload,version,sequence)
        VALUES($1,$2,$3::jsonb,$4::bigint,$5::bigint)`,
        [next.type,client,JSON.stringify(next.payload),version,previous.sequence]);
    }
    if (!next) retained--;
    changed = true;
  }
  return changed ? retained : null;
}

// A permission change during signing must force a new claim, not a send.
export async function stillCurrent(db: EventQuery, client: string, batch: readonly WireEvent[]) {
  const cache = await resolveBatch(db,client,batch);
  for (const event of batch) {
    if (!hasProfile(event)) continue;
    const valid = projection(event,cache);
    if (valid?.type!==event.type || !isDeepStrictEqual(valid.payload,event.payload)) return false;
  }
  return true;
}
