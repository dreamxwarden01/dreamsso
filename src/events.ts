import crypto from 'node:crypto';
import {ActiveTasks} from './lifecycle.js';
import { SignJWT, decodeProtectedHeader } from 'jose';
import { pool } from './db.js';
import { redis } from './redis.js';
import { applicationTrust } from './applicationTrust.js';
import type { ActivationGate } from './pqc/activationScheduler.js';
import { signSelected } from './signaturePolicy.js';
import { s2sFetch } from './s2sFetch.js';
import { config } from './config.js';
import {clientKeySet} from './clientKeys.js';
import {backchannelProtocol} from './backchannel/protocolPolicy.js';
import {signEventsV2,verifyReceiptV2,receiptTokenFromResponse,ProtocolV2Error} from './backchannel/protocolV2.js';
import {
  createLegacyImporter, drainDestination, insertEvents, insertLegacyEvent,
  OutboxError, PostgresOutboxStore, type OutboundEvent, type LegacyRedis,
} from './events/outboxStore.js';
export type { OutboundEvent } from './events/outboxStore.js';

// PostgreSQL owns pending events and retry outcomes. Redis is read only during
// legacy import; all new enqueues are durable before their caller returns.
// Domain mutations need insertEvents on their own transaction. This standalone
// wrapper does not make unrelated avatar/settings mutations atomic. Logout uses
// the caller-owned sessionRevocation transaction instead.
export async function enqueueEvents(clientId: string, events: OutboundEvent[]): Promise<void> {
  const db = await pool.connect();let discard=false;
  try {
    await db.query('BEGIN');
    await insertEvents(db, clientId, events);
    if((await db.query('COMMIT')).command!=='COMMIT')throw new OutboxError('transaction_commit_unavailable');
  } catch (error) { try{await db.query('ROLLBACK');}catch{discard=true;}throw error; }
  finally { db.release(discard||undefined); }
  kickDrain();
}

const DEBOUNCE_MS = 2000;
const SWEEP_MS = 60_000;
let debounce: NodeJS.Timeout | null = null;
let draining = false;
let requested = false;
let activation: ActivationGate | undefined;
let started = false;
let stopping = false;
const activeTasks = new ActiveTasks();
const timers = new Set<NodeJS.Timeout>();
const report = (code: string): void => { console.warn(`event pump: ${code}`); };

export function kickDrain(): void {
  if (stopping || debounce) return;
  scheduleDrain(DEBOUNCE_MS);
}

/** An activation can make a whole destination eligible in one commit. */
export function wakeActivatedEvents(): void {
  if (stopping || !started) return;
  if (draining) { requested = true; return; }
  if (debounce) clearTimeout(debounce);
  scheduleDrain(0);
}

function scheduleDrain(delay: number): void {
  debounce = setTimeout(() => {
    debounce = null;
    if (!stopping) void activeTasks.track(drainAll()).catch(() => report('drain_failed'));
  }, delay);
  debounce.unref?.();
}

export async function drainAll(): Promise<void> {
  if (stopping) return;
  if (draining) { requested = true; return; }
  draining = true;
  try {
    const store = new PostgresOutboxStore(pool);
    const destinations = await store.destinations(32, activation?.excluded());
    for (let i = 0; i < destinations.length && !stopping; i += 4) {
      const results = await Promise.allSettled(destinations.slice(i, i + 4).map(clientId => drainDestination({
        store,
        awaitingActivation: activation?.awaitingActivation,
        deferPendingActivation: activation?.deferPendingActivation,
        stopping: () => stopping,
        protocol:backchannelProtocol,
        permanentEncodingFailure:error=>error instanceof ProtocolV2Error&&['payload_bounds','invalid_json','invalid_events','invalid_token'].includes(error.code),
        async sign(destination, events, protocol) {
          const signer = await applicationTrust().signer(destination, 'event-envelope');
          if(protocol===2){const token=await signEventsV2(events,{issuer:config.issuer,...signer},destination);await signer.assertCurrent();return token;}
          if(signer.algorithm!=='EdDSA')throw Error('protocol_unavailable');
          const now = Math.floor(Date.now() / 1000);
          return signSelected(new SignJWT({ events }).setProtectedHeader({ alg: signer.algorithm, kid: signer.kid, typ: 'events+jwt' })
            .setIssuer(config.issuer).setAudience(destination).setIssuedAt(now)
            .setExpirationTime(now + 120).setJti(crypto.randomUUID()),signer);
        },
        async send(uri, token, clientId, protocol) {
          const response = await s2sFetch(uri, {
            method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' },
            body: new URLSearchParams({ event_token: token }), signal: AbortSignal.timeout(5000),
            // Only the registered endpoint may receive or acknowledge this batch.
            redirect: 'manual',
          });
          if(protocol===2){
            const receipt=await receiptTokenFromResponse(response);
            const {rows:[client]}=await pool.query('SELECT client_id,jwks,jwks_uri,disabled_at FROM oauth_clients WHERE client_id=$1',[clientId]);
            if(!client||client.disabled_at)throw Error('receipt_unavailable');
            const policy=await applicationTrust().clientVerification(client,'event-receipt',{operation:'events'});if(!policy)throw Error('receipt_unavailable');
            const result=await verifyReceiptV2(receipt,token,policy.keys,{issuer:clientId,audience:config.issuer,algorithms:policy.algorithms});
            await policy.assertCurrent(decodeProtectedHeader(receipt));return result;
          }
          await response.body?.cancel().catch(() => {});
          return response.status;
        },
        report,
      }, clientId)));
      if (results.some(r => r.status === 'rejected')) report('destination_failed');
    }
    // Backoff and active leases are filtered in SQL, so successful overflow
    // continues after debounce without spinning on failed destinations.
    if (!stopping && (await store.destinations(1, activation?.excluded())).length) kickDrain();
  } finally {
    draining = false;
    // A wake can arrive while another destination is still in flight.
    if (requested) { requested = false; wakeActivatedEvents(); }
  }
}

const legacyRedis: LegacyRedis = {
  // Read the live Redis binding on each call, including installer reconnects.
  scan: (cursor, ...args) => redis.scan(cursor, ...args as ['MATCH', string, 'COUNT', string]),
  sscan: (key, cursor, ...args) => redis.sscan(key, cursor, ...args as ['COUNT', string]),
  zscan: (key, cursor, ...args) => redis.zscan(key, cursor, ...args as ['COUNT', string]),
  zrem: (key, member) => redis.zrem(key, member),
};
const importLegacy = createLegacyImporter({
  stopping: () => stopping,
  redis: legacyRedis,
  async persist(clientId, event) {
    const { withRoleTransaction, publishRoleChanges } = await import('./rbac/roleChanges.js');
    await withRoleTransaction(async db => {
      const inserted = await insertLegacyEvent(db, clientId, event);
      if (inserted && event.type === 'account.roles_change') {
        const sub = event.payload.sub;
        if (typeof sub !== 'string' || !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(sub)) {
          throw new OutboxError('legacy_role_subject_invalid');
        }
        if (await publishRoleChanges(db, [clientId], [sub], { force: true }) !== 1) {
          throw new OutboxError('legacy_role_unavailable');
        }
      }
    });
  },
  report(code, digest) { console.warn(`event import: ${code} member_sha256=${digest}`); },
});

async function cleanupArchive(): Promise<void> {
  await pool.query(`DELETE FROM event_outbox WHERE id IN (
    SELECT id FROM event_outbox WHERE status='delivered' AND delivered_at<now()-interval '30 days' LIMIT 1000)`);
  await pool.query(`DELETE FROM processed_events WHERE (source,id) IN (
    SELECT source,id FROM processed_events WHERE processed_at<now()-interval '7 days' LIMIT 1000)`);
  await pool.query(`DELETE FROM event_recoveries WHERE (client_id,request_id) IN (
    SELECT client_id,request_id FROM event_recoveries WHERE created_at<now()-interval '7 days' LIMIT 1000)`);
}

export function startEventPump(gate?: ActivationGate): void {
  if (started || stopping) return;
  activation = gate;
  started = true;
  const sweep = (): void => {
    if (stopping) return;
    void activeTasks.track(drainAll()).catch(() => report('sweep_failed'));
    // Redis availability cannot block current DB delivery. Exact old members
    // are removed only after their database transaction commits.
    void activeTasks.track(importLegacy()).then(kickDrain).catch(() => report('legacy_import_unavailable'));
  };
  sweep();
  const sweepTimer=setInterval(sweep, SWEEP_MS),cleanupTimer=setInterval(() => { if(!stopping)void activeTasks.track(cleanupArchive()).catch(() => report('cleanup_failed')); }, 3_600_000);
  for(const timer of [sweepTimer,cleanupTimer]){timer.unref();timers.add(timer);}
}

/** Pending DB events remain durable; finish owned claims without starting more. */
export function stopEventPump():void {
 stopping=true;if(debounce)clearTimeout(debounce);debounce=null;
 for(const timer of timers)clearInterval(timer);timers.clear();
}
export async function settleEventPump():Promise<void>{await activeTasks.settle();}
