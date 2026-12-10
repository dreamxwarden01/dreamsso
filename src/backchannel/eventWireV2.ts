import type pg from 'pg';
import {canonicalJson,sha256} from './protocolV2.js';
import {EventError,type IncomingEvent} from './rolesSync.js';

/** Caller owns the role transaction/lock. Existing v1 domain digests stay intact;
 * the first valid v2 delivery additionally binds its exact wire content. A later
 * retry with altered ignored/normalized fields is not the same v2 event. */
export async function bindEventWireV2(db:pg.PoolClient,source:string,events:readonly IncomingEvent[]):Promise<void>{
 for(const event of events){
  const digest=Buffer.from(sha256(canonicalJson({type:event.type,payload:event.payload})),'hex');
  const inserted=await db.query(`INSERT INTO processed_events_v2_wire(source,id,payload_digest)
    VALUES($1,$2,$3) ON CONFLICT(source,id) DO NOTHING RETURNING id`,[source,event.id,digest]);
  if(inserted.rows.length)continue;
  const {rows:[prior]}=await db.query('SELECT payload_digest FROM processed_events_v2_wire WHERE source=$1 AND id=$2 FOR UPDATE',[source,event.id]);
  if(!prior||!Buffer.isBuffer(prior.payload_digest)||prior.payload_digest.length!==32)throw Error('event_identity_unavailable');
  if(!prior.payload_digest.equals(digest))throw new EventError('event_identity_conflict',409);
 }
}
