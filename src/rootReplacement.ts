import type {PoolClient} from 'pg';
import {insertEvents} from './events/outboxStore.js';
import {verifyTransition} from './pqc/rootTransition.js';
import {bootstrapFingerprint} from './pqc/bootstrap.js';
import {members,record} from './pqc/schema.js';
import type {PeerPin} from './pqc/runtimeConfig.js';
import {EnrollmentError} from './directoryEnrollment.js';

export async function verifyRootChange(body:unknown,old:PeerPin,pin:PeerPin,audience:string){
  const invalid=(why:string)=>new EnrollmentError('directory_confirmation_invalid','jwks',why);
  if(!record(body)||!['planned','recovery'].includes(String(body.mode)))throw invalid('Choose a root replacement method.');
  try {
    members(body,['mode','directory','expectedFingerprint','confirmClientId','confirmFingerprint',
      ...(body.mode==='planned'?['transition']:[])]);
  } catch { throw invalid('Confirm this client and the new root.'); }
  if(pin.issuer!==old.issuer||pin.origin!==old.origin||body.confirmClientId!==old.issuer||
      body.expectedFingerprint!==bootstrapFingerprint(old.anchor)||body.confirmFingerprint!==bootstrapFingerprint(pin.anchor)||
      pin.anchor.publicKey.kid===old.anchor.publicKey.kid)
    throw invalid('Check the client ID and both root fingerprints. The new root must be different.');
  if(body.mode==='recovery')return {mode:'recovery' as const,expiresAt:null};
  try{
    const proof=await verifyTransition(body.transition,old.anchor,pin.anchor,pin.origin,audience);
    return {mode:'planned' as const,expiresAt:proof.expiresAt};
  }catch{throw invalid('The signed transition is invalid or expired. Generate a new proof from both directories.');}
}

/** Queue only this RP's logouts, leaving unrelated apps and shared browser sessions intact. */
export async function invalidateClientSessions(db:PoolClient,id:string){
  const {rows}=await db.query<{sid:string;user_sub:string}>(
    'SELECT sid,user_sub FROM sessions WHERE $1=ANY(clients) ORDER BY sid FOR UPDATE',[id]);
  await db.query('UPDATE refresh_tokens SET revoked_at=now() WHERE client_id=$1 AND revoked_at IS NULL',[id]);
  if(rows.length){
    await db.query('INSERT INTO rp_retired_sessions(sid,client_id) SELECT unnest($1::uuid[]),$2 ON CONFLICT DO NOTHING',
      [rows.map(r=>r.sid),id]);
    await insertEvents(db,id,rows.map(r=>({type:'logout',payload:{sid:r.sid,sub:r.user_sub}})));
    await db.query('UPDATE sessions SET clients=array_remove(clients,$1) WHERE $1=ANY(clients)',[id]);
  }
  return rows.length;
}
