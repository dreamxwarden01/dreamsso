import { Router } from 'express';
import { decodeJwt, decodeProtectedHeader, jwtVerify, errors, type JWTVerifyGetKey } from 'jose';
import type { ClientKeyContext } from '../clientKeys.js';
import { checkVerificationPolicy, type VerificationPolicy } from '../signaturePolicy.js';
import {verifyEventsV2,type EventBinding,type RejectCode} from './protocolV2.js';
import { EVENT_PATH, eventToken } from './eventForm.js';
import { EventError, assertEnvelopeCurrent, validateIncomingEvents, type EnvelopeTime, type IncomingEvent } from './rolesSync.js';

export interface EventClient { client_id: string; disabled_at: string | Date | null }
export interface EventReceiverDependencies<Client extends EventClient> {
  issuer: () => string;
  loadClient(id: string): Promise<Client | null>;
  verification(client: Client, context?: ClientKeyContext): VerificationPolicy | null | Promise<VerificationPolicy | null>;
  protocol?(clientId:string):1|2;
  signReceipt?(request:EventBinding,result:'completed'|'rejected',code?:RejectCode):Promise<string>;
  process(clientId: string, time: EnvelopeTime, events: readonly IncomingEvent[],protocol?:1|2): Promise<void>;
  afterCommit?: () => void;
  now?: () => number;
}

/** Verification never imports runtime configuration or opens a database connection. */
export function createEventReceiver<Client extends EventClient>(deps: EventReceiverDependencies<Client>) {
  const router = Router();
  router.post(EVENT_PATH, async (req, res) => {
    res.set('Cache-Control', 'no-store');
    const token = eventToken(req.body);
    if (!token) return res.status(400).json({ error: 'invalid_event_token' });
    let clientId: string;
    try {
      const untrusted = decodeJwt(token);
      if (typeof untrusted.iss !== 'string' || !untrusted.iss || untrusted.iss.length > 200) throw new Error();
      clientId = untrusted.iss;
    } catch { return res.status(400).json({ error: 'malformed_token' }); }
    let client: Client | null;
    try { client = await deps.loadClient(clientId); }
    catch { return res.status(503).json({ error: 'events_unavailable' }); }
    if (!client || client.disabled_at) return res.status(401).json({ error: 'unknown_client' });
    let policy: VerificationPolicy | null;
    try { const selected = await deps.verification(client, { operation: 'events' }); policy = selected ? checkVerificationPolicy(selected) : null; }
    catch { return res.status(503).json({ error: 'events_unavailable' }); }
    if (!policy) return res.status(401).json({ error: 'no_registered_key' });
    const keys = policy.keys;
    const protocol=deps.protocol?.(clientId)??1;
    let binding:EventBinding|undefined;
    const reply=async(result:'completed'|'rejected',code?:RejectCode)=>{
      try{if(!binding||!deps.signReceipt)throw Error();await policy!.assertCurrent(decodeProtectedHeader(token));const receipt_token=await deps.signReceipt(binding,result,code);return res.status(200).json({receipt_token});}
      catch{return res.status(503).json({error:'events_unavailable'});}
    };
    let time: EnvelopeTime, events: IncomingEvent[], keyUnavailable = false;
    try {
      const resolveKeys: JWTVerifyGetKey = async (header, flattened) => {
        try { return await keys!(header, flattened); }
        catch (error) {
          if (!(error instanceof errors.JWKSNoMatchingKey) && !(error instanceof errors.JWKSMultipleMatchingKeys)) keyUnavailable = true;
          throw error;
        }
      };
      if(protocol===2){
        binding=await verifyEventsV2(token,resolveKeys,{issuer:client.client_id,audience:deps.issuer(),now:deps.now?.(),algorithms:policy.algorithms});
        if(binding.events.some(event=>event.type!=='roles.sync'))return await reply('rejected','unsupported_event');
        time=binding.time;events=validateIncomingEvents(binding.events);
      }else{
      if (!policy.algorithms.includes('EdDSA')) return res.status(409).json({error:'protocol_unavailable'});
      const { payload } = await jwtVerify(token, resolveKeys, {
        algorithms:['EdDSA'],issuer: client.client_id, audience: deps.issuer(), typ: 'events+jwt',
        requiredClaims: ['iss', 'aud', 'iat', 'exp'], clockTolerance: 10, maxTokenAge: '5 minutes',
        currentDate: new Date(deps.now?.() ?? Date.now()),
      });
      time = { iat: payload.iat!, exp: payload.exp! };
      assertEnvelopeCurrent(time, deps.now?.() ?? Date.now());
      events = validateIncomingEvents(payload.events);
      }
      keyUnavailable = true;
      await policy.assertCurrent(decodeProtectedHeader(token));
      keyUnavailable = false;
    } catch (error) {
      if (error instanceof EventError){
        if(protocol===2&&binding&&error.status===400)return await reply('rejected','invalid_event');
        return res.status(error.status).json({error:error.code});
      }
      return res.status(keyUnavailable ? 503 : 401).json({ error: keyUnavailable ? 'events_unavailable' : 'invalid_token' });
    }
    try {
      await deps.process(client.client_id, time, events, protocol);
    } catch (error) {
      if (error instanceof EventError){
        if(protocol===2&&error.code==='event_identity_conflict')return await reply('rejected','event_conflict');
        return res.status(protocol===2?503:error.status).json({error:protocol===2?'events_unavailable':error.code});
      }
      // No SQL, signed payload, source-controlled name or remote error text in logs.
      console.warn('events: transaction unavailable');
      return res.status(503).json({ error: 'events_unavailable' });
    }
    try { deps.afterCommit?.(); } catch { /* SQL owns pending delivery; wakeup is optional. */ }
    if(protocol===2)return await reply('completed');
    return res.status(204).end();
  });
  return router;
}
