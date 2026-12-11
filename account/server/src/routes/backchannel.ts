import { Router } from 'express';
import { jwtVerify,decodeProtectedHeader } from 'jose';
import { config } from '../config.js';
import { redis } from '../redis.js';
import { revokeBySsoSid } from '../session.js';
import {verifyEventsV2,type RejectCode,type EventBinding} from '../backchannel-v2.js';
import {processLogoutV2,LogoutV2Error,ACCOUNT_V2_NOOP_TYPES} from '../logout-v2.js';
import {signEventReceipt,accountVerification} from '../oidc.js';
import {verificationPolicy,type AccountVerificationProvider} from '../signature-policy.js';

// Generic back-channel event receiver (SSO -> this RP): POST /backchannel/events
// with a signed envelope {iss=SSO, aud=our client_id, iat, jti, events:[{id,
// type, payload}...]}. Logout is now an event TYPE on this channel (was the
// bespoke OIDC logout token). At-least-once safe: per-event dedupe by id;
// unknown types are ACKED so the SSO can add types without wedging us.

const SEEN_TTL = 7 * 24 * 3600;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export function createAccountBackchannelRouter(deps:{verification:AccountVerificationProvider;signReceipt:typeof signEventReceipt}){
if(!deps||typeof deps.verification!=='function'||typeof deps.signReceipt!=='function')throw new Error('invalid_signature_dependencies');
const backchannelRouter=Router();
const policy=async(purpose:'events-v1'|'events-v2')=>verificationPolicy(await deps.verification(purpose));
const receipt=deps.signReceipt;
backchannelRouter.post('/backchannel/events', async (req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  const token = (req.body ?? {}).event_token;
  if (typeof token !== 'string') {
    res.status(400).json({ error: 'missing_event_token' });
    return;
  }
  if(config.backchannelProtocol===2){
    if(!req.is('application/x-www-form-urlencoded')||Object.keys(req.body??{}).length!==1)return res.status(415).json({error:'invalid_event_form'});
    let request:EventBinding;
    try{const trusted=await policy('events-v2');request=await verifyEventsV2(token,trusted.keys,{issuer:config.issuer,audience:config.clientId,algorithms:trusted.algorithms});await trusted.assertCurrent(decodeProtectedHeader(token));}
    catch{return res.status(503).json({error:'events_unavailable'});}
    const reply=async(result:'completed'|'rejected',code?:RejectCode)=>{
      try{return res.status(200).json({receipt_token:await receipt(request,result,code)});}
      catch{return res.status(503).json({error:'events_unavailable'});}
    };
    if(request.events.some(event=>event.type!=='logout'&&!ACCOUNT_V2_NOOP_TYPES.includes(event.type)))return reply('rejected','unsupported_event');
    if(request.events.some(event=>event.type==='logout'&&(typeof event.payload.sid!=='string'||!UUID.test(event.payload.sid)
      ||typeof event.payload.sub!=='string'||!UUID.test(event.payload.sub))))return reply('rejected','invalid_event');
    try{await processLogoutV2(request.events,request.issuer,request.time.exp,config.redisUrl);}
    catch(error){
      if(error instanceof LogoutV2Error&&error.code==='event_conflict')return reply('rejected','event_conflict');
      return res.status(503).json({error:'events_unavailable'});
    }
    return reply('completed');
  }
  let payload;
  try {
    const trusted=await policy('events-v1');
    const verified = await jwtVerify(token, trusted.keys, {
      issuer: config.issuer,
      audience: config.clientId,
      algorithms: trusted.algorithms,
      typ: 'events+jwt',
      clockTolerance: 10,
      maxTokenAge: '5 minutes',
    });
    await trusted.assertCurrent(verified.protectedHeader);payload=verified.payload;
  } catch {
    res.status(401).json({ error: 'invalid_token' });
    return;
  }
  const events = payload.events;
  if (!Array.isArray(events) || events.length === 0 || events.length > 100) {
    res.status(400).json({ error: 'invalid_events' });
    return;
  }
  // Validate the entire logout batch before any member has effects.
  for (const raw of events) {
    if (!raw || typeof raw !== 'object' || typeof raw.id !== 'string' || !raw.id) {
      res.status(400).json({ error: 'invalid_event_id' }); return;
    }
    if (raw.type === 'logout' && (!UUID.test(raw.id) || typeof raw.payload?.sid !== 'string'
      || !UUID.test(raw.payload.sid) || typeof raw.payload?.sub !== 'string' || !UUID.test(raw.payload.sub))) {
      res.status(400).json({ error: 'invalid_logout_event' }); return;
    }
  }

  for (const raw of events as { id?: unknown; type?: unknown; payload?: unknown }[]) {
    const id = typeof raw.id === 'string' ? raw.id : null;
    const type = typeof raw.type === 'string' ? raw.type : '';
    if (!id) {
      res.status(400).json({ error: 'invalid_event_id' });
      return;
    }
    try {
      // Pre-effect seen keys from earlier releases are not proof of completion.
      // A duplicate repeats the idempotent effect until one delivery completes;
      // it must not acknowledge simply because another delivery is in progress.
      const completed = `evt:completed:v2:${UUID.test(id) ? id.toLowerCase() : id}`;
      if (await redis.get(completed)) continue;
      if (type === 'logout') {
        const p = raw.payload as { sid: string; sub: string };
        await revokeBySsoSid(p.sid, p.sub);
      } else {
        console.log(`events: acked unknown type '${type}'`);
      }
      await redis.set(completed, '1', 'EX', SEEN_TTL);
    } catch (e) {
      console.error(`events: ${type} failed:`, (e as Error).message);
      res.status(500).json({ error: 'processing_failed' });
      return;
    }
  }
  res.status(204).end();
});
return backchannelRouter;
}
// Production requests resolve the installed trusted profile at call time.
export const backchannelRouter=createAccountBackchannelRouter({
  verification:purpose=>accountVerification(purpose),signReceipt:signEventReceipt,
});
