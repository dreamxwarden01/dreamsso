import { Router, type Request, type Response } from 'express';
import crypto from 'node:crypto';
import argon2 from 'argon2';
import { uuidv7 } from 'uuidv7';
import { pool } from '../db.js';
import { config } from '../config.js';
import { getSetting, hasSetting } from '../settings.js';
import { createSession, loadSession, clientGeo } from '../oidc/sessions.js';
import { createTxn } from '../oidc/transactions.js';
import { startLoginFlow, LoginFlowInvalidatedError } from '../oidc/loginFlow.js';
import { sendEmail, isDefiniteMailFailure } from '../email.js';
import { renderRegistrationEmail } from '../emailTemplates.js';
import { renderErrorPage, renderLoginInterruptedPage } from '../views.js';
import { passwordComplexityOk } from './security.js';
import { isPortalAssertion } from './reset.js';
import { mintLoginTicket, redeemLoginTicket } from '../passwordReset.js';
import { audit } from '../audit.js';
import {
  issuePending, validatePending, dropPending,
  reserveRegistrationSend, releaseRegistrationSend,
  registrationLinkValidityMinutes, CODE_RE,
} from '../registration.js';

import { validDisplayName, validIdentityEmail } from '../rbac/provisioningProfile.js';
import { withRoleTransaction } from '../rbac/roleChanges.js';
import { lockInvitation, validateLockedInvitation, readInvitationPreview, InvitationError } from '../invitations.js';
import { queueInvitationMail, dispatchInvitationMailJob, trackInvitationMailWork, readInvitationProof, invitationProofHash } from '../invitationMail.js';
import { commitRegistration, registrationHeld } from '../registrationStore.js';
import { identityConflict } from '../identityConflicts.js';
import { rememberRegistrationHandoff, readRegistrationHandoff } from '../registrationHandoff.js';
import { kickDrain } from '../events.js';

export const registerRouter = Router();
const siteName = async () => (await getSetting('site_name', 'DreamSSO'))!;
const portalUrl = async () => (await getSetting('account_portal_url', config.accountPortalUrl))!;
const qstr = (v: unknown): string => typeof v === 'string' ? v : '';
const USERNAME_RE = /^[A-Za-z0-9_-]{3,20}$/;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const registrationEnabled = async () => (await getSetting('enable_registration','false')) === 'true';
const invitationRequired = async () => (await getSetting('require_invitation_code','true')) === 'true';
function fail(res: Response,error: unknown,requestId?:string) {
  const identity=requestId&&UUID_RE.test(requestId)?{request_id:requestId}:{};
  if(error instanceof InvitationError && error.code==='email_mismatch')
    return res.status(error.status).json({...identity,error:'email_mismatch',errors:{email:'email_mismatch'}});
  if(error instanceof InvitationError) {
    if(error.status===429&&typeof error.body.retry_after==='number')res.setHeader('Retry-After',String(Math.max(1,Math.ceil(error.body.retry_after))));
    return res.status(error.status).json({...identity,...error.body});
  }
  console.warn('registration_unavailable');return res.status(503).json({...identity,error:'registration_unavailable'});
}
function publicInvitation(row:any, recipient = false) {
  const status = row.used_at ? 'used' : row.voided_at ? 'revoked' : row.invalidated_at ? 'unavailable'
    : new Date(row.expires_at).getTime()<=Date.now() ? 'expired' : 'unused';
  return {code:row.code,label:'Invitation',status,role:{id:row.invited_role_slug,name:row.invited_role_label || row.invited_role_slug},
    created_at:row.created_at,expires_at:row.expires_at,
    ...(recipient ? {bound_email:row.bound_email,bound_at:row.bound_at,
      mail:{state:row.mail_state,at:row.mail_last_at,error_code:row.mail_error_code}} : {})};
}
async function currentInvitation(code:string, recipient = false) {
  const row=await readInvitationPreview(pool,code);
  if(!row)throw new InvitationError(404,'invalid_invitation');
  return publicInvitation(row,recipient);
}
async function proofFor(email:string,token:string,includeExpired=false) {
  const modern = await readInvitationProof(pool,email,token,includeExpired);
  if(modern) return {code:modern.code,expiresAt:new Date(modern.expires_at),modern:true};
  const old = await validatePending(email,token);
  if(!old) return null;
  return {code:old.code,expiresAt:new Date((old.createdAt+registrationLinkValidityMinutes*60)*1000),modern:false};
}

// Retired: an invitation code is not a capability to inspect recipient details.
registerRouter.post('/internal/register/invitation',(_req:Request,res:Response)=>res.status(404).json({error:'not_found'}));

registerRouter.post('/internal/register/start',async(req:Request,res:Response)=>{
  const deadline=Date.now()+12_500;
  const body=req.body??{};
  if(!(await isPortalAssertion(body,{method:req.method,path:req.path})))return res.status(401).json({error:'invalid_client'});
  if(!(await registrationEnabled()))return res.status(403).json({error:'registration_closed'});
  const requireCode=await invitationRequired();
  const email=qstr(body.email).trim().toLowerCase();
  // When invitations are disabled, even a stale or malicious supplied code is ignored.
  const code=requireCode?qstr(body.code).trim().toUpperCase():'';
  if(requireCode){
    if(!CODE_RE.test(code))return res.status(422).json({errors:{code:'invalid_code'}});
    if(!UUID_RE.test(qstr(body.request_id)))return res.status(422).json({error:'invalid_request_id'});
    const requestId=qstr(body.request_id).toLowerCase();
    let timer: ReturnType<typeof setTimeout>;
    try {
      const work=trackInvitationMailWork((async()=>{
        const result=await withRoleTransaction(async db=>{
          await db.query("SET LOCAL lock_timeout='3s'");
          const row=await lockInvitation(db,code);if(!row)throw new InvitationError(422,'invalid_invitation');
          await validateLockedInvitation(db,row,email,false);
          if(!validIdentityEmail(email))throw new InvitationError(422,'invalid_email');
          if((await db.query('SELECT 1 FROM identities WHERE email=$1 AND deleted_at IS NULL',[email])).rowCount)
            throw new InvitationError(422,'email_taken');
          await validateLockedInvitation(db,row,email,true);
          const locked=(await lockInvitation(db,code))!;
          const queued=await queueInvitationMail(db,locked,{actorSub:null,requestId,requireQueued:true});
          return {queued,expires_at:locked.expires_at};
        });
        if(!result.queued.jobId)throw Error('missing_mail_job');
        const job=await dispatchInvitationMailJob(result.queued.jobId,{deadline});
        const backoff=result.queued.retry_after??60;
        const common={request_id:requestId,expires_at:result.expires_at,resend_backoff:backoff};
        if(!job)return {status:202,body:{...common,result:'pending'}};
        const mail={state:job.state,at:job.finished_at??job.created_at,error_code:job.error_code};
        if(job.state==='sent')return {status:200,body:{...common,result:'sent',sent:true,mail}};
        if(job.state==='unknown')return {status:202,body:{...common,result:'unknown',mail,retry_after:backoff}};
        if(job.state==='failed')return {status:job.error_code==='email_not_configured'?503:502,
          body:{...common,error:job.error_code==='email_not_configured'?'email_not_configured':'send_failed',mail,retry_after:backoff}};
        return {status:202,body:{...common,result:'pending',mail}};
      })());
      const timeout=new Promise<null>(resolve=>{timer=setTimeout(()=>resolve(null),Math.max(0,deadline-Date.now()));});
      const outcome=await Promise.race([work,timeout]);
      if(!outcome)return res.status(202).json({result:'pending',request_id:requestId});
      return res.status(outcome.status).json(outcome.body);
    }catch(error){return fail(res,error,requestId);}
    finally{clearTimeout(timer!);}
  }

  // Open registration retains its short email-verification flow; invitations use the durable queue above.
  if(!validIdentityEmail(email))return res.status(422).json({errors:{email:'invalid_email'}});
  if((await pool.query('SELECT 1 FROM identities WHERE email=$1 AND deleted_at IS NULL',[email])).rowCount)
    return res.status(422).json({errors:{email:'email_taken'}});
  const [from,account,configured]=await Promise.all([getSetting('mail_from'),getSetting('cf_account_id'),hasSetting('cf_api_token')]);
  if(!from||!account||!configured)return res.status(503).json({error:'email_not_configured'});
  const slot=await reserveRegistrationSend(email);
  if(!slot.ok)return res.status(429).set('Retry-After',String(slot.retryAfter)).json({error:'rate_limited',retry_after:slot.retryAfter,can_retry:slot.canRetry});
  let providerStarted=false;
  try {
    const {token}=await issuePending(email,null);
    const pending=await validatePending(email,token);
    const message={to:email,...renderRegistrationEmail({siteName:await siteName(),link:`${await portalUrl()}/register/complete?email=${encodeURIComponent(email)}&token=${token}`,
      expiresAt:new Date(((pending?.createdAt??Math.floor(Date.now()/1000))+registrationLinkValidityMinutes*60)*1000).toISOString()})};
    providerStarted=true;
    const sent=await sendEmail(message);
    if(!sent.ok){
      if(!isDefiniteMailFailure(sent))return res.status(202).json({result:'unknown',mail:{state:'unknown',error_code:'delivery_unknown'},retry_after:slot.nextBackoff,resend_backoff:slot.nextBackoff});
      const released=await releaseRegistrationSend(email,slot.receipt);
      if(released.retryAfter)res.setHeader('Retry-After',String(released.retryAfter));
      return res.status(['not_configured','email_not_configured'].includes(sent.reason)?503:502).json({error:['not_configured','email_not_configured'].includes(sent.reason)?'email_not_configured':'send_failed',
        ...(released.retryAfter!==null?{retry_after:released.retryAfter,resend_backoff:released.retryAfter}:{})});
    }
    return res.json({result:'sent',sent:true,mail:{state:'sent',error_code:null},resend_backoff:slot.nextBackoff});
  }catch(error){
    if(!providerStarted)await releaseRegistrationSend(email,slot.receipt).catch(()=>{});
    throw error;
  }

});

registerRouter.post('/internal/register/validate',async(req:Request,res:Response)=>{
  const body=req.body??{};
  if(!(await isPortalAssertion(body,{method:req.method,path:req.path})))return res.status(401).json({error:'invalid_client'});
  if(!(await registrationEnabled()))return res.status(403).json({error:'registration_closed'});
  const email=qstr(body.email).trim().toLowerCase(),proof=await proofFor(email,qstr(body.token),true);
  if(!proof)return res.status(422).json({error:'invalid_token'});
  try {
    const invitation=proof.code?await currentInvitation(proof.code,true):null;
    if(invitation&&invitation.status!=='unused')return res.status(409).json({error:'invitation_'+invitation.status,invitation});
    if(invitation?.bound_email&&invitation.bound_email.toLowerCase()!==email)return res.status(403).json({error:'email_mismatch'});
    return res.json({valid:true,email,bound_email:invitation?.bound_email??email,expires_at:proof.expiresAt,invitation});
  }catch(error){return fail(res,error);}
});

registerRouter.post('/internal/register/check-username',async(req:Request,res:Response)=>{
  const body=req.body??{};
  if(!(await isPortalAssertion(body,{method:req.method,path:req.path})))return res.status(401).json({error:'invalid_client'});
  if(!(await registrationEnabled()))return res.status(403).json({error:'registration_closed'});
  const email=qstr(body.email).trim().toLowerCase(),proof=await proofFor(email,qstr(body.token));
  if(!proof)return res.status(422).json({error:'invalid_token'});
  try {
    if(proof.code){const invitation=await currentInvitation(proof.code,true);if(invitation.status!=='unused')return res.status(409).json({error:'invitation_'+invitation.status});
      if(invitation.bound_email&&invitation.bound_email.toLowerCase()!==email)return res.status(403).json({error:'email_mismatch'});}
    const username=qstr(body.username).trim();
    if(!USERNAME_RE.test(username))return res.status(422).json({errors:{username:'invalid_username'}});
    return res.json({available:!(await pool.query('SELECT 1 FROM identities WHERE username=$1 AND deleted_at IS NULL',[username])).rowCount});
  }catch(error){return fail(res,error);}
});

registerRouter.post('/internal/register/complete',async(req:Request,res:Response)=>{
  const body=req.body??{};
  if(!(await isPortalAssertion(body,{method:req.method,path:req.path})))return res.status(401).json({error:'invalid_client'});
  if(!(await registrationEnabled()))return res.status(403).json({error:'registration_closed'});
  const email=qstr(body.email).trim().toLowerCase(),token=qstr(body.token),displayName=qstr(body.display_name).trim(),password=qstr(body.password);
  // Older forms can still send a chosen name. Preserve their exact receipt
  // input while all representations of an absent name map to the same NULL.
  const username=qstr(body.username).trim() || null;
  const errors:Record<string,string>={};
  if ((body.username != null && typeof body.username !== 'string') || (username !== null && !USERNAME_RE.test(username))) {
    errors.username='invalid_username';
  }
  if(!validDisplayName(displayName))errors.display_name='invalid_display_name';
  if(!validIdentityEmail(email))errors.email='invalid_email';
  if(/\s/.test(password)||!passwordComplexityOk(password))errors.password='weak_password';
  if(Object.keys(errors).length)return res.status(422).json({errors});
  if(!/^[0-9a-f]{96}$/.test(token))return res.status(422).json({error:'invalid_token'});
  const proofHash=invitationProofHash(token);
  // A keyed digest avoids storing an offline password-check oracle in the retry receipt.
  const receiptKey=Buffer.from(crypto.hkdfSync('sha256',Buffer.from(config.keyEncryptionKey,'hex'),Buffer.alloc(0),'dreamsso:registration-receipt:v1',32));
  const requestHash=crypto.createHmac('sha256',receiptKey).update(JSON.stringify([email,username,displayName,password])).digest();
  const previous=(await pool.query('SELECT request_hash FROM registration_completions WHERE proof_hash=$1 AND retry_until>clock_timestamp()',[proofHash])).rows[0];
  if(previous){if(!Buffer.from(previous.request_hash).equals(requestHash))return res.status(409).json({error:'registration_completed'});
    return res.json({already_completed:true,complete_url:`${await portalUrl()}/auth/login`});}
  if(registrationHeld())return res.status(503).json({error:'registration_unavailable'});
  const proof=await proofFor(email,token);
  if(!proof)return res.status(422).json({error:'invalid_token'});
  const sub=uuidv7(),passwordHash=await argon2.hash(password,{type:argon2.argon2id});
  const db=await pool.connect();let result, loginFlowGeneration: string | undefined;
  try {
    await db.query('BEGIN');
    result=await commitRegistration(db,{sub,username,displayName,email,passwordHash,proofHash,requestHash,code:proof.code,proofExpiresAt:proof.expiresAt,modernProof:proof.modern});
    if (!result.replayed) loginFlowGeneration = await startLoginFlow(db);
    await db.query('COMMIT');
  }catch(error){
    await db.query('ROLLBACK').catch(()=>{});
    const conflict=identityConflict(error);
    if(conflict)return res.status(422).json({errors:{[conflict]:conflict+'_taken'}});
    return fail(res,error);
  }finally{db.release();}
  // The durable outbox is committed before delivery starts; the periodic pump
  // recovers a missed wakeup without duplicating the registration operation.
  kickDrain();
  if(result.replayed)return res.json({already_completed:true,complete_url:`${await portalUrl()}/auth/login`});
  // Post-commit Redis/ticket failures must not turn an existing account into an unexplained error.
  await dropPending(email).catch(()=>{});
  audit({actorSub:sub,actorLabel:username ? `${displayName} (${username})` : displayName,action:'user.register',detail:{invite:proof.code??undefined,role:result.role}});
  try{
    const ticket=await mintLoginTicket({sub,amr:['email'],acr:'urn:dreamsso:1fa',userLabel:displayName,loginFlowGeneration:loginFlowGeneration!});
    return res.json({complete_url:`${config.issuer}/welcome?ticket=${ticket}`});
  }catch{return res.json({already_completed:true,complete_url:`${await portalUrl()}/auth/login`});}
});

// GET /welcome?ticket= — the browser hop that turns a finished registration
// into a signed-in user; the same machinery as /reset/complete with
// registration-appropriate copy on a dead ticket.
// Express otherwise dispatches HEAD through GET, consuming a one-time ticket.
registerRouter.head('/welcome', (_req: Request, res: Response) => {
  res.setHeader('Cache-Control', 'no-store');
  return res.status(204).end();
});
registerRouter.get('/welcome', async (req: Request, res: Response) => {
  res.setHeader('Cache-Control', 'no-store');
  const rawTicket = qstr(req.query.ticket);
  const ticket = await redeemLoginTicket(rawTicket);
  const site = await siteName();
  const portal = await portalUrl();
  if (!ticket) {
    const receipt = await readRegistrationHandoff(rawTicket);
    if (receipt) {
      const session = await loadSession(req);
      if (session?.sid === receipt.sid && session.userSub === receipt.sub) {
        // Only resume ordinary portal navigation. Do not mint another session,
        // reuse a consumed KMSI transaction, or refresh the receipt deadline.
        return res.redirect(`${portal}/auth/login`);
      }
      // Diagnose a replay without logging the ticket, cookie or identity.
      console.warn(session ? 'registration_handoff_session_mismatch' : 'registration_handoff_session_missing');
    }
    const nonce = crypto.randomBytes(16).toString('base64');
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader(
      'Content-Security-Policy',
      `default-src 'none'; img-src 'self'; font-src 'self'; style-src 'self' 'nonce-${nonce}'; base-uri 'none'; frame-ancestors 'none'`,
    );
    return res.status(400).send(renderErrorPage(nonce, {
      title: 'Link expired',
      message: 'This sign-in link has expired or was already used. Your account was still created — just sign in normally.',
      code: 'ticket_expired',
      siteName: site,
      action: { href: portal, label: 'Open the account portal' },
    }));
  }
  let sid: string;
  try { ({ sid } = await createSession(res, {
    userSub: ticket.sub,
    loginFlowGeneration: ticket.loginFlowGeneration,
    amr: ticket.amr,
    acr: ticket.acr,
    ip: req.ip,
    userAgent: qstr(req.headers['user-agent']),
    ...clientGeo(req),
  })); } catch (error) {
    if (!(error instanceof LoginFlowInvalidatedError)) throw error;
    const nonce = crypto.randomBytes(16).toString('base64');
    res.setHeader('Content-Security-Policy', `default-src 'none'; img-src 'self'; font-src 'self'; style-src 'self' 'nonce-${nonce}'; base-uri 'none'; frame-ancestors 'none'`);
    return res.status(error.code === 'account_unavailable' ? 403 : 400).type('html').send(renderLoginInterruptedPage(nonce, {
      reason: error.code === 'account_unavailable' ? 'account_unavailable' : 'login_invalidated',
      siteName: site, restartUrl: `${portal}/auth/login`,
    }));
  }
  const next = `${portal}/auth/login`;
  const txnId = await createTxn({
    clientId: '', redirectUri: next, codeChallenge: '', codeChallengeMethod: '', scope: '',
    clientName: site, localNext: next,
    kmsi: {
      sid, sub: ticket.sub, userLabel: ticket.userLabel,
      amr: ticket.amr, acr: ticket.acr, authTime: Math.floor(Date.now() / 1000),
    },
  });
  try { await rememberRegistrationHandoff(rawTicket, { sid, sub: ticket.sub }); }
  catch { console.warn('registration_handoff_receipt_unavailable'); }
  res.redirect(`/login?txn=${encodeURIComponent(txnId)}`);
});
