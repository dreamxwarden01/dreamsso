import type pg from 'pg';
import { applicationTrust } from '../applicationTrust.js';
import { signSelected } from '../signaturePolicy.js';
import crypto from 'node:crypto';
import { adminReturnPath } from '../adminReturnPath.js';
import path from 'node:path';
import fs from 'node:fs';
import express, { Router, type Request, type Response, type NextFunction } from 'express';
import { pool } from '../db.js';
import { redis } from '../redis.js';
import { config } from '../config.js';
import { loadSession, isStepupFresh, type ActiveSession } from '../oidc/sessions.js';
import { acceptedStepupMethods, stepupSatisfies } from '../oidc/stepupPolicy.js';
import { createTxn } from '../oidc/transactions.js';
import { forgetLogoutRecipient } from '../oidc/sessionRevocation.js';
import { hasPerm } from '../rbac/index.js';
import { countAuthenticators } from '../mfa.js';
import { countPasskeys } from '../webauthn.js';
import { getJwks, rotateSigningKey, getSigningKeyStatus } from '../keys.js';
import {readClientKeyStatus} from '../clientKeyStatus.js';
import {verifyRootChange,invalidateClientSessions} from '../rootReplacement.js';
import * as enrollment from '../directoryEnrollment.js';
import {directoryAdmission,directorySummary,localDirectoryAdmission} from '../clientTrust.js';
import {currentPqRuntime,schedulePeerActivation} from '../pqcBootstrap.js';
import {operationId} from '../pqc/preparedRotation.js';
import {relayKeyControl} from '../pqc/keyControlRelay.js';
import { verifyJwksUri, publicKeySet } from '../clientKeys.js';
import { SignJWT } from 'jose';
import { s2sFetch } from '../s2sFetch.js';
import * as mtls from '../mtls.js';
import { renderErrorPage } from '../views.js';
import {
  normalizeHostname, normalizePath, normalizeSlug, normalizeName, composeUrl, decomposeUrl,
} from '../clientNormalize.js';
import { getSetting, setSetting, setSecretSetting, hasSetting } from '../settings.js';
import { enqueueEvents, kickDrain } from '../events.js';
import { withRoleTransaction } from '../rbac/roleChanges.js';
import { FAILED_LOGOUT, readClientDelivery, recoverClientDelivery, setClientEnabled, reconcileChangedEndpoint, reconcileProfileScopes, ClientDeliveryError } from '../events/clientDelivery.js';
import { normalizeAppDisplay, ICON_ASSET_RE } from '../appDisplay.js';
import { appIcons, AppIconOperationError, invalidateIconFetch, sameIconSource } from '../appIconStore.js';
import { sendEmail } from '../email.js';
import { renderTestEmail } from '../emailTemplates.js';

// The SSO admin panel's API (/admin/api/*) — infrastructure administration:
// OIDC client registry, signing keys, settings. Same-origin with the SSO, so it
// authenticates with the MASTER SESSION COOKIE directly (no OIDC dance, no BFF),
// gated by org.siteSettings.sso. Mutations require the CSRF token issued by
// /admin/api/me (synchronizer token in the response body, echoed in a header —
// same principle as the login form's hidden field).
export const adminRouter = Router();

interface AdminRequest extends Request {
  adminSession?: ActiveSession;
}

const directoryDoor=(sid:string)=>'admin:directory:stepup:'+sid;
const CSRF_KEY = (sid: string) => `admin:csrf:${sid}`;
const CSRF_TTL = 60 * 60 * 12; // matches the master session's 12h

async function requireAdmin(req: AdminRequest, res: Response, next: NextFunction): Promise<void> {
  const session = await loadSession(req);
  if (!session) {
    res.status(401).json({ error: 'unauthenticated' });
    return;
  }
  if (!(await hasPerm(session.userSub, 'org.siteSettings.sso'))) {
    res.status(403).json({ error: 'permission_denied', permission: 'org.siteSettings.sso' });
    return;
  }
  req.adminSession = session;
  next();
}

async function requireCsrf(req: AdminRequest, res: Response, next: NextFunction): Promise<void> {
  const token = req.headers['x-csrf-token'];
  const expected = await redis.get(CSRF_KEY(req.adminSession!.sid));
  if (!expected || typeof token !== 'string' || token !== expected) {
    res.status(403).json({ error: 'csrf_failed' });
    return;
  }
  next();
}

function htmlNonce(res: Response): string {
  const nonce = crypto.randomBytes(16).toString('base64');
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader(
    'Content-Security-Policy',
    `default-src 'none'; img-src 'self'; font-src 'self'; style-src 'self' 'nonce-${nonce}'; base-uri 'none'; frame-ancestors 'none'`,
  );
  return nonce;
}

// The console SPA (Vite build). Assets are public (bundles aren't secrets — the
// data is behind /admin/api); the SHELL is gated like any app's front door.
const ADMIN_DIST = path.resolve(process.cwd(), 'admin-ui/dist');
adminRouter.use('/admin/assets', express.static(path.join(ADMIN_DIST, 'assets'), { immutable: true, maxAge: '1y' }));

// GET /admin (+ the SPA's client-side routes) — gated like any app: no session ->
// login bounce (landing back here), no permission -> styled denial, else the shell.
adminRouter.get(['/admin', '/admin/clients', '/admin/clients/:id', '/admin/keys', '/admin/settings'],
  async (req: Request, res: Response) => {
    const session = await loadSession(req);
    if (!session) return res.redirect('/admin/start-login?next=' + encodeURIComponent(adminReturnPath(req.path)));
    const siteName = (await getSetting('site_name', 'DreamSSO'))!;
    if (!(await hasPerm(session.userSub, 'org.siteSettings.sso'))) {
      const nonce = htmlNonce(res);
      return res.status(403).send(renderErrorPage(nonce, {
        title: 'No access',
        message: `You don't have access to the ${siteName} admin console. Contact your administrator if you believe this is a mistake.`,
        code: 'permission_denied',
        siteName,
      }));
    }
    // Step-up door: the console requires a fresh sudo window (setting-controlled,
    // OFF by default). STRONG-MANDATORY — passkey/totp per the admin's owned
    // factors (passkey preempts totp), fresh AND the recorded method matches; a
    // strong-factor login pre-clears it, so this fires when the stamp is absent,
    // aged out, or was a weaker method (e.g. a password-only login).
    if ((await getSetting('stepup_admin_required', 'false')) === 'true' || await redis.getdel(directoryDoor(session.sid)) === '1') {
      const { accepted: methods, enroll_required } = await acceptedStepupMethods(session.userSub, 'strong-mandatory');
      const fresh = await isStepupFresh(session.stepupAt);
      if (!stepupSatisfies(methods, session.stepupMethod, fresh)) {
        if (enroll_required) {
          // Links + names come from settings — never hardcoded.
          const portal = (await getSetting('account_portal_url', config.accountPortalUrl))!;
          const nonce = htmlNonce(res);
          return res.status(403).send(renderErrorPage(nonce, {
            title: 'Verification required',
            message: `The ${siteName} admin console requires a passkey or authenticator app. Add one in your account's Security settings, then come back.`,
            code: 'stepup_enroll_required',
            siteName,
            action: { href: portal + '/security', label: 'Open the account portal' },
          }));
        }
        const { rows: [id] } = await pool.query(
          'SELECT username, display_name FROM identities WHERE sub = $1',
          [session.userSub],
        );
        const next = adminReturnPath(req.path);
        const txnId = await createTxn({
          clientId: '', redirectUri: '', codeChallenge: '', codeChallengeMethod: '', scope: '',
          clientName: `${siteName} Admin`, localNext: next,
          mfa: {
            sub: session.userSub,
            // Step-up = already authenticated -> show the display name (fallback username).
            userLabel: id?.display_name || id?.username || 'your account',
            methods,
            attempts: 0,
            stepupSid: session.sid,
          },
        });
        return res.redirect(`/login?txn=${encodeURIComponent(txnId)}`);
      }
    }

    const index = path.join(ADMIN_DIST, 'index.html');
    if (!fs.existsSync(index)) {
      const nonce = htmlNonce(res);
      return res.status(200).send(renderErrorPage(nonce, {
        title: `${siteName} Admin`,
        message: 'The console UI is not built yet (admin-ui: npm run build) — the admin API is live.',
        code: 'shell_missing',
        siteName,
      }));
    }
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader(
      'Content-Security-Policy',
      "default-src 'none'; script-src 'self'; font-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; frame-ancestors 'none'",
    );
    res.sendFile(index);
  });

// GET /admin/start-login — local first-party login bounce for the panel. No OIDC
// client: the txn carries a local `next` path and POST /login just opens a session.
adminRouter.get('/admin/start-login', async (req: Request, res: Response) => {
  const next = adminReturnPath(req.query.next);
  const txnId = await createTxn({
    clientId: '', redirectUri: '', codeChallenge: '', codeChallengeMethod: '', scope: '',
    clientName: `${(await getSetting('site_name', 'DreamSSO'))!} Admin`, localNext: next,
  });
  res.redirect(`/login?txn=${encodeURIComponent(txnId)}`);
});

adminRouter.use('/admin/api', requireAdmin);

// When the admin step-up door is on, MUTATIONS demand a fresh sudo window too —
// the shell redirect only protects page entry; without this, a live session +
// CSRF token could keep mutating long after the window lapsed. GETs stay open
// (the door still gates the shell). The SPA reacts to 403 step_up_required by
// reloading through the shell, which routes into the challenge and back.
adminRouter.use('/admin/api', async (req: AdminRequest, res: Response, next: NextFunction) => {
  if (req.method === 'GET') return next();
  if ((await getSetting('stepup_admin_required', 'false')) !== 'true') return next();
  const { accepted } = await acceptedStepupMethods(req.adminSession!.userSub, 'strong-mandatory');
  const fresh = await isStepupFresh(req.adminSession!.stepupAt);
  if (!stepupSatisfies(accepted, req.adminSession!.stepupMethod, fresh)) {
    return res.status(403).json({ error: 'step_up_required' });
  }
  next();
});

// GET /admin/api/me — who am I + the CSRF token for mutations.
adminRouter.get('/admin/api/me', async (req: AdminRequest, res: Response) => {
  const s = req.adminSession!;
  const { rows: [id] } = await pool.query(
    'SELECT username, display_name, email, avatar FROM identities WHERE sub = $1',
    [s.userSub],
  );
  let csrf = await redis.get(CSRF_KEY(s.sid));
  if (!csrf) {
    csrf = crypto.randomBytes(24).toString('base64url');
    await redis.set(CSRF_KEY(s.sid), csrf, 'EX', CSRF_TTL);
  }
  res.json({
    sub: s.userSub,
    username: id?.username,
    display_name: id?.display_name,
    email: id?.email ?? null,
    avatar: id?.avatar ?? null,
    portal: (await getSetting('account_portal_url', config.accountPortalUrl))!,
    csrf,
  });
});

// --- OIDC client registry ---
// The API works in the same decomposed model as the form: ONE https hostname +
// relative paths; full URLs are composed server-side into the stored columns, so
// the /authorize exact-match layer is untouched. Normalization/validation comes
// from the SHARED module (src/clientNormalize.ts) the SPA also imports.

const SCOPES = ['openid', 'profile', 'email'];
// jwks_uri stays a full URL at the API (install-time bootstrap may point anywhere;
// http allowed for loopback only — local dev / tests).
const isUrl = (v: unknown): boolean => {
  if (typeof v !== 'string') return false;
  try {
    const u = new URL(v);
    if (u.protocol === 'https:') return true;
    return u.protocol === 'http:' && (u.hostname === 'localhost' || u.hostname === '127.0.0.1');
  } catch {
    return false;
  }
};

interface ClientInput {
  launch_uri: string | null;
  description: string | null;
  app_icon_url: string | null;
  name: string;
  hostname: string;
  redirect_paths: string[];
  events_path: string | null;
  jwks_uri: string | null;
  jwks: { keys: unknown[] } | null;
  allowed_scopes: string[];
  is_first_party: boolean;
  entry_policy: 'opt_in' | 'baseline';
}

// Normalize + validate the full decomposed shape (PATCH merges over the current
// row first, so validation always sees the complete picture).
function validateClientInput(body: Record<string, unknown>, directory = false): { errors: Record<string, string>; value: ClientInput } {
  const errors: Record<string, string> = {};
  const v = {} as ClientInput;

  const name = normalizeName(typeof body.name === 'string' ? body.name : '');
  if (name.error) errors.name = name.error;
  v.name = name.value;

  const host = normalizeHostname(typeof body.hostname === 'string' ? body.hostname : '');
  if (host.error) errors.hostname = host.error;
  v.hostname = host.value;

  if (!Array.isArray(body.redirect_paths) || body.redirect_paths.length === 0) {
    errors.redirect_paths = 'At least one redirect path';
    v.redirect_paths = [];
  } else {
    v.redirect_paths = [];
    for (const [i, raw] of body.redirect_paths.entries()) {
      const p = normalizePath(typeof raw === 'string' ? raw : '', v.hostname, { required: true });
      if (p.error) errors[`redirect_paths.${i}`] = p.error;
      v.redirect_paths.push(p.value);
    }
  }

  const bc = normalizePath(typeof body.events_path === 'string' ? body.events_path : '', v.hostname);
  if (bc.error) errors.events_path = bc.error;
  v.events_path = bc.value || null;

  if (body.jwks_uri != null && !isUrl(body.jwks_uri)) errors.jwks_uri = 'Valid https:// URL or null';
  v.jwks_uri = (body.jwks_uri as string) ?? null;

  const jwks = body.jwks as { keys?: unknown[] } | null | undefined;
  if (jwks != null && !(typeof jwks === 'object' && Array.isArray(jwks.keys) && jwks.keys.length > 0)) {
    errors.jwks = 'JWKS object with a non-empty keys array, or null';
  } else if(jwks != null) {
    try { publicKeySet(jwks); }
    catch { errors.jwks = 'JWKS must contain only public keys.'; }
  }
  v.jwks = (jwks as { keys: unknown[] }) ?? null;
  if (!directory && !v.jwks_uri && !v.jwks && !errors.jwks_uri && !errors.jwks) {
    errors.jwks = 'Provide jwks_uri or an inline JWKS (the client cannot authenticate without a key)';
  }

  if (!Array.isArray(body.allowed_scopes) || body.allowed_scopes.length === 0 ||
      !body.allowed_scopes.every((s) => SCOPES.includes(s as string))) {
    errors.allowed_scopes = `Subset of: ${SCOPES.join(', ')}`;
  }
  v.allowed_scopes = (body.allowed_scopes as string[]) ?? SCOPES;

  if (typeof body.is_first_party !== 'boolean') errors.is_first_party = 'Must be boolean';
  v.is_first_party = body.is_first_party as boolean;

  if (body.entry_policy !== 'opt_in' && body.entry_policy !== 'baseline') errors.entry_policy = 'opt_in or baseline';
  v.entry_policy = body.entry_policy as 'opt_in' | 'baseline';

  const display = normalizeAppDisplay(v.hostname, body);
  Object.assign(errors, display.errors);
  v.launch_uri=display.launch_uri;v.description=display.description;v.app_icon_url=display.app_icon_url;
  return { errors, value: v };
}


interface ClientRow {
  launch_uri: string | null;
  description: string | null;
  app_icon_url: string | null;
  icon_asset: string | null;
  icon_status: string;
  icon_error: unknown;
  icon_updated_at: string | null;
  icon_last_attempt_at: string | null;
  client_id: string;
  name: string;
  is_first_party: boolean;
  entry_policy: string;
  redirect_uris: string[];
  events_uri: string | null;
  jwks_uri: string | null;
  jwks: { keys: unknown[] } | null;
  has_inline_jwks: boolean;
  allowed_scopes: string[];
  is_system: boolean;
  disabled_at: string | null;
  created_at: string;
  updated_at: string;
}

// Derive the decomposed form-model from the stored full URLs.
function decomposeRow(row: ClientRow) {
  let hostname = '';
  try {
    hostname = new URL(row.redirect_uris[0]).hostname.toLowerCase();
  } catch { /* empty registration */ }
  return {
    ...row,
    hostname,
    redirect_paths: row.redirect_uris.map((u) => decomposeUrl(u, hostname)).filter((p): p is string => p != null),
    events_path: row.events_uri ? decomposeUrl(row.events_uri, hostname) : null,
  };
}

// jwks is PUBLIC key material — returned so the edit form can display the
// registered key instead of an empty paste box.
const CLIENT_COLS = `client_id, name, is_first_party, entry_policy, redirect_uris,
  events_uri, jwks_uri, jwks, (jwks IS NOT NULL) AS has_inline_jwks,
  allowed_scopes, is_system, disabled_at, created_at, updated_at,
  launch_uri, description, app_icon_url, icon_asset, icon_status, icon_error, icon_updated_at, icon_last_attempt_at`;

adminRouter.get('/admin/api/clients', async (_req: AdminRequest, res: Response) => {
  const { rows } = await pool.query<ClientRow>(`SELECT ${CLIENT_COLS},
    (SELECT count(*)::int FROM event_outbox WHERE target_client_id=oauth_clients.client_id AND ${FAILED_LOGOUT}) AS failed_logouts
    FROM oauth_clients ORDER BY created_at`);
  const runtime = currentPqRuntime();
  if (!runtime) return res.json({ clients: rows.map(decomposeRow) });
  try { res.json({ clients: rows.map(decomposeRow), directory: await directorySummary(runtime) }); }
  catch { res.status(503).json({error:'key_status_unavailable'}); }
});

type DirectoryRuntime = NonNullable<ReturnType<typeof currentPqRuntime>>;

/** Directory membership is an infrastructure trust decision even on sites where
 * ordinary admin edits are not configured to require a fresh verification. */
class DirectoryAuthError extends Error {
  constructor(readonly status:401|403,readonly code:string){super('Directory permission required.');}
}

async function assertDirectoryAdmin(req:AdminRequest,recheck=true):Promise<void>{
  const actor=req.adminSession!;
  if(recheck){
    const current=await loadSession(req);
    if(!current||current.sid!==actor.sid||current.userSub!==actor.userSub)
      throw new DirectoryAuthError(401,'unauthenticated');
    if(!await hasPerm(current.userSub,'org.siteSettings.sso'))throw new DirectoryAuthError(403,'permission_denied');
    const csrf=await redis.get(CSRF_KEY(current.sid));
    if(!csrf||csrf!==req.headers['x-csrf-token'])throw new DirectoryAuthError(403,'csrf_failed');
    req.adminSession=current;
  }
  const {accepted}=await acceptedStepupMethods(actor.userSub,'strong-mandatory');
  const current=req.adminSession!;
  if(stepupSatisfies(accepted,current.stepupMethod,await isStepupFresh(current.stepupAt)))return;
  // Reloading the original client route enters the strong MFA flow even if
  // ordinary admin edits do not require it.
  await redis.set(directoryDoor(actor.sid),'1','EX',180);
  throw new DirectoryAuthError(403,'step_up_required');
}

async function directoryWrite(req:AdminRequest,res:Response,next:NextFunction) {
  res.setHeader('Cache-Control','no-store');
  try {
    if(currentPqRuntime())await assertDirectoryAdmin(req,false);
    next();
  }catch(error){directoryError(res,error);}
}

function directoryError(res:Response, error:unknown) {
  if(error instanceof DirectoryAuthError)return res.status(error.status).json({error:error.code});
  const code=(error as {code?:unknown})?.code;
  if(code==='managed_reserved_identity')return res.status(409).json({error:'directory_root_used',
    errors:{jwks:'This root is already registered or retired. Choose a new directory identity.'}});
  if(code==='managed_suspend_required')return res.status(409).json({error:'directory_suspension_incomplete',
    errors:{jwks:'The suspension did not finish. Retry disabling this client before replacing its root.'}});
  if(code==='publisher_legacy_transition'||code==='directory_upgrade_busy'||code==='managed_busy')
    return res.status(409).json({error:code});
  if(code==='managed_static_binding')return res.status(409).json({error:'directory_scope_mismatch'});
  if(code==='system_client')return res.status(409).json({error:'system_client'});
  if ((error as {code?:unknown})?.code==='23505') return res.status(409).json({error:'client_id_taken'});
  if(error instanceof ClientDeliveryError)return res.status(error.status).json({error:error.code});
  const issue=error instanceof enrollment.EnrollmentError?error:enrollment.transportFailure(error,'jwks');
  return res.status(issue.status).json({error:issue.code,errors:{[issue.field]:issue.explanation}});
}

function directoryRequest(req: AdminRequest, res: Response,confirm=false) {
  const body=(req.body??{}) as Record<string,unknown>;
  const {errors,value}=validateClientInput(body,true);
  if(!confirm){
    // URL preview depends only on the destination and identity.
    for(const key of Object.keys(errors))if(!['hostname','jwks_uri','jwks'].includes(key))delete errors[key];
  }
  const id=typeof body.client_id==='string'?body.client_id:'';
  const slug=normalizeSlug(id);
  if(slug.error||slug.value!==id||id==='new'||Object.hasOwn(Object.prototype,id))errors.client_id='Use a lowercase client ID.';
  if(id===config.accountClientId)errors.client_id='This client ID is reserved.';
  if(value.jwks_uri||value.jwks)errors.jwks='Do not include legacy keys when registering a directory identity.';
  if(body.hostname!==value.hostname)errors.hostname='Use the exact registered bare hostname.';
  if(Object.keys(errors).length){res.status(422).json({errors});return null;}
  const review=enrollment.parseReview({id,hostname:value.hostname,directory:body.directory,
    issuer:config.issuer,actor:req.adminSession!},
    confirm);
  return {id,value,review};
}

async function existingClient(id:string){
  const {rows}=await pool.query<ClientRow>(`SELECT ${CLIENT_COLS} FROM oauth_clients WHERE client_id=$1`,[id]);
  return rows[0] as ClientRow|undefined;
}

adminRouter.post('/admin/api/clients/directory/review',requireCsrf,directoryWrite,async(req:AdminRequest,res:Response)=>{
  try{
    const runtime=currentPqRuntime();
    if(!runtime)return res.status(409).json({error:'directory_unavailable'});
    const request=directoryRequest(req,res);
    if(!request)return;
    const {id,review}=request;
    if(runtime.peerIds().includes(id)||await existingClient(id))throw enrollment.changedClient();
    await enrollment.checkReviewBudget(redis,req.adminSession!.userSub);
    const pin=await enrollment.resolvePin(review,mtls.outboundIdentity);
    await assertDirectoryAdmin(req);
    res.json(await enrollment.issueReview(redis,review,pin));
  }catch(error){directoryError(res,error);}
});

async function replacementContext(req:AdminRequest){
  const id=String(req.params.id),runtime=currentPqRuntime(),body=req.body??{};
  if(!runtime||id===config.accountClientId||!runtime.hasPeer(id))throw enrollment.changedClient();
  const client=await existingClient(id),peer=await runtime.peerStatus(id);
  if(!client?.disabled_at||client.is_system||!peer.replaceable||
      peer.fingerprint!==body.expectedFingerprint||new URL(client.redirect_uris[0]).origin!==peer.origin)
    throw enrollment.changedClient();
  const old=runtime.peerPin(id);
  const input={id,hostname:new URL(peer.origin).hostname,issuer:config.issuer,actor:req.adminSession!,
    replacement:{fingerprint:peer.fingerprint,epoch:peer.anchorEpoch,generation:peer.trustGeneration}};
  return {id,runtime,client,peer,old,body,input};
}

adminRouter.post('/admin/api/clients/:id/directory/review',requireCsrf,directoryWrite,async(req:AdminRequest,res:Response)=>{
  try{
    const {input,body}=await replacementContext(req);
    const review=enrollment.parseReview({...input,directory:{mode:'uri',jwks_uri:body.jwks_uri}});
    await enrollment.checkReviewBudget(redis,req.adminSession!.userSub);
    const pin=await enrollment.resolvePin(review,mtls.outboundIdentity);
    await assertDirectoryAdmin(req);await replacementContext(req);
    return res.json(await enrollment.issueReview(redis,review,pin));
  }catch(error){directoryError(res,error);}
});

adminRouter.post('/admin/api/clients/:id/directory/replace',requireCsrf,directoryWrite,async(req:AdminRequest,res:Response)=>{
  try{
    const {input,body,peer,client,runtime,old,id}=await replacementContext(req);
    const review=enrollment.parseReview({...input,directory:body.directory},true);
    const receipt=review.pasted?null:await enrollment.readReview(redis,review);
    const pin=receipt?.pin??{issuer:id,origin:peer.origin,anchor:review.pasted!};
    const proof=await verifyRootChange(body,old,pin,config.issuer);
    const actor=req.adminSession!.userSub;
    let claimed=false;
    const check=async()=>{
      await assertDirectoryAdmin(req);if(claimed)await receipt?.assertCurrent();
      if(proof.expiresAt!==null&&Date.now()>=proof.expiresAt*1000)throw enrollment.invalidReview();
    };
    const audit={mode:proof.mode,previous:peer.fingerprint,next:body.confirmFingerprint,generation:peer.trustGeneration};
    const locked=async(db:import('pg').PoolClient)=>{
      const {rows:[row]}=await db.query('SELECT is_system,disabled_at,redirect_uris FROM oauth_clients WHERE client_id=$1 FOR NO KEY UPDATE',[id]);
      if(!row?.disabled_at||row.is_system||new Date(row.disabled_at).getTime()!==new Date(client.disabled_at!).getTime()||
          new URL(row.redirect_uris[0]).origin!==pin.origin||(await runtime.peerStatus(id)).fingerprint!==peer.fingerprint)
        throw enrollment.changedClient();
      await check();
    };
    const updated=await runtime.withRootReplacement(pin,peer.fingerprint,actor,async(prepare,commit)=>{
      // The service serializes registration and root changes. Validate and
      // settle suspension before using the ticket or cutting off sessions.
      await withRoleTransaction(async db=>{
        await locked(db);
        await prepare();
        await check();
        await receipt?.claim();claimed=true;
        const count=await invalidateClientSessions(db,id);
        await db.query(`INSERT INTO org_audit_log(actor_sub,actor_label,target_label,action,detail)
          VALUES($1::uuid,($1::uuid)::text,$2,'client.root_replacement_requested',$3)`,
          [actor,id,JSON.stringify({...audit,logoutCount:count})]);
      },pool,true);
      // No key changes until the targeted session cutoff is durable.
      return withRoleTransaction(async db=>{
        await locked(db);
        const current=await commit(check);
        await db.query(`INSERT INTO org_audit_log(actor_sub,actor_label,target_label,action,detail)
          VALUES($1::uuid,($1::uuid)::text,$2,'client.root_replaced',$3)`,
          [actor,id,JSON.stringify({...audit,generation:current.trustGeneration})]);
        return current;
      },pool,true);
    });
    return res.json({peer:updated});
  }catch(error){directoryError(res,error);}
});

adminRouter.post('/admin/api/clients/:id/directory/refresh',requireCsrf,directoryWrite,async(req:AdminRequest,res:Response)=>{
  try{
    const id=String(req.params.id),runtime=currentPqRuntime();
    if(!runtime?.hasPeer(id))throw enrollment.changedClient();
    await enrollment.checkReviewBudget(redis,req.adminSession!.userSub);
    const progress=await runtime.peerStatus(id);
    if(runtime.isManagedPeer(id)||progress.replaceable||(id===config.accountClientId&&progress.rolloutState)){
      // Explicit checks may activate a registered peer, never an orphan or a suspended client.
      const current=await existingClient(id);
      if(!current||current.disabled_at||(current.is_system&&id!==config.accountClientId)||new URL(current.redirect_uris[0]).origin!==runtime.peerOrigin(id))throw enrollment.changedClient();
      await runtime.refreshPeer(id,async()=>{
        await assertDirectoryAdmin(req);
        const row=await existingClient(id);
        if(!row||row.disabled_at||(row.is_system&&id!==config.accountClientId)||new URL(row.redirect_uris[0]).origin!==runtime.peerOrigin(id))throw enrollment.changedClient();
      });
    }else{
      const message=await directoryAdmission(runtime,id,new URL(runtime.peerOrigin(id)).hostname,id===config.accountClientId);
      if(message)throw enrollment.unavailable();
    }
    await assertDirectoryAdmin(req);
    res.json({peer:await runtime.peerStatus(id)});
  }catch(error){directoryError(res,error);}
});

async function insertClient(id:string,value:ClientInput,db:pg.PoolClient) {
  const saved=await db.query<ClientRow>(
    `INSERT INTO oauth_clients
       (client_id, name, is_first_party, entry_policy, redirect_uris,
        events_uri, jwks_uri, jwks, allowed_scopes, launch_uri, description, app_icon_url)
     VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
     RETURNING ${CLIENT_COLS}`,
    [id, value.name, value.is_first_party, value.entry_policy,
     value.redirect_paths.map(p=>composeUrl(value.hostname,p)),
     value.events_path?composeUrl(value.hostname,value.events_path):null,
     value.jwks_uri,value.jwks,value.allowed_scopes,value.launch_uri,value.description,value.app_icon_url]);
  // A pre-upgrade removal can have left this ID in sessions.clients.
  // Only a successful, still-uncommitted INSERT owns the new registration.
  // Conflict retries must never detach an existing client's participants.
  await forgetLogoutRecipient(db,id);
  return saved;
}

// All managed client creations and removals use the same role-write lock.
// Re-read the durable SQL result before compensating a failed/ambiguous commit.
// Never clear issuance for another request that already registered or enabled it.
async function reconcileManagedAccess(runtime:DirectoryRuntime,id:string,actor:string,allowHold=false) {
  if(!runtime.isManagedPeer(id)&&(!runtime.hasPeer(id)||!(await runtime.peerStatus(id)).replaceable))return;
  const enabled=await withRoleTransaction(async db=>{
    const {rows:[client]}=await db.query('SELECT is_system,disabled_at FROM oauth_clients WHERE client_id=$1 FOR UPDATE',[id]);
    if(client?.is_system || (!client&&!allowHold))return;
    if(client&&!client.disabled_at)return true;
    const peer=await runtime.peerStatus(id);
    if(peer.state==='removed')return;
    if(client)await runtime.suspendPeer(id,actor);
    else if(peer.state==='active')await runtime.holdPeer(id);
  },pool,true);
  // A lost COMMIT response must not strand an otherwise valid registration.
  if(enabled&&runtime.isManagedPeer(id))schedulePeerActivation(id);
}

async function finishManagedClient(runtime:DirectoryRuntime,id:string,value:ClientInput,req:AdminRequest,res:Response,
  register?:(assertCurrent:()=>Promise<void>)=>Promise<void>,assertReview?:()=>Promise<void>){
  const assertCurrent=async()=>{
    await assertDirectoryAdmin(req);
    if(assertReview)await assertReview();
  };
  try{
    if(register)await register(assertCurrent);
    await assertCurrent();
    // Keep registration offline. Only schedule the proof after SQL commit.
    const peer=await runtime.peerStatus(id);
    if(peer.state!=='active'||peer.origin!=='https://'+value.hostname||!runtime.isManagedPeer(id))
      throw enrollment.changedClient();
    const client=await withRoleTransaction(async db=>{
      const current=await runtime.peerStatus(id);
      if(current.state!=='active'||current.fingerprint!==peer.fingerprint||current.origin!==peer.origin)
        throw enrollment.changedClient();
      await assertCurrent();
      const {rows:[saved]}=await insertClient(id,value,db);
      await db.query(`INSERT INTO org_audit_log(actor_sub,actor_label,target_label,action,detail)
        VALUES($1::uuid,($1::uuid)::text,$2,'client.directory_registered',$3)`,
        [req.adminSession!.userSub,id,JSON.stringify({fingerprint:current.fingerprint,origin:current.origin})]);
      return saved;
    },pool,true);
    schedulePeerActivation(id,true);
    return res.status(201).json({client:decomposeRow(client),peer});
  }catch(error){
    await reconcileManagedAccess(runtime,id,req.adminSession!.userSub,true);
    throw error;
  }
}

async function confirmDirectoryClient(runtime:DirectoryRuntime,req:AdminRequest,res:Response){
  const request=directoryRequest(req,res,true);
  if(!request)return;
  const {id,value,review}=request;
  const receipt=review.pasted?null:await enrollment.readReview(redis,review);
  const pin=receipt?.pin??{issuer:id,origin:review.origin,anchor:review.pasted!};
  const existing=await existingClient(id);
  if(receipt?.used||existing){
    // An exact retry can observe the result of the first attempt. A consumed
    // ticket never authorizes a second trust-store write or another OAuth row.
    if(!runtime.isManagedPeer(id))throw enrollment.invalidReview();
    const peer=await runtime.peerStatus(id);
    if(peer.state!=='active'||peer.fingerprint!==enrollment.rootFingerprint(pin.anchor)||peer.origin!==review.origin)
      throw enrollment.changedClient();
    if(!existing)throw enrollment.changedClient();
    const stored=validateClientInput(decomposeRow(existing),true);
    if(existing.is_system||existing.disabled_at||Object.keys(stored.errors).length||JSON.stringify(value)!==JSON.stringify(stored.value))
      throw enrollment.changedClient();
    if(!peer.ready)schedulePeerActivation(id);
    return res.status(201).json({client:decomposeRow(existing),peer});
  }
  if(runtime.peerIds().includes(id))throw enrollment.changedClient();
  const actor=req.adminSession!.userSub;
  await assertDirectoryAdmin(req);
  await receipt?.claim();
  return finishManagedClient(runtime,id,value,req,res,
    guard=>runtime.enrollPeer(pin,actor,guard),receipt?.assertCurrent);
}

adminRouter.post('/admin/api/clients', requireCsrf,directoryWrite,async (req: AdminRequest, res: Response) => {
  const body = (req.body ?? {}) as Record<string, unknown>;
  const runtime = currentPqRuntime();
  try{
    if(Object.hasOwn(body,'directory')){
      if(!runtime)return res.status(409).json({error:'directory_unavailable'});
      return await confirmDirectoryClient(runtime,req,res);
    }
    const {errors,value}=validateClientInput(body,!!runtime);
    const slug=normalizeSlug(typeof body.client_id==='string'?body.client_id:'');
    if(slug.error)errors.client_id=slug.error;
    if(runtime&&(value.jwks_uri||value.jwks))errors.jwks='Register this client through the signing directory.';
    if(runtime&&slug.value===config.accountClientId)errors.client_id='This client ID is reserved.';
    if(Object.keys(errors).length)return res.status(422).json({errors});
    if(runtime){
      if(runtime.isManagedPeer(slug.value)){
        if(await existingClient(slug.value)||!runtime.hasPeer(slug.value)||runtime.peerOrigin(slug.value)!=='https://'+value.hostname)
          throw enrollment.changedClient();
        return await finishManagedClient(runtime,slug.value,value,req,res);
      }
      const message=await localDirectoryAdmission(runtime,slug.value,value.hostname);
      if(message)return res.status(422).json({errors:{client_id:message}});
      await assertDirectoryAdmin(req);
    }else if(value.jwks_uri){
      const fetched=await verifyJwksUri(value.jwks_uri);
      if(fetched.error)return res.status(422).json({errors:{jwks_uri:fetched.error}});
      value.jwks=fetched.jwks!;
    }
    const {rows:[client]}=await withRoleTransaction(db=>insertClient(slug.value,value,db),pool,true);
    res.status(201).json({client:decomposeRow(client)});
  }catch(error){directoryError(res,error);}
});

// PATCH: merge the provided fields over the current row's decomposed model, then
// validate the COMPLETE shape — so a hostname change re-validates every path, and
// a path change is checked against the effective hostname.
adminRouter.patch('/admin/api/clients/:id', requireCsrf, directoryWrite, async (req: AdminRequest, res: Response) => {
  const { rows: cur } = await pool.query<ClientRow>(
    `SELECT ${CLIENT_COLS} FROM oauth_clients WHERE client_id = $1`,
    [req.params.id],
  );
  if (!cur[0]) return res.status(404).json({ error: 'not_found' });
  const current = decomposeRow(cur[0]);
  const body = (req.body ?? {}) as Record<string, unknown>;
  if(Object.hasOwn(body,'directory'))return res.status(422).json({errors:{jwks:'Use the directory registration process to manage trust.'}});
  const merged: Record<string, unknown> = {
    name: current.name,
    hostname: current.hostname,
    redirect_paths: current.redirect_paths,
    events_path: current.events_path,
    jwks_uri: current.jwks_uri,
    jwks: cur[0].jwks,
    allowed_scopes: current.allowed_scopes,
    is_first_party: current.is_first_party,
    entry_policy: current.entry_policy,
    launch_uri: current.launch_uri,
    description: current.description,
    app_icon_url: current.app_icon_url,
    ...body,
  };
  const runtime = currentPqRuntime();
  const pinned = runtime?.peerIds().includes(current.client_id);
  const { errors, value } = validateClientInput(merged, !!pinned);
  if (runtime && pinned) {
    const status = await runtime.peerStatus(current.client_id);
    if (status.state !== 'active') errors.client_id = 'This directory participant is inactive.';
    if (value.hostname !== current.hostname && status.origin !== 'https://' + value.hostname)
      errors.hostname = 'The hostname must match the signing directory.';
    if (!current.jwks_uri && !current.jwks && (value.jwks_uri || value.jwks))
      errors.jwks = 'This client is managed by the signing directory.';
  }
  if (Object.keys(errors).length) return res.status(422).json({ errors });

  // Re-confirm the key only when the jwks_uri actually changed; the fetch
  // result refreshes the inline snapshot.
  if (body.jwks_uri !== undefined && value.jwks_uri && value.jwks_uri !== current.jwks_uri) {
    const fetched = await verifyJwksUri(value.jwks_uri);
    if (fetched.error) return res.status(422).json({ errors: { jwks_uri: fetched.error } });
    value.jwks = fetched.jwks!;
  }

  try {
    await withRoleTransaction(async db => {
      const id = String(req.params.id);
      const { rows: [previous] } = await db.query('SELECT client_id,name,events_uri,app_icon_url,launch_uri,redirect_uris,allowed_scopes FROM oauth_clients WHERE client_id=$1 FOR NO KEY UPDATE', [id]);
      if (!previous) throw new ClientDeliveryError(404, 'not_found');
      const endpoint = value.events_path ? composeUrl(value.hostname, value.events_path) : null;
      await db.query(`UPDATE oauth_clients SET name=$2,is_first_party=$3,entry_policy=$4,redirect_uris=$5,
        events_uri=$6,jwks_uri=$7,jwks=$8,allowed_scopes=$9,launch_uri=$10,description=$11,app_icon_url=$12 WHERE client_id=$1`,
        [id, value.name, value.is_first_party, value.entry_policy,
          value.redirect_paths.map(path => composeUrl(value.hostname, path)), endpoint,
          value.jwks_uri, value.jwks, value.allowed_scopes, value.launch_uri, value.description, value.app_icon_url]);
      if(!sameIconSource(previous,{client_id:id,name:value.name,app_icon_url:value.app_icon_url,launch_uri:value.launch_uri,redirect_uris:value.redirect_paths.map(path=>composeUrl(value.hostname,path))}))await invalidateIconFetch(db,id);
      const profileScopeChanged = ['openid','email','profile'].some(scope =>
        previous.allowed_scopes.includes(scope) !== value.allowed_scopes.includes(scope));
      if (previous.events_uri !== endpoint) await reconcileChangedEndpoint(db, id);
      else if (profileScopeChanged) await reconcileProfileScopes(db, id);
    });
    kickDrain();res.status(204).end();
  } catch (error) { deliveryFailure(res, error); }
});

// Explicit icon actions only. Reading clients, sessions or operation status
// never initiates an outbound fetch. A request UUID also reconciles lost202s.
function iconOperationFailure(res:Response,error:unknown){
  if(error instanceof AppIconOperationError)return res.status(error.status).json({error:error.code});
  console.warn('App icon operation unavailable.');return res.status(503).json({error:'icon_operation_unavailable'});
}
adminRouter.post('/admin/api/clients/:id/icon/refresh',requireCsrf,async(req:AdminRequest,res:Response)=>{
  try{const operation=await appIcons.refresh('single',req.adminSession!.userSub,String(req.body?.request_id||''),String(req.params.id));res.status(operation.status==='complete'?200:202).json({operation});}
  catch(error){iconOperationFailure(res,error);}
});
adminRouter.post('/admin/api/client-icons/refresh',requireCsrf,async(req:AdminRequest,res:Response)=>{
  try{const operation=await appIcons.refresh('all',req.adminSession!.userSub,String(req.body?.request_id||''));res.status(operation.status==='complete'?200:202).json({operation});}
  catch(error){iconOperationFailure(res,error);}
});
adminRouter.get('/admin/api/client-icons/operations/:id',async(req:AdminRequest,res:Response)=>{
  try{res.json({operation:await appIcons.operation(String(req.params.id))});}catch(error){iconOperationFailure(res,error);}
});
adminRouter.post('/admin/api/clients/:id/icon/remove',requireCsrf,async(req:AdminRequest,res:Response)=>{
  try{await appIcons.remove(req.adminSession!.userSub,String(req.body?.request_id||''),String(req.params.id));
    const {rows:[client]}=await pool.query<ClientRow>(`SELECT ${CLIENT_COLS} FROM oauth_clients WHERE client_id=$1`,[req.params.id]);
    if(!client)return res.status(404).json({error:'client_not_found'});res.json({client:decomposeRow(client)});
  }catch(error){iconOperationFailure(res,error);}
});
adminRouter.get('/admin/api/client-icons/assets/:asset',async(req:AdminRequest,res:Response)=>{
 const key=String(req.params.asset);if(!ICON_ASSET_RE.test(key))return res.status(404).end();
 try{const {rows:[asset]}=await pool.query('SELECT content FROM app_icon_assets WHERE asset_key=$1',[key]);
  if(!asset)return res.status(404).end();res.set({'Cache-Control':'private, max-age=31536000, immutable','X-Content-Type-Options':'nosniff'}).type('image/webp').send(asset.content);
 }catch{res.status(503).end();}
});

// POST /admin/api/clients/:id/request-role-sync — the manual refresh: ask the
// RP (roles.sync_request through the event channel, coalesced) to push its
// latest role catalog. The reply lands asynchronously in app_roles.
adminRouter.post('/admin/api/clients/:id/request-role-sync', requireCsrf, async (req: AdminRequest, res: Response) => {
  const { rows: [client] } = await pool.query(
    'SELECT client_id, events_uri, disabled_at FROM oauth_clients WHERE client_id = $1',
    [req.params.id],
  );
  if (!client) return res.status(404).json({ error: 'not_found' });
  if (client.disabled_at) return res.status(409).json({ error: 'client_disabled' });
  if (!client.events_uri) return res.status(409).json({ error: 'no_events_endpoint' });
  await enqueueEvents(client.client_id, [{ type: 'roles.sync_request', payload: {} }]);
  res.status(204).end();
});

// GET /admin/api/clients/:id/role-catalog — channel visibility: the mirrored
// catalog + sync freshness (the Org UI's role list reads this too).
adminRouter.get('/admin/api/clients/:id/role-catalog', async (req: AdminRequest, res: Response) => {
  const { rows: [cat] } = await pool.query(
    'SELECT default_role_id, synced_at FROM app_role_catalogs WHERE client_id = $1',
    [req.params.id],
  );
  // Sort: higher privilege (smaller level) first; ties by role_id.
  const { rows: roles } = await pool.query(
    'SELECT role_id, name, level, is_system FROM app_roles WHERE client_id = $1 ORDER BY level ASC, role_id ASC',
    [req.params.id],
  );
  res.json({
    synced_at: cat?.synced_at ?? null,
    default_role_id: cat?.default_role_id ?? null,
    roles,
  });
});

function deliveryFailure(res: Response, error: unknown) {
  if (!(error instanceof ClientDeliveryError)) console.error('admin_delivery_unavailable');
  return error instanceof ClientDeliveryError
    ? res.status(error.status).json({ error: error.code })
    : res.status(503).json({ error: 'delivery_unavailable' });
}

adminRouter.get('/admin/api/clients/:id/delivery', async (req: AdminRequest, res) => {
  res.setHeader('Cache-Control', 'no-store');
  try { res.json({ delivery: await readClientDelivery(pool, String(req.params.id)) }); }
  catch (error) { deliveryFailure(res, error); }
});

adminRouter.post('/admin/api/clients/:id/delivery/recover', requireCsrf, async (req: AdminRequest, res) => {
  const id = String(req.params.id);
  const requestId = typeof req.body?.request_id === 'string' ? req.body.request_id : '';
  try {
    const recovery = await withRoleTransaction(db => recoverClientDelivery(db, id, req.adminSession!.userSub, requestId));
    kickDrain();
    res.json({ recovery, delivery: await readClientDelivery(pool, id) });
  } catch (error) { deliveryFailure(res, error); }
});

adminRouter.post('/admin/api/clients/:id/disable', requireCsrf, directoryWrite, async (req: AdminRequest, res) => {
  const runtime=currentPqRuntime(),id=String(req.params.id);
  const disable=async()=>{
    try { await withRoleTransaction(db=>setClientEnabled(db,id,false),pool,true); }
    finally {
      if(runtime&&id!==config.accountClientId)await reconcileManagedAccess(runtime,id,req.adminSession!.userSub);
    }
  };
  try {
    if(runtime)await runtime.withDisableGuard(id,disable);
    else await disable();
    res.status(204).end();
  } catch (error) {
    if(runtime&&['publisher_legacy_transition','directory_upgrade_busy','managed_busy','managed_static_binding','system_client']
        .includes(String((error as {code?:string})?.code)))return directoryError(res,error);
    deliveryFailure(res,error);
  }
});

adminRouter.post('/admin/api/clients/:id/enable', requireCsrf, directoryWrite, async (req: AdminRequest, res) => {
  const runtime=currentPqRuntime(), id=String(req.params.id), actor=req.adminSession!.userSub;
  let resuming=false;
  try {
    if (runtime) {
      const client=await existingClient(id);
      if (!client)return res.status(404).json({error:'not_found'});
      if (client.is_system)return res.status(409).json({error:'system_client'});
      if(!client.disabled_at)return res.status(204).end();
      const hostname=new URL(client.redirect_uris[0]).hostname;
      if(runtime.isManagedPeer(id)){
        if(!runtime.hasPeer(id)||runtime.peerOrigin(id)!=='https://'+hostname)throw enrollment.changedClient();
        resuming=true;
        await runtime.resumePeer(id,async()=>{
          await assertDirectoryAdmin(req);
          const row=await existingClient(id);
          if(!row?.disabled_at||row.is_system||new URL(row.redirect_uris[0]).hostname!==hostname)
            throw enrollment.changedClient();
        });
      }else{
        const error=await localDirectoryAdmission(runtime,id,hostname);
        if(error)return res.status(409).json({error:'directory_not_ready'});
      }
      await assertDirectoryAdmin(req);
    }
    await withRoleTransaction(async db=>{
      if(runtime?.isManagedPeer(id)){
        const peer=await runtime.peerStatus(id);
        if(peer.state!=='active')throw enrollment.changedClient();
        await assertDirectoryAdmin(req);
      }
      await setClientEnabled(db,id,true);
    },pool,true);
    if(resuming)schedulePeerActivation(id,true);
    kickDrain();res.status(204).end();
  } catch (error) {
    if(runtime&&resuming){
      try{await reconcileManagedAccess(runtime,id,actor);}
      catch{deliveryFailure(res,new ClientDeliveryError(503,'directory_unavailable'));return;}
    }
    directoryError(res,error);
  }
});

// Retire an online-managed pin before deleting a disabled registration. A
// failed SQL commit then leaves a disabled client with no signing capability,
// and an explicit retry completes the deletion without restoring its identity.
adminRouter.delete('/admin/api/clients/:id', requireCsrf, directoryWrite, async (req: AdminRequest, res: Response) => {
  try{
    const id = String(req.params.id), runtime = currentPqRuntime(), pending = req.body?.pending === true;
    if(id===config.accountClientId)return res.status(409).json({error:'system_client'});
    if(req.body!=null&&(typeof req.body!=='object'||Array.isArray(req.body)||
      Object.keys(req.body).some(k=>k!=='pending')||(Object.hasOwn(req.body,'pending')&&!pending)))
      throw enrollment.changedClient();
    await withRoleTransaction(async db=>{
      // Logout locks sessions before taking KEY SHARE on clients. Allow
      // that to finish before DELETE needs the exclusive client row lock.
      const {rows:[client]}=await db.query('SELECT disabled_at,is_system FROM oauth_clients WHERE client_id=$1 FOR NO KEY UPDATE',[id]);
      const managed=runtime?.isManagedPeer(id)&&!(await runtime.peerStatus(id)).staticPin;
      if(pending&&(client||!managed))throw enrollment.changedClient();
      if(!pending&&!client)throw new ClientDeliveryError(404,'not_found');
      if(client?.is_system)throw new ClientDeliveryError(409,'system_client');
      if(client&&!client.disabled_at)throw new ClientDeliveryError(409,'must_disable_first');
      if(runtime?.peerIds().includes(id)){
        const state=await runtime.peerStatus(id);
        if(state.state!=='removed'){
          if(!managed)throw new ClientDeliveryError(409,'directory_remove_first');
          await runtime.retirePeer(id,req.adminSession!.userSub);
          if((await runtime.peerStatus(id)).state!=='removed')throw enrollment.changedClient();
        }
      }
      if(!pending){
        await forgetLogoutRecipient(db,id);
        const deleted=await db.query('DELETE FROM oauth_clients WHERE client_id=$1 AND disabled_at IS NOT NULL AND NOT is_system',[id]);
        if(!deleted.rowCount)throw enrollment.changedClient();
      }
    },pool,true);
    res.status(204).end();
  }catch(error){directoryError(res,error);}
});

// --- signing keys ---
adminRouter.get('/admin/api/keys', async (_req: AdminRequest, res: Response) => {
  const pq=currentPqRuntime();
  if(pq){try{return res.json(await pq.adminKeyStatus());}catch{return res.status(503).json({error:'key_status_unavailable'});}}
  const rotation=await getSigningKeyStatus();
  const { rows } = await pool.query(
    `SELECT kid, alg, status, created_at, activated_at, retired_at, published_at, activate_after
      FROM signing_keys ORDER BY created_at DESC`,
  );
  // in_jwks lets the UI distinguish "retired, still verifying" from "retired,
  // out of the published set" without re-deriving the 24h window client-side.
  const jwks = await getJwks();
  const published = new Set(jwks.keys.map((k) => k.kid as string));
  res.json({
    // Fully-retired keys (aged past the 24h JWKS window, no longer trusted) are
    // dropped from the list — the row stays in the DB as an audit trail, but the
    // settings page only shows keys that still matter (current / next / verifying).
    keys: rows
      .map((k) => ({ ...k, in_jwks: published.has(k.kid) }))
      .filter((k) => k.status !== 'retired' || k.in_jwks),
    jwks,rotation,
  });
});

function keyMutationFailure(res:Response,error:unknown,fallback:string){
  if(error instanceof DirectoryAuthError)return directoryError(res,error);
  const code=(error as {code?:string})?.code;
  const conflicts:Record<string,string>={
    publisher_legacy_transition:'publisher_legacy_transition',publisher_rollout_key_unknown:'key_status_changed',
    publisher_revocation_capacity:'revocation_capacity',publisher_rollout_capacity_wait:'rotation_capacity',
    publisher_rotation_busy:'rotation_busy',rotation_busy:'rotation_busy',managed_busy:'rotation_busy',
    rotation_operation_completed:'rotation_replayed',rotation_operation_conflict:'key_status_changed',
    directory_upgrade_busy:'directory_upgrade_busy'
  };
  if(code&&Object.hasOwn(conflicts,code))return res.status(409).json({error:conflicts[code]});
  return res.status(503).json({error:fallback});
}

async function acceptedRotation(res:Response,pq:DirectoryRuntime,id:string){
  // Publication is durable. A subsequent concurrent mutation or a read
  // failure cannot turn it back into a rejected request.
  try{return res.status(202).json(await pq.adminKeyStatus(id));}
  catch{return res.status(202).json({accepted:true,operationId:id,refreshRequired:true});}
}

// Publication precedes activation. Repeated requests while pending keep the
// existing operation; resolve an uncertain response through GET status first.
adminRouter.post('/admin/api/keys/rotate', requireCsrf, directoryWrite, async (req: AdminRequest, res: Response) => {
  const pq=currentPqRuntime();
  if(pq){
    let id:string;try{id=operationId(req.body?.operation_id);}catch{return res.status(400).json({error:'invalid_rotation_operation'});}
    try{
      await pq.startRotation(id,null,()=>assertDirectoryAdmin(req));
      return await acceptedRotation(res,pq,id);
    }catch(e){return keyMutationFailure(res,e,'key_rotation_unavailable');}
  }
  const status=await rotateSigningKey();
  res.status(status.state==='pending'?202:200).json(status);
});

adminRouter.post('/admin/api/keys/revoke',requireCsrf,directoryWrite,async(req:AdminRequest,res:Response)=>{
  const pq=currentPqRuntime();
  if(!pq)return res.status(409).json({error:'directory_unavailable'});
  const {kid,confirm}=req.body??{};
  let id:string;
  try{id=operationId(req.body?.operation_id);}catch{return res.status(400).json({error:'invalid_rotation_operation'});}
  if(typeof kid!=='string'||!/^[A-Za-z0-9_-]{43}$/.test(kid)||kid!==confirm)
    return res.status(422).json({error:'revocation_confirmation_required'});
  const actor=req.adminSession!.userSub;
  const log=(action:string)=>withRoleTransaction(async db=>{
    // Serialize the existence check with other admin retries. The durable
    // intent and result are independent records for the same action.
    await db.query(`INSERT INTO org_audit_log(actor_sub,actor_label,target_label,action,detail)
      SELECT $1::uuid,($1::uuid)::text,$2,$3,$4::jsonb
      WHERE NOT EXISTS (SELECT 1 FROM org_audit_log
        WHERE target_label=$2 AND action=$3 AND detail->>'operationId'=$5)`,
      [actor,kid,action,JSON.stringify({operationId:id,kid}),id]);
  },pool,true);
  try{
    await assertDirectoryAdmin(req);
    if(!(await pq.adminKeyStatus()).emergencyAvailable)
      return res.status(409).json({error:'publisher_legacy_transition'});
    await log('signing.revocation_requested');
    await pq.startRotation(id,kid,()=>assertDirectoryAdmin(req));
    try{await log('signing.revoked');}
    catch{
      console.error('signing_revocation_audit_pending');
      return res.status(202).json({accepted:true,operationId:id,refreshRequired:true,auditPending:true});
    }
    return await acceptedRotation(res,pq,id);
  }catch(e){return keyMutationFailure(res,e,'key_revocation_unavailable');}
});

// Rotate the ACCOUNT PORTAL's client key. The key is RP-owned (the BFF signs
// with it), so this relays a short-lived SSO-signed request to the portal's
// internal endpoint; the portal generates + publishes the new key itself and
// we pick it up via its jwks_uri on the next unknown kid.
adminRouter.post('/admin/api/account-portal/rotate-client-key', requireCsrf, async (req: AdminRequest, res: Response) => {
  if(currentPqRuntime()){
    let id:string;try{id=operationId(req.body?.operation_id);}catch{return res.status(400).json({error:'invalid_rotation_operation'});}
    try{return res.status(202).json(await pqPortalKeyControl('rotate',id));}
    catch{return res.status(502).json({error:'portal_status_unavailable'});}
  }
  const portal = ((await getSetting('account_portal_url', config.accountPortalUrl))!).replace(/\/+$/, '');
  const signer = await applicationTrust().signer(config.accountClientId, 'key-control');
  const now = Math.floor(Date.now() / 1000);
  const token = await signSelected(new SignJWT({})
    .setProtectedHeader({ alg: signer.algorithm, kid: signer.kid, typ: 'rotate+jwt' })
    .setIssuer(config.issuer)
    .setAudience(config.accountClientId)
    .setIssuedAt(now)
    .setExpirationTime(now + 60)
    .setJti(crypto.randomUUID())
    , signer);
  let r: globalThis.Response;
  try {
    r = await s2sFetch(portal + '/internal/rotate-client-key', {
      method: 'POST',redirect:'error',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ token }),
      signal: AbortSignal.timeout(5000),
    });
  } catch {
    return res.status(502).json({ error: 'portal_unreachable' });
  }
  if (!r.ok) { await r.body?.cancel().catch(()=>{});return res.status(502).json({ error: 'rotate_failed' }); }
  try { return res.status(r.status===202?202:200).json(await readClientKeyStatus(r)); }
  catch { return res.status(502).json({error:'portal_status_unavailable'}); }
});

adminRouter.get('/admin/api/account-portal/client-key',async(_req:AdminRequest,res:Response)=>{
  if(currentPqRuntime()){
    try{return res.json(await pqPortalKeyControl('status'));}
    catch{return res.status(502).json({error:'portal_status_unavailable'});}
  }
  const portal=((await getSetting('account_portal_url',config.accountPortalUrl))!).replace(/\/+$/,'');
  const signer=await applicationTrust().signer(config.accountClientId,'key-control'),now=Math.floor(Date.now()/1000);
  const token=await signSelected(new SignJWT({method:'GET',path:'/internal/rotate-client-key'})
    .setProtectedHeader({alg:signer.algorithm,kid:signer.kid,typ:'client-key-status+jwt'}).setIssuer(config.issuer)
    .setAudience(config.accountClientId).setIssuedAt(now).setExpirationTime(now+60).setJti(crypto.randomUUID()),signer);
  try{
    const result=await s2sFetch(portal+'/internal/rotate-client-key',{
      method:'GET',redirect:'error',headers:{Authorization:'Bearer '+token,Accept:'application/json'},signal:AbortSignal.timeout(5000)});
    if(!result.ok){await result.body?.cancel().catch(()=>{});return res.status(502).json({error:'portal_status_unavailable'});}
    return res.json(await readClientKeyStatus(result));
  }catch{return res.status(502).json({error:'portal_status_unavailable'});}
});

async function pqPortalKeyControl(action:'status'|'rotate',id?:string){
  const pq=currentPqRuntime();if(!pq)throw Error('pq_unavailable');
  return relayKeyControl({issuer:config.issuer,audience:config.accountClientId,origin:pq.peerOrigin(config.accountClientId),
    path:'/internal/rotate-client-key',action,...(id?{operationId:id}:{}),
    signer:await applicationTrust().signer(config.accountClientId,'key-control'),transport:s2sFetch,
    verification:async()=>{
      const {rows}=await pool.query('SELECT client_id,jwks_uri,jwks FROM oauth_clients WHERE client_id=$1 AND disabled_at IS NULL',[config.accountClientId]);
      if(!rows[0])throw Error('portal_unavailable');
      const policy=await applicationTrust().clientVerification(rows[0],'key-control',{operation:'client_assertion'});
      if(!policy)throw Error('portal_unavailable');return policy;
    }});
}

// --- service-to-service mTLS (client certificate presented at the CF edge) ---
adminRouter.get('/admin/api/mtls', async (_req: AdminRequest, res: Response) => {
  res.json(await mtls.getStatus());
});

adminRouter.post('/admin/api/mtls/csr', requireCsrf, async (req: AdminRequest, res: Response) => {
  const cn = typeof (req.body as { cn?: unknown })?.cn === 'string' ? (req.body as { cn: string }).cn : undefined;
  res.json(await mtls.startSetup(cn));
});

adminRouter.post('/admin/api/mtls/cert', requireCsrf, async (req: AdminRequest, res: Response) => {
  const r = await mtls.installCert((req.body as { cert?: unknown })?.cert);
  if (!r.ok) return res.status(422).json({ error: r.reason });
  res.json(r);
});

adminRouter.put('/admin/api/mtls/enforce', requireCsrf, async (req: AdminRequest, res: Response) => {
  const r = await mtls.setEnforce(!!(req.body as { enabled?: unknown })?.enabled);
  if (!r.ok) return res.status(422).json({ error: r.reason });
  res.status(204).end();
});

adminRouter.delete('/admin/api/mtls', requireCsrf, async (_req: AdminRequest, res: Response) => {
  await mtls.reset();
  res.status(204).end();
});

// --- settings: env summary (view-only) + admin-editable site/email settings ---

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

adminRouter.get('/admin/api/settings', async (_req: AdminRequest, res: Response) => {
  const [siteName, portalUrl, mailFrom, cfAccountId, tokenSet, idleDays, maxDays, transientMax, suAdmin, suPortal, suMinutes,
         tsSiteKey, tsSecretSet, gateJwkRaw, regEnabled, invRequired, liveInvites] =
    await Promise.all([
      getSetting('site_name', 'DreamSSO'),
      getSetting('account_portal_url', config.accountPortalUrl),
      getSetting('mail_from'),
      getSetting('cf_account_id'),
      hasSetting('cf_api_token'),
      getSetting('session_idle_hours', '72'),
      getSetting('session_max_hours', '168'),
      getSetting('session_transient_max_hours', '24'),
      getSetting('stepup_admin_required', 'false'),
      getSetting('stepup_portal_required', 'false'),
      getSetting('stepup_validity_minutes', '30'),
      getSetting('turnstile_site_key'),
      hasSetting('turnstile_secret_key'),
      getSetting('gate_signing_public_jwk'),
      getSetting('enable_registration', 'false'),
      getSetting('require_invitation_code', 'true'),
      // Registration ON + codes REQUIRED + zero live codes is a dead end —
      // the portal can only tell the visitor to go find a code that doesn't
      // exist. Report the count so the toggle can say so where it's set.
      pool
        .query<{ n: string }>(
          `SELECT count(*)::text AS n FROM invitation_codes
            WHERE used_by IS NULL AND voided_at IS NULL AND expires_at > now()`,
        )
        .then((r) => Number(r.rows[0]?.n ?? 0)),
    ]);
  // Edge-gate signing key: only the PUBLIC JWK is stored; surface its identity.
  let gateKey: { kid: string; created_at: string } | null = null;
  if (gateJwkRaw) {
    try {
      const j = JSON.parse(gateJwkRaw) as { kid?: string; created_at?: string };
      gateKey = { kid: j.kid ?? '?', created_at: j.created_at ?? '' };
    } catch { /* corrupt row -> treat as unset */ }
  }
  res.json({
    // view-only env
    issuer: config.issuer,
    webauthn_rp_id: config.webauthnRpId,
    webauthn_origins: config.webauthnOrigins,
    // editable (cf_api_token is write-only: only its presence is reported)
    site_name: siteName,
    account_portal_url: portalUrl,
    session_idle_hours: idleDays,
    session_max_hours: maxDays,
    session_transient_max_hours: transientMax,
    stepup_admin_required: suAdmin === 'true',
    stepup_portal_required: suPortal === 'true',
    stepup_validity_minutes: suMinutes,
    mail_from: mailFrom,
    cf_account_id: cfAccountId,
    cf_token_set: tokenSet,
    // No enable toggle: Turnstile is ON exactly when both keys are set
    // (clearing the site key turns it off) — removes videosite's
    // toggle/worker coordination problem.
    turnstile_site_key: tsSiteKey,
    turnstile_secret_set: tsSecretSet,
    gate_key: gateKey,
    enable_registration: regEnabled === 'true',
    require_invitation_code: invRequired === 'true',
    live_invite_count: liveInvites,
  });
});

// PUT /admin/api/settings — partial update of the editable settings. The token is
// write-only and never returned: blank/absent = unchanged, a value = replace
// (sealed at rest). There is deliberately NO empty-string-clears path — an
// accidental save with a focused empty field must not destroy the credential.
adminRouter.put('/admin/api/settings', requireCsrf, async (req: AdminRequest, res: Response) => {
  const body = (req.body ?? {}) as Record<string, unknown>;
  const errors: Record<string, string> = {};
  const str = (k: string) => (typeof body[k] === 'string' ? (body[k] as string).trim() : undefined);

  const siteName = str('site_name');
  if (siteName !== undefined && (!siteName || siteName.length > 100)) errors.site_name = 'Required, max 100 chars';
  // Portal = protocol + bare hostname (videosite-style): no path/port/query. The
  // hostname goes through the SHARED normalizer, same as the client form.
  let portal = str('account_portal_url');
  if (portal !== undefined) {
    let u: URL | null = null;
    try { u = new URL(portal); } catch { /* invalid */ }
    const host = u ? normalizeHostname(u.hostname) : { value: '', error: 'invalid' };
    if (!u || (u.protocol !== 'https:' && u.protocol !== 'http:') || u.port ||
        (u.pathname !== '/' && u.pathname !== '') || u.search || u.hash || host.error) {
      errors.account_portal_url = 'Protocol + bare hostname only (no path or port)';
    } else {
      portal = `${u.protocol}//${host.value}`;
      if (await getSetting('pq_only_install') === '1' && currentPqRuntime()?.peerOrigin(config.accountClientId) !== portal)
        errors.account_portal_url = 'This address must match the pinned account origin.';
    }
  }
  // Session windows: whole HOURS — idle 1–2160 (90d), absolute 1–8760 (1y),
  // idle ≤ absolute (equal is fine — absolute just can't be smaller). Validated
  // as a pair against the effective (merged) values so a partial update can't
  // invert them.
  const idleRaw = str('session_idle_hours');
  const maxRaw = str('session_max_hours');
  const hourVal = (v: string | undefined, field: string, hi: number): number | undefined => {
    if (v === undefined) return undefined;
    if (!/^\d{1,4}$/.test(v) || +v < 1 || +v > hi) {
      errors[field] = `Whole hours, 1–${hi}`;
      return undefined;
    }
    return +v;
  };
  const idleNum = hourVal(idleRaw, 'session_idle_hours', 2160);
  const maxNum = hourVal(maxRaw, 'session_max_hours', 8760);
  const transRaw = str('session_transient_max_hours');
  const transNum = hourVal(transRaw, 'session_transient_max_hours', 8760);
  if ((idleRaw !== undefined || maxRaw !== undefined || transRaw !== undefined) &&
      !errors.session_idle_hours && !errors.session_max_hours && !errors.session_transient_max_hours) {
    const effIdle = idleNum ?? parseInt((await getSetting('session_idle_hours', '72'))!, 10);
    const effMax = maxNum ?? parseInt((await getSetting('session_max_hours', '168'))!, 10);
    const effTrans = transNum ?? parseInt((await getSetting('session_transient_max_hours', '24'))!, 10);
    if (effMax < effIdle) errors.session_max_hours = 'Can’t be smaller than the idle timeout';
    if (effTrans > effMax) errors.session_transient_max_hours = 'Can’t exceed the persistent maximum';
  }

  // Step-up: two booleans + a validity window in whole minutes (1–1440).
  const suMin = str('stepup_validity_minutes');
  if (suMin !== undefined && (!/^\d{1,4}$/.test(suMin) || +suMin < 1 || +suMin > 1440)) {
    errors.stepup_validity_minutes = 'Whole minutes, 1–1440';
  }
  const boolField = (k: string): boolean | undefined =>
    typeof body[k] === 'boolean' ? (body[k] as boolean) : undefined;
  const suAdminV = boolField('stepup_admin_required');
  const suPortalV = boolField('stepup_portal_required');
  // Registration: two plain toggles (videosite parity). Fail-closed defaults —
  // off, and codes required whenever it's on.
  const regEnabledV = boolField('enable_registration');
  const invRequiredV = boolField('require_invitation_code');
  // Turning a step-up requirement ON demands the enabling admin already own a
  // strong factor — the door would challenge THEM immediately (lockout guard).
  if (suAdminV === true || suPortalV === true) {
    const [pk, totp] = await Promise.all([
      countPasskeys(req.adminSession!.userSub),
      countAuthenticators(req.adminSession!.userSub),
    ]);
    if (pk + totp === 0) {
      const msg = 'Add a passkey or authenticator app to your account first — enabling this requires step-up verification immediately.';
      if (suAdminV === true) errors.stepup_admin_required = msg;
      if (suPortalV === true) errors.stepup_portal_required = msg;
    }
  }

  // Turnstile gate for the account portal's public flows (password reset now,
  // registration later). No enable toggle: configured ⟺ enabled — both keys
  // set turns the gate on; CLEARING the site key turns it off. The secret is
  // write-only + sealed like cf_api_token: blank = unchanged, no empty-clears.
  const tsSiteKey = str('turnstile_site_key');
  const tsSecret = str('turnstile_secret_key');
  if (tsSiteKey !== undefined && tsSiteKey !== '' && !/^\S{1,100}$/.test(tsSiteKey)) {
    errors.turnstile_site_key = 'No spaces, max 100 chars';
  }

  const mailFrom = str('mail_from');
  if (mailFrom !== undefined && mailFrom !== '' && !EMAIL_RE.test(mailFrom)) errors.mail_from = 'Must be a valid email address';
  const cfAccount = str('cf_account_id');
  if (cfAccount !== undefined && cfAccount !== '' && !/^[0-9a-f]{32}$/.test(cfAccount)) {
    errors.cf_account_id = 'Must be a 32-char hex Cloudflare account ID';
  }
  // Hidden test/mock override — API-only, never surfaced in the UI.
  const apiBase = str('cf_api_base');
  if (apiBase !== undefined && apiBase !== '' &&
      !/^https:\/\//.test(apiBase) && !/^http:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/.test(apiBase)) {
    errors.cf_api_base = 'https URL (or loopback http for tests)';
  }
  if (Object.keys(errors).length) return res.status(422).json({ errors });

  if (siteName !== undefined) {
    const prevName = await getSetting('site_name', 'DreamSSO');
    await setSetting('site_name', siteName);
    if (prevName !== siteName) {
      // Org-name handover: broadcast to event-connected apps (the portal reads
      // settings directly).
      const { rows: dests } = await pool.query(
        `SELECT client_id FROM oauth_clients
          WHERE events_uri IS NOT NULL AND disabled_at IS NULL AND client_id <> $1`,
        [config.accountClientId],
      );
      for (const d of dests) {
        enqueueEvents(d.client_id, [{ type: 'org.settings', payload: { site_name: siteName } }])
          .catch((e) => console.warn('org.settings enqueue failed:', (e as Error).message));
      }
    }
  }
  if (portal !== undefined) await setSetting('account_portal_url', portal);
  if (idleNum !== undefined) await setSetting('session_idle_hours', String(idleNum));
  if (maxNum !== undefined) await setSetting('session_max_hours', String(maxNum));
  if (transNum !== undefined) await setSetting('session_transient_max_hours', String(transNum));
  if (suAdminV !== undefined) await setSetting('stepup_admin_required', String(suAdminV));
  if (suPortalV !== undefined) await setSetting('stepup_portal_required', String(suPortalV));
  if (regEnabledV !== undefined) await setSetting('enable_registration', String(regEnabledV));
  if (invRequiredV !== undefined) await setSetting('require_invitation_code', String(invRequiredV));
  if (suMin !== undefined) await setSetting('stepup_validity_minutes', suMin);
  if (mailFrom !== undefined) await setSetting('mail_from', mailFrom || null);
  if (cfAccount !== undefined) await setSetting('cf_account_id', cfAccount || null);
  if (apiBase !== undefined) await setSetting('cf_api_base', apiBase || null);
  if (typeof body.cf_api_token === 'string' && body.cf_api_token !== '') {
    await setSecretSetting('cf_api_token', body.cf_api_token);
  }
  if (tsSiteKey !== undefined) await setSetting('turnstile_site_key', tsSiteKey || null);
  if (tsSecret !== undefined && tsSecret !== '') await setSecretSetting('turnstile_secret_key', tsSecret);
  res.status(204).end();
});

// POST /admin/api/settings/generate-gate-key — mint the edge gate's Ed25519
// signing keypair. The PUBLIC JWK is stored (plain — nothing to seal) for the
// BFF to verify x-gate-assertion; the PRIVATE JWK is returned ONCE for
// `wrangler secret put GATE_SIGNING_KEY` and never persisted. Generating
// again rotates: the old worker key stops verifying immediately.
adminRouter.post('/admin/api/settings/generate-gate-key', requireCsrf, async (_req: AdminRequest, res: Response) => {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const kid = crypto.randomBytes(6).toString('base64url');
  const created = new Date().toISOString();
  const pubJwk = { ...(publicKey.export({ format: 'jwk' }) as Record<string, unknown>), kid, created_at: created };
  await setSetting('gate_signing_public_jwk', JSON.stringify(pubJwk));
  res.json({
    private_jwk: { ...(privateKey.export({ format: 'jwk' }) as Record<string, unknown>), kid },
    kid,
    created_at: created,
  });
});

// POST /admin/api/settings/test-email { to } — verify the pipeline end to end.
adminRouter.post('/admin/api/settings/test-email', requireCsrf, async (req: AdminRequest, res: Response) => {
  const to = typeof (req.body ?? {}).to === 'string' ? (req.body.to as string).trim() : '';
  if (!EMAIL_RE.test(to)) return res.status(422).json({ errors: { to: 'Must be a valid email address' } });
  const siteName = (await getSetting('site_name', 'DreamSSO'))!;
  const r = await sendEmail({ to, ...renderTestEmail({ siteName }) });
  if (!r.ok) return res.status(502).json({ error: r.reason, ...(r.detail ? { detail: r.detail } : {}) });
  res.status(204).end();
});
