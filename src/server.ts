import {createMigrationAdmission} from './pqc/migrationAdmission.js';
import {activationGate,confirmDirectoryAdmission,initializePqTrust,currentPqRuntime,handlePqHttp,pqConfigurationDeclared,closePqTrust,forceClosePqTrust,startPqSchedulers,quiescePqSchedulers} from './pqcBootstrap.js';
import {applicationTrust} from './applicationTrust.js';
import { brandRouter } from './branding.js';
import {ServiceLifecycle,installShutdownSignals,safeLifecycleError} from './lifecycle.js';
import {closeS2SFetch,destroyS2SFetch} from './s2sFetch.js';
import express, { type ErrorRequestHandler } from 'express';
import { ClientAssertionUnavailable } from './oidc/clientAssertionValidation.js';
import cookieParser from 'cookie-parser';
import { config, isConfigured } from './config.js';
import { admitConfiguredKek } from './ops/kekEntrypoint.js';
import { getSetting, hasSetting } from './settings.js';
import { securityHeaders } from './security.js';
import { wellKnownRouter } from './routes/wellknown.js';
import {createJwksRouter} from './routes/jwks.js';
import { authorizeRouter } from './routes/authorize.js';
import { tokenRouter } from './routes/token.js';
import { clientKeySet } from './clientKeys.js';
import {ACCESS_V2_PATH,accessV2Body,createAccessStateV2Router} from './backchannel/accessStateV2.js';
import {backchannelProtocol,backchannelReadiness} from './backchannel/protocolPolicy.js';
import {signAccessReplyV2} from './backchannel/protocolV2.js';
import { createAccessStateRouter, type RegisteredClient } from './backchannel/accessState.js';
import { readAccessStates, readAccessStateSnapshot } from './backchannel/accessStateStore.js';
import { accountRouter } from './routes/account.js';
import { appDirectoryRouter } from './routes/appDirectory.js';
import { appIcons } from './appIconStore.js';
import { avatarRouter } from './routes/avatar.js';
import { securityRouter } from './routes/security.js';
import { devicesRouter } from './routes/devices.js';
import { stepupRouter } from './routes/stepup.js';
import { adminRouter } from './routes/admin.js';
import { logoutRouter } from './routes/logout.js';
import { resetRouter } from './routes/reset.js';
import { registerRouter } from './routes/register.js';
import { emailChangeRouter } from './routes/emailChangeRoutes.js';
import { portalTokenRouter } from './routes/portalToken.js';
import { eventsRouter } from './routes/events.js';
import { EVENT_PATH, eventForm } from './backchannel/eventForm.js';
import { sessionActivityRouter } from './routes/sessionActivity.js';
import { orgRouter } from './routes/org.js';
import { setupGate, setupRouter, useDirectoryInstaller } from './routes/setup.js';
import { createPqInstall, freshInstallRequested, localSsoBinding, requireEmptyInstallation, canResumeBoundAccount } from './setup/pqInstall.js';
import { resolveSetupState, isSetupComplete, isSetupConfigured } from './setup/state.js';
import { legacyDatabaseTarget, splitDatabaseMode } from './setup/database.js';
import { ensureSetupToken, SETUP_TOKEN_FILE } from './setup/token.js';
import { wakeActivatedEvents,startEventPump,stopEventPump,settleEventPump } from './events.js';
import { sweepInvitations } from './registration.js';
import { sweepEmailChanges, assertEmailChangeSchema } from './emailChange.js';
import { drainInvitationMail, stopInvitationMail, settleInvitationMail } from './invitationMail.js';
import { settleMailReservationCleanup } from './mailReservationCleanup.js';
import { withRoleTransaction } from './rbac/roleChanges.js';
import { pool } from './db.js';
import { redis } from './redis.js';
import { getSigningKey,getJwks } from './keys.js';
import { cleanExpiredSessions } from './oidc/sessions.js';
import { verifySchema } from './db/migrations.js';
import crypto from 'node:crypto';
import { render404Page } from './views.js';

const migrationAdmission=createMigrationAdmission('sso');
let serverListening=false;
let directoryOnly=false;
let releaseKek: (() => Promise<void>) | undefined;
const lifecycle=new ServiceLifecycle({
 quiesce:()=>{migrationAdmission.stop();quiescePqSchedulers();stopEventPump();stopInvitationMail();appIcons.stop();},
 drain:async()=>{await migrationAdmission.settle();await Promise.all([settleEventPump(),settleInvitationMail(),appIcons.settle()]);await settleMailReservationCleanup();await closePqTrust();},
 close:async()=>{
  const results=await Promise.allSettled([closeS2SFetch(),pool.end(),redis.quit()]);
  await releaseKek?.();
  if(results.some(result=>result.status==='rejected'))throw Error('Client cleanup failed.');
 },
 force:()=>{forceClosePqTrust();redis.disconnect();destroyS2SFetch();},
 exit:code=>process.exit(code),report:code=>console.warn('DreamSSO lifecycle: '+code),
});
installShutdownSignals(lifecycle);
const app = express();
app.use((req,res,next)=>{if(!migrationAdmission.handle(req,res))next();});
app.use((_req,res,next)=>{if(lifecycle.stopping){res.set({'Connection':'close','Cache-Control':'no-store'}).status(503).json({error:'service_stopping'});return;}next();});
app.set('trust proxy', 1); // behind Caddy (dev) / OpenResty (prod)
app.disable('x-powered-by');
// API responses must never be cached or 304-revalidated: no auto-ETag on
// dynamic responses (static assets keep their own), and every JSON body is
// no-store unless the route already set an explicit Cache-Control.
app.set('etag', false);
app.use((_req, res, next) => {
  const json = res.json.bind(res);
  res.json = (body: unknown) => {
    if (!res.get('Cache-Control')) res.set('Cache-Control', 'no-store');
    return json(body);
  };
  next();
});
app.use(securityHeaders);
app.use(cookieParser());
// The setup gate still protects the event channel before any body is parsed.
app.use(brandRouter);
app.use((req,res,next)=>{void handlePqHttp(req,res).then(handled=>{if(!handled)next();},()=>{if(!res.headersSent)res.status(503).json({error:'trust_unavailable'});});});
app.use(setupGate);
app.all('/jwks', (_req,res,next) => {
  if (directoryOnly) { res.status(404).end(); return; }
  next();
});
app.use(createJwksRouter(()=>getJwks()));
app.use(EVENT_PATH, eventForm);
app.use(ACCESS_V2_PATH,accessV2Body);
app.use(express.urlencoded({ extended: false }));
app.use(express.json()); // resource APIs (e.g. /account/*) take JSON bodies

// Only the setup router and its tiny whitelist can pass the gate above while
// installation is incomplete. Ordinary form and JSON routes keep their limits.
app.use(setupRouter);

// The bare SSO hostname is not a destination — send end users to the account portal.
app.get('/', async (_req, res) =>
  res.redirect((await getSetting('account_portal_url', config.accountPortalUrl))!));

// Public (unauthenticated) settings — for static-HTML apps that need live branding
// (the admin SPA's header/tab title; the account console can consume it later).
app.get('/api/settings/public', async (_req, res) => {
  const [tsSiteKey, tsSecretSet, regEnabled, inviteRequired] = await Promise.all([
    getSetting('turnstile_site_key'),
    hasSetting('turnstile_secret_key'),
    getSetting('enable_registration', 'false'),
    getSetting('require_invitation_code', 'true'),
  ]);
  res.json({
    site_name: await getSetting('site_name', 'DreamSSO'),
    account_portal_url: await getSetting('account_portal_url', config.accountPortalUrl),
    sso_url: config.issuer, // the portal's "Site settings" link -> {sso_url}/admin
    // Turnstile is ON exactly when both keys are set (no toggle). null = the
    // client renders no widget/label and never loads the Turnstile script.
    turnstile_site_key: tsSiteKey && tsSecretSet ? tsSiteKey : null,
    registration_enabled: regEnabled === 'true',
    invitation_required: inviteRequired === 'true',
  });
});
app.use(wellKnownRouter);
app.use(authorizeRouter);
app.use(tokenRouter);
app.use(accountRouter);
app.use(appDirectoryRouter);
app.use(avatarRouter);
app.use(securityRouter);
app.use(devicesRouter);
app.use(stepupRouter);
app.use(adminRouter);
app.use(logoutRouter);
app.use(resetRouter);
app.use(registerRouter);
app.use(emailChangeRouter);
app.use(portalTokenRouter);
app.use(eventsRouter);
type AccessStateClient = RegisteredClient & Parameters<typeof clientKeySet>[0];
app.use(createAccessStateRouter<AccessStateClient>({
  issuer: () => config.issuer,
  protocol:backchannelProtocol,
  loadClient: async (clientId: string) => {
    const { rows } = await pool.query<AccessStateClient>('SELECT client_id, jwks, jwks_uri, disabled_at FROM oauth_clients WHERE client_id = $1', [clientId]);
    return rows[0] ?? null;
  },
  verification: (client,context)=>applicationTrust().clientVerification(client,'access-state-query',context??{operation:'access_state'}),
  readStates: (clientId, subjects) => readAccessStates(pool, clientId, subjects),
  readSnapshot: (clientId, subjects) => readAccessStateSnapshot(pool, clientId, subjects),
}));
app.use(createAccessStateV2Router<AccessStateClient>({
  issuer: () => config.issuer,
  protocol:backchannelProtocol,
  loadClient: async (clientId: string) => {
    const { rows } = await pool.query<AccessStateClient>('SELECT client_id, jwks, jwks_uri, disabled_at FROM oauth_clients WHERE client_id = $1', [clientId]);
    return rows[0] ?? null;
  },
  verification: (client,context)=>applicationTrust().clientVerification(client,'access-state-query',context??{operation:'access_state'}),
  signReply:async(request,snapshot)=>{const signer=await applicationTrust().signer(request.issuer,'access-state-reply');const token=await signAccessReplyV2(request,snapshot,{issuer:config.issuer,...signer});await signer.assertCurrent();return token;},
  readStates: (clientId, subjects) => readAccessStates(pool, clientId, subjects),
  readSnapshot: (clientId, subjects) => readAccessStateSnapshot(pool, clientId, subjects),
}));
app.use(sessionActivityRouter);
app.use(orgRouter);

app.get('/healthz', async (_req, res) => {
  try {
    await pool.query('SELECT 1');
    await redis.ping();
    const pq = currentPqRuntime();
    await pq?.initializeLocal();
    res.json({ status: 'ok', db: 'up', redis: 'up', issuer: config.issuer, backchannel_protocol:backchannelReadiness(),
      ...(pq ? {pqc:{local_state:'ready',serving:pq.serving}} : {}) });
  } catch (err) {
    res.status(503).json({ status: 'degraded', error: currentPqRuntime() ? 'service_unavailable' : (err as Error).message });
  }
});

// A replay-store/key-service outage is unavailable authentication, not a bad
// credential. Keep the response fixed and leave unrelated errors to Express.
const assertionErrors: ErrorRequestHandler = (error, _req, res, next) => {
  if (error instanceof ClientAssertionUnavailable) {
    res.status(503).set('Cache-Control', 'no-store').json({ error: 'client_auth_unavailable' });
  } else next(error);
};
app.use(assertionErrors);

// Catch-all 404 (after every router). Browsers get the styled card; API/other
// clients get JSON. no-store — it's path-specific, not a cacheable asset.
app.use(async (req, res) => {
  res.status(404).setHeader('Cache-Control', 'no-store');
  if (req.accepts('html')) {
    const nonce = crypto.randomBytes(16).toString('base64');
    res.type('html').send(render404Page(nonce, (await getSetting('site_name', 'DreamSSO'))!));
  } else {
    res.json({ error: 'not_found' });
  }
});

async function main() {
  const split = splitDatabaseMode(process.env);
  const fresh = freshInstallRequested(process.env);
  releaseKek = await admitConfiguredKek(config);
  if (lifecycle.stopping) return;
  // Even the held PQ installer requires a pre-migrated database. An
  // explicitly empty legacy installation may still serve the original wizard.
  const blank = !split && !fresh && !pqConfigurationDeclared()
    && (!config.databaseUrl || (await legacyDatabaseTarget(pool)).empty);
  if (!blank) {
    if (!isConfigured()) throw Error('database_configuration_required');
    await verifySchema();
    await assertEmailChangeSchema();
  }
  if (lifecycle.stopping) return;
  await initializePqTrust(wakeActivatedEvents);
  if (!blank) {
    await resolveSetupState();
    if (!isSetupConfigured() || (split && !fresh && !isSetupComplete())) throw Error('database_setup_unavailable');
  }
  if (fresh) {
    const runtime = currentPqRuntime();
    if (!runtime || !migrationAdmission.enabled || !isSetupConfigured() || isSetupComplete()
      || config.accountClientId !== 'account' || process.env.ISSUER !== config.issuer
      || process.env.ACCOUNT_PORTAL_URL !== runtime.peerOrigin('account')) throw Error('pq_install_configuration_invalid');
    await requireEmptyInstallation(pool);
    directoryOnly = true;
    const binding = localSsoBinding(process.env);
    useDirectoryInstaller(createPqInstall(runtime, async () =>
      !migrationAdmission.held() && !lifecycle.stopping && binding === localSsoBinding(process.env), binding));
    // While held, only the directory protocol and health checks can run. Once
    // released, allow the token-gated wizard without starting normal services.
    await migrationAdmission.startBusiness(async () => {
      await confirmDirectoryAdmission();
      if (!(await runtime.peerStatus('account')).ready) throw Error('pq_install_trust_incomplete');
      await redis.ping();
      ensureSetupToken();
      console.log('DreamSSO directory installation ready. Read the one-time setup token locally.');
    }, () => { void lifecycle.stop(1); });
    if (!lifecycle.stopping) lifecycle.listen(() => app.listen(config.port));
    return;
  }
  if(pqConfigurationDeclared()&&!isSetupComplete())throw Error('pqc_setup_unavailable');
  if (isSetupConfigured()) {
    const marker = await getSetting('pq_only_install'), binding = await getSetting('pq_install_binding');
    if (marker !== null || binding !== null) {
      const runtime = currentPqRuntime();
      if (!isSetupComplete() || !runtime || marker !== '1' || binding !== localSsoBinding(process.env)
        || await getSetting('account_portal_url') !== runtime.peerOrigin('account')
        || !canResumeBoundAccount(await runtime.peerStatus('account'))) throw Error('pq_install_trust_incomplete');
      directoryOnly = true;
    }
  }
  if(lifecycle.stopping)return;

  // First-run: boot in setup mode (no DB writes, no pumps) and serve only /setup.
  if (!isSetupComplete()) {
    const token = ensureSetupToken();
    lifecycle.listen(()=>app.listen(config.port, () => {
      console.log(`DreamSSO — FIRST-RUN SETUP on :${config.port}`);
      console.log(`  open:  /setup?token=${token}`);
      console.log(`  token: ${SETUP_TOKEN_FILE}`);
    }));
    return;
  }

  const signingStatus = currentPqRuntime() ? 'pinned directory trust' : 'signing kid ' + (await getSigningKey()).kid;
  await migrationAdmission.startBusiness(async()=>{
  await confirmDirectoryAdmission();
  await appIcons.initialize();
  if(lifecycle.stopping)return;
  // Apply current creator/role eligibility to legacy invitations before serving requests.
  await withRoleTransaction(async()=>{});
  if(lifecycle.stopping)return;

  if(lifecycle.stopping)return;
  // DB backstop: prune sessions past the idle/absolute windows (hourly + at boot).
  lifecycle.every(cleanExpiredSessions, 60 * 60 * 1000);
  // Retain invitation history; prune only expired private registration material.
  lifecycle.every(sweepInvitations, 60 * 60 * 1000);
  lifecycle.every(sweepEmailChanges, 60 * 60 * 1000);
  let mailRunning=false;
  lifecycle.every(async()=>{if(mailRunning)return;mailRunning=true;try{await drainInvitationMail();}finally{mailRunning=false;}}, 2000);
  startEventPump(activationGate()); // boot drain + 60s retry sweep + archive pruning
  if(serverListening&&!lifecycle.stopping)startPqSchedulers();
  },()=>{void lifecycle.stop(1);});
  lifecycle.listen(()=>app.listen(config.port, () => {
    serverListening=true;
    if(!lifecycle.stopping&&!migrationAdmission.held())startPqSchedulers();
    console.log(`DreamSSO listening on :${config.port} — issuer ${config.issuer} — ${signingStatus}`);
  }));
}

lifecycle.boot(main).catch(error=>{
 console.error('DreamSSO startup failed: '+safeLifecycleError(error));
 void lifecycle.stop(1);
});
