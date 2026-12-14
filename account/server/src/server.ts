import {createMigrationAdmission} from './pqc/migrationAdmission.js';
import {startAccountPq,type AccountPqHandle} from './pq-startup.js';
import {stopStateWriters,killStateWriters} from './pqc/stateFile.js';
import { brandRouter, BRAND_HEAD } from './branding.js';
import {ServiceLifecycle,installShutdownSignals,safeLifecycleError} from './lifecycle.js';
import {closeS2SFetch,destroyS2SFetch,s2sFetch} from './s2sFetch.js';
import {stopClientKeyWorkers,killClientKeyWorkers} from './client-key-state.js';
import express from 'express';
import cookieParser from 'cookie-parser';
import fs from 'node:fs';
import path from 'node:path';
import {createClientKeyRouter} from './routes/client-key.js';
import { outboundIdentity } from './mtls.js';
import { config, isConfigured, isSetupSealed } from './config.js';
import { redis } from './redis.js';
import {rotateClientKey,clientKeyStatus,publicClientJwks,accountVerification,accountKeyControlSigner,legacyAccountTrust,requirePqClientKeyManagement} from './oidc.js';
import { authRouter } from './routes/auth.js';
import { apiRouter, requireSession } from './routes/api.js';
import { createAccountAppsRouter } from './routes/apps.js';
import { backchannelRouter } from './routes/backchannel.js';
import {checkLogoutV2Readiness} from './logout-v2.js';
import { resetRouter } from './routes/reset.js';
import {createAccountJwksRouter} from './routes/jwks.js';
import { registerRouter } from './routes/register.js';
import { setupGate, setupRouter } from './routes/setup.js';
import { resolveSetupState, isSetupComplete } from './setup/state.js';
import { ensureSetupToken, clearSetupToken, SETUP_TOKEN_FILE } from './setup/token.js';

let pq:AccountPqHandle|null=null;
const migrationAdmission=createMigrationAdmission('account');
let serverListening=false;
const lifecycle=new ServiceLifecycle({
 quiesce:()=>{migrationAdmission.stop();pq?.quiesceRotations();},drain:async()=>{await migrationAdmission.settle();await pq?.settleRotations();await pq?.runtime.close();await Promise.all([stopClientKeyWorkers(),stopStateWriters()]);},
 close:async()=>{const results=await Promise.allSettled([closeS2SFetch(),redis.quit()]);if(results.some(result=>result.status==='rejected'))throw Error('Client cleanup failed.');},
 force:()=>{void pq?.runtime.close();killStateWriters();killClientKeyWorkers();redis.disconnect();destroyS2SFetch();},
 exit:code=>process.exit(code),report:code=>console.warn('Account lifecycle: '+code),
});
installShutdownSignals(lifecycle);
const app = express();
app.use((req,res,next)=>{if(!migrationAdmission.handle(req,res))next();});
app.use((_req,res,next)=>{if(lifecycle.stopping){res.set({'Connection':'close','Cache-Control':'no-store'}).status(503).json({error:'service_stopping'});return;}next();});
app.set('trust proxy', 1); // behind Caddy (dev) / OpenResty (prod)
app.disable('x-powered-by');
// API responses must never be cached or 304-revalidated: no auto-ETag on
// dynamic responses (express.static keeps its own for the hashed bundles),
// and every JSON body is no-store unless a route set an explicit header.
app.set('etag', false);
app.use((_req, res, next) => {
  const json = res.json.bind(res);
  res.json = (body: unknown) => {
    if (!res.get('Cache-Control')) res.set('Cache-Control', 'no-store');
    return json(body);
  };
  next();
});
// Raw directory protocol must precede every parser, setup gate and cookie/auth flow.
app.use(async(req,res,next)=>{if(pq&&await pq.http(req,res))return;next();});
app.use((req,res,next)=>{
  // The migration gate also has a legacy drain phase. A fresh installation
  // has nothing to drain and accepts no business requests in that phase.
  if (config.pqFreshInstall && migrationAdmission.held() && req.path !== '/healthz') {
    res.status(503).set('Cache-Control','no-store').end();
    return;
  }
  next();
});
app.use(cookieParser());
// A declared but incomplete private deployment is sealed, not first-run and not
// service-ready. Gate before parsers and all endpoints, including public JWKS.
app.use((req,res,next)=>{
  if(isSetupSealed()&&!isConfigured())return setupGate(req,res,next);
  next();
});
// Baseline headers + a SPA-friendly CSP. HSTS is owned at the edge (like the SSO).
app.use((_req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
  res.setHeader('X-XSS-Protection', '0');
  // challenges.cloudflare.com: the Turnstile widget on /forgot (script + iframe).
  res.setHeader(
    'Content-Security-Policy',
    "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; " +
      "script-src 'self' https://challenges.cloudflare.com; connect-src 'self'; font-src 'self' data:; " +
      "frame-src https://challenges.cloudflare.com; " +
      "base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
  );
  next();
});

// Public key methods are resolved before parsers, including malformed non-GET bodies.
// This route applies the same setup gate before reading any key material.
app.all('/.well-known/jwks.json', (_req,res,next) => {
  if (config.pqFreshInstall) { res.status(404).end(); return; }
  next();
});
app.use(createAccountJwksRouter(async()=>JSON.stringify(await publicClientJwks()),setupGate));

// rawBody: the edge gate signs a hash of the exact body BYTES it forwards —
// verification must hash what we received, not a re-serialization.
app.use(express.json({
  verify: (req, _res, buf) => { (req as express.Request & { rawBody?: Buffer }).rawBody = buf; },
}));
const eventBody=express.urlencoded({extended:false,limit:263168,parameterLimit:1,inflate:false});
app.use('/backchannel/events',(req,res,next)=>eventBody(req,res,error=>{
 if(error){res.status(error.status===413?413:400).set('Cache-Control','no-store').json({error:'invalid_event_form'});return;}next();
}));
app.use(express.urlencoded({ extended: false }));

// The remaining routes use the same first-run gate as JWKS above: until configured,
// nothing but /setup (token-gated) and /healthz answers — everything else gets a
// neutral 503. Once configured it's a no-op and /setup 404s.
app.use(brandRouter);
app.use(setupGate);
app.use(setupRouter);

// SSO-triggered client-key rotation (the "Rotate client key" button on the
// SSO admin's Account-portal card). The key is RP-owned, so the SSO can't
// rotate it — it asks us to, with a short-lived signed request verified
// against ITS keys (same trust as the back-channel), jti replay-guarded.
// Verification resolves the same installed trusted policy as OIDC and events.
app.use(createClientKeyRouter({
  issuer:()=>config.issuer,audience:()=>config.clientId,
  verification:purpose=>accountVerification(purpose),
  claimNonce:async key=>(await redis.set(key,'1','EX',300,'NX'))==='OK',
  schedule:rotateClientKey,status:clientKeyStatus,
  pq:()=>pq?{runtime:pq.runtime,signer:accountKeyControlSigner}:null,
}));

app.get('/healthz', async (_req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  if(isSetupSealed()&&(!config.issuer.trim()||!config.redirectUri.trim())){
    res.status(503).json({status:'degraded',error:'configuration_unavailable',key_source:'private_store',
      backchannel_protocol:config.backchannelProtocol,...(config.backchannelProtocol===2?{backchannel_ready:false}:{})});return;
  }
  let keyReady=false;
  try {
    if(config.clientPrivateStoreFile!==undefined){
      await publicClientJwks();keyReady=true;
    }
    if(pq)await pq.runtime.initializeLocal();
    await redis.ping();
    if(config.backchannelProtocol===2)await checkLogoutV2Readiness(config.redisUrl);
    res.json({ status: 'ok', client: config.clientId, issuer: config.issuer, backchannel_protocol:config.backchannelProtocol,
      ...(config.backchannelProtocol===2?{backchannel_ready:true}:{}),
      ...(pq?{signature_profile:'pqc',local_trust_ready:true}:{}),
      ...(config.clientPrivateStoreFile===undefined?{}:{key_source:'private_store',key_ready:true}) });
  } catch (err) {
    res.status(503).json(config.clientPrivateStoreFile!==undefined
      ?{status:'degraded',error:keyReady?'service_unavailable':'key_storage_unavailable',key_source:'private_store',key_ready:keyReady,
        backchannel_protocol:config.backchannelProtocol,...(config.backchannelProtocol===2?{backchannel_ready:false}:{})}
      :config.backchannelProtocol===2
      ?{status:'degraded',error:'backchannel_unavailable',backchannel_protocol:2,backchannel_ready:false}
      :{ status: 'degraded', error: (err as Error).message });
  }
});

app.use(authRouter);
app.use(apiRouter);
app.use(createAccountAppsRouter({ requireSession, ssoFetch: s2sFetch, getConfig: () => config }));
app.use(resetRouter); // public: no session required (the /forgot + /reset pages)
app.use(registerRouter); // public: /register/start + /register/complete
app.use(backchannelRouter); // before the SPA fallback (POST, no /api or /auth prefix)

// --- serve the built SPA (client/dist) with a client-side-routing fallback ---
const indexHtml = path.join(config.spaDist, 'index.html');

// Legacy /favicon.ico (auto-requested by browsers, bookmarks, tab restore) -> the
// SVG icon so it never 404s; the 301 is itself cacheable.
app.get('/favicon.ico', (_req, res) => res.redirect(301, '/favicon.svg'));

app.use(express.static(config.spaDist, {
  index: false,
  setHeaders: (res, filePath) => {
    // Vite content-hashes everything under /assets, so those bundles can cache
    // forever; unhashed root files (favicon.svg, auth-bg.svg) get a day so an
    // update still propagates.
    res.setHeader(
      'Cache-Control',
      filePath.includes(`${path.sep}assets${path.sep}`)
        ? 'public, max-age=31536000, immutable'
        : 'public, max-age=86400',
    );
  },
}));

// Express 5: no string '*' route — a final middleware handles the SPA fallback.
app.use((req, res) => {
  if (req.method !== 'GET') return res.status(404).json({ error: 'not_found' });
  if (req.path.startsWith('/api/') || req.path.startsWith('/auth/')) {
    return res.status(404).json({ error: 'not_found' });
  }
  // Only client-routes (extensionless) get index.html. A missing asset/probe like
  // /favicon.ico must 404 here, not be served the HTML shell as text/html.
  if ((req.path.split('/').pop() || '').includes('.')) {
    return res.status(404).json({ error: 'not_found' });
  }
  // The shell references content-hashed bundles, so a short cache is safe and
  // lets a deploy roll out within ~2 min without a hard reload.
  if (fs.existsSync(indexHtml)) return res.sendFile(indexHtml, { maxAge: 120_000 });
  res
    .status(200)
    .type('html')
    .send(
      '<!doctype html><meta charset="utf-8"><title>account console</title>' +
        BRAND_HEAD + '<body style="font-family:var(--font-ui,Inter,system-ui,sans-serif);max-width:560px;margin:12vh auto;padding:0 20px;color:#1f2937">' +
        '<h1 style="font-size:20px">Account console BFF is up</h1>' +
        '<p style="color:#6b7280">The SPA bundle isn\'t built yet. Build it with ' +
        '<code>npm --prefix account/client install &amp;&amp; npm --prefix account/client run build</code>, ' +
        'or run Vite for HMR.</p></body>',
    );
});

async function main(): Promise<void> {
  pq=await startAccountPq(config,legacyAccountTrust);
  if (config.pqFreshInstall) outboundIdentity(); // Validate mTLS only when enabled.
  if (config.pqFreshInstall && (!pq || !migrationAdmission.enabled
    || pq.runtime.peerOrigin(config.issuer) !== config.issuer)) throw Error('pq_install_configuration_invalid');
  if(pq)requirePqClientKeyManagement();
  resolveSetupState();
  if(pq&&!isConfigured())throw Error('pq_configuration_unavailable');

  // First-run: boot in setup mode. The gate answers everything with a neutral 503
  // except the token-locked wizard, which writes .env + the client key and flips
  // the latch in-process (no restart).
  if (!isSetupComplete()&&!isSetupSealed()) {
    const token = ensureSetupToken();
    lifecycle.listen(()=>app.listen(config.port, () => {
      console.log(`account portal — FIRST-RUN SETUP on :${config.port}`);
      console.log(`  open:  /setup?token=${token}`);
      console.log(`  token: ${SETUP_TOKEN_FILE}`);
    }));
    return;
  }

  // Configured: no wizard, so no lock. Drops a token left behind by an install that
  // was interrupted between the config step and finish (the portal is usable either
  // way — the latch derives from .env + the client key).
  clearSetupToken();
  await migrationAdmission.startBusiness(async () => {
    if (config.pqFreshInstall) {
      // The operator completes both signed exchanges while business is held.
      // Do not contact another service during ordinary restarts.
      outboundIdentity();
      if (!pq || !(await pq.runtime.peerStatus(config.issuer)).ready)
        throw Error('pq_install_trust_incomplete');
      await checkLogoutV2Readiness(config.redisUrl);
    }
    if (serverListening && !lifecycle.stopping) pq?.startRotations();
  }, () => { void lifecycle.stop(1); });
  lifecycle.listen(()=>app.listen(config.port, () => {
    serverListening=true;
    if(!lifecycle.stopping&&!migrationAdmission.held())pq?.startRotations();
    console.log(`account BFF listening on :${config.port} — RP ${config.clientId} @ ${config.issuer}`);
  }));
}

lifecycle.boot(main).catch(error=>{
 console.error('Account startup failed: '+safeLifecycleError(error));
 void lifecycle.stop(1);
});
