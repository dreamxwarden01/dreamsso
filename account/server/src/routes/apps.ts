import { Router, type Request, type Response, type RequestHandler } from 'express';
import type { SessionData } from '../session.js';

type AppRequest = Request & { session?: SessionData };
type Dependencies = {
  requireSession: RequestHandler;
  ssoFetch: (url: string, init?: RequestInit) => Promise<globalThis.Response>;
  getConfig: () => { internal: string; clientId: string };
};
const CLIENT = /^[a-z0-9][a-z0-9_-]{0,127}$/;
const ASSET = /^[0-9a-f]{64}\.webp$/;
const MAX_ICON_BYTES = 256 * 1024;
const JSON_TYPE = /^application\/json(?:\s*;|$)/i;
const plain = (v: unknown): v is Record<string, unknown> => !!v && typeof v === 'object' && !Array.isArray(v);

export function safeAppLaunchUri(value: unknown): string | null {
  if (typeof value !== 'string' || value.length > 2048 || /[\x00-\x20\x7f\\]/.test(value)) return null;
  try {
    const uri = new URL(value);
    return uri.protocol === 'https:' && !uri.username && !uri.password && uri.hostname ? uri.href : null;
  } catch { return null; }
}

// Project public presentation fields only. Callback/key/icon-source URLs and
// authorization internals must never ride this browser-facing response.
export function projectAppDirectory(data: unknown, accountClient: string) {
  if (!plain(data) || !Array.isArray(data.apps) || typeof data.welcome_dismissed !== 'boolean') return null;
  const seen = new Set<string>();
  const apps = [];
  for (const row of data.apps) {
    if (!plain(row) || typeof row.client_id !== 'string' || !CLIENT.test(row.client_id)
      || seen.has(row.client_id) || typeof row.name !== 'string' || !row.name.trim() || row.name.length > 500) return null;
    seen.add(row.client_id);
    if (row.client_id === accountClient) continue; // defense in depth; SSO filters too
    const launch_uri = safeAppLaunchUri(row.launch_uri);
    if (!launch_uri || row.description != null && (typeof row.description !== 'string' || row.description.length > 1000)
      || row.icon_asset != null && (typeof row.icon_asset !== 'string' || !ASSET.test(row.icon_asset))) return null;
    apps.push({ client_id: row.client_id, name: row.name, launch_uri,
      description: row.description ?? null, icon_asset: row.icon_asset ?? null });
  }
  return { apps, welcome_dismissed: data.welcome_dismissed };
}

function launchFailure(res: Response, status: number): Response {
  const denied = status === 403 || status === 404;
  const signedOut = status === 401;
  const title = signedOut ? 'Sign in to open this app' : denied ? 'App unavailable' : 'Couldn’t open this app';
  const message = signedOut ? 'Return to your account and sign in again.' : denied
    ? 'This app is no longer available to your account.' : 'Please return to your apps and try again.';
  // All copy/links are fixed; provider bodies, names and target URLs are omitted.
  return res.status(status).set({ 'Cache-Control': 'no-store', 'Referrer-Policy': 'no-referrer',
    'Content-Security-Policy': "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'" })
    .type('html').send('<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
      + '<title>' + title + '</title><body style="margin:0;background:#f0f2f5;color:#1f2937;font:16px/1.5 system-ui,sans-serif"><main style="max-width:420px;margin:12vh auto;padding:24px">'
      + '<h1 style="font-size:24px">' + title + '</h1><p>' + message + '</p><a href="/apps" style="color:#1a73e8">Return to your apps</a></main></body></html>');
}

async function readBounded(body: ReadableStream<Uint8Array> | null, maximum: number) {
  if (!body) return null;
  const reader = body.getReader(), chunks: Uint8Array[] = [];
  let size = 0;
  try {
    while (true) {
      const item = await reader.read();
      if (item.done) break;
      size += item.value.byteLength;
      if (size > maximum) { await reader.cancel(); return null; }
      chunks.push(item.value);
    }
    return Buffer.concat(chunks, size);
  } finally { reader.releaseLock(); }
}

export function createAccountAppsRouter(deps: Dependencies) {
  const router = Router();
  const upstream = async (req: AppRequest, path: string, method = 'GET', body?: unknown) => {
    if (!req.session || req.session.accessExpiresAt <= Math.floor(Date.now() / 1000)) return null;
    return deps.ssoFetch(deps.getConfig().internal + path, { method, redirect: 'manual',
      headers: { authorization: 'Bearer ' + req.session.accessToken, accept: 'application/json',
        ...(body === undefined ? {} : { 'content-type': 'application/json' }) },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }), signal: AbortSignal.timeout(8000) });
  };
  const json = async (req: AppRequest, path: string, method = 'GET', body?: unknown) => {
    try {
      const response = await upstream(req, path, method, body);
      if (!response) return { status: 401, data: null };
      if (response.redirected || response.status >= 300 && response.status < 400
        || response.headers.get('cf-mitigated') || !JSON_TYPE.test(response.headers.get('content-type') || '')) {
        await response.body?.cancel(); return { status: 502, data: null };
      }
      const bytes = await readBounded(response.body, 1024 * 1024);
      if (!bytes) return { status: 502, data: null };
      return { status: response.status, data: JSON.parse(bytes.toString('utf8')) as unknown };
    } catch { return { status: 502, data: null }; }
  };
  const fail = (res: Response, status: number) => res.status([401, 403, 404, 429].includes(status) ? status : 502)
    .json({ error: status === 401 ? 'unauthenticated' : status === 403 ? 'access_denied'
      : status === 404 ? 'app_unavailable' : 'apps_unavailable' });

  router.get('/api/apps', deps.requireSession, async (req: AppRequest, res) => {
    const reply = await json(req, '/account/apps');
    const data = reply.status === 200 ? projectAppDirectory(reply.data, deps.getConfig().clientId) : null;
    if (!data) return fail(res, reply.status === 200 ? 502 : reply.status);
    return res.set('Cache-Control', 'no-store').json(data);
  });
  router.put('/api/apps/welcome', deps.requireSession, async (req: AppRequest, res) => {
    if (!plain(req.body) || typeof req.body.dismissed !== 'boolean' || Object.keys(req.body).some(key => key !== 'dismissed')) {
      return res.status(400).json({ error: 'invalid_request' });
    }
    const reply = await json(req, '/account/apps/welcome', 'PUT', { dismissed: req.body.dismissed });
    if (reply.status !== 200 || !plain(reply.data) || reply.data.welcome_dismissed !== req.body.dismissed) {
      return fail(res, reply.status === 200 ? 502 : reply.status);
    }
    return res.set('Cache-Control', 'no-store').json({ welcome_dismissed: reply.data.welcome_dismissed });
  });

  // Authentication remains the same session/renewal/CSRF guard. Only this native
  // browser navigation gets an HTML error presenter, rather than a raw API body.
  const launchSession: RequestHandler = async (req, res, next) => {
    const sendJson = res.json;
    res.json = function () { res.json = sendJson; return launchFailure(res, res.statusCode); };
    try { await deps.requireSession(req, res, error => { res.json = sendJson; next(error); }); }
    finally { res.json = sendJson; }
  };
  router.get('/api/apps/:clientId/launch', launchSession, async (req: AppRequest, res) => {
    res.set({ 'Cache-Control': 'no-store', 'Referrer-Policy': 'no-referrer' });
    const id = String(req.params.clientId);
    if (!CLIENT.test(id) || id === deps.getConfig().clientId) return launchFailure(res, 404);
    const reply = await json(req, '/account/apps/' + encodeURIComponent(id) + '/launch');
    const uri = reply.status === 200 && plain(reply.data) ? safeAppLaunchUri(reply.data.launch_uri) : null;
    if (!uri) return launchFailure(res, [401, 403, 404].includes(reply.status) ? reply.status : 502);
    return res.redirect(303, uri);
  });
  router.get('/api/app-icons/:asset', deps.requireSession, async (req: AppRequest, res) => {
    res.set('Cache-Control', 'no-store');
    const asset = String(req.params.asset);
    if (!ASSET.test(asset)) return res.status(404).end();
    try {
      const response = await upstream(req, '/account/app-icons/' + asset);
      if (!response) return res.status(401).end();
      if (response.status !== 200 || response.redirected || response.headers.get('cf-mitigated')
        || !/^image\/webp(?:\s*;|$)/i.test(response.headers.get('content-type') || '')) {
        await response.body?.cancel(); return res.status(response.status === 404 ? 404 : 502).end();
      }
      const bytes = await readBounded(response.body, MAX_ICON_BYTES);
      if (!bytes || bytes.length < 12 || bytes.toString('ascii', 0, 4) !== 'RIFF' || bytes.toString('ascii', 8, 12) !== 'WEBP') {
        return res.status(502).end();
      }
      return res.set({ 'Cache-Control': 'private, max-age=31536000, immutable', 'X-Content-Type-Options': 'nosniff' }).type('image/webp').send(bytes);
    } catch { return res.status(502).end(); }
  });
  return router;
}
