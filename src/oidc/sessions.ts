import crypto from 'node:crypto';
import type pg from 'pg';
import type { Request, Response } from 'express';
import { pool } from '../db.js';
import { getSetting } from '../settings.js';
import { readSessionWindows, resolveSessionWindows } from './sessionWindows.js';
import { revokeSessionSet } from './backchannel.js';
import { stepupStampFresh, stepupValidityMinutes } from './stepupRules.js';
import { assertLoginFlow } from './loginFlow.js';

export const SESSION_COOKIE = 'sso_session';
const sha256 = (s: string) => crypto.createHash('sha256').update(s).digest();

// Session validity (videosite's model, admin-configurable): an IDLE window
// against last_seen plus an ABSOLUTE window against created_at, both in HOURS,
// read from settings at check time — tightening the settings applies to live
// sessions immediately. `expires_at` is still written (absolute cap at creation)
// but the dynamic windows are the source of truth. Ranges: idle 1–2160 (90d),
// absolute 1–8760 (1y), idle ≤ absolute (enforced at write; reads clamp
// defensively). Defaults: 72h idle / 168h absolute.
export async function getSessionWindows(db?: Pick<pg.PoolClient, 'query'>): Promise<{ idleHours: number; maxHours: number; transientMaxHours: number }> {
  if (db) return readSessionWindows(db);
  return resolveSessionWindows(await Promise.all([
    getSetting('session_idle_hours'), getSetting('session_max_hours'), getSetting('session_transient_max_hours'),
  ]));
}
export const hoursAgo = (hours: number) => new Date(Date.now() - hours * 60 * 60 * 1000);

// --- step-up sudo window (tiered) ---
// Every session records BOTH the timestamp (stepup_at) and the METHOD
// (stepup_method) of its last verification, so a scenario can demand a tier —
// org/settings accept strong factors only; the factor pages fall back to
// email/password. Strength order: passkey > totp > email > password. Validity
// is admin-configurable (minutes).
export type StepupMethod = 'passkey' | 'totp' | 'email' | 'password';

export const isStrongAmr = (amr: string[]) => amr.includes('otp') || amr.includes('passkey');

// The HIGHEST-strength factor an amr proves — the method the session is born with.
// 'otp' is TOTP; 'email' only appears when the user passed an email challenge
// (which only happens with the MFA toggle on), so it never over-credits.
export function methodFromAmr(amr: string[]): StepupMethod {
  if (amr.includes('passkey')) return 'passkey';
  if (amr.includes('otp')) return 'totp';
  if (amr.includes('email')) return 'email';
  return 'password';
}

export async function getStepupValidityMinutes(): Promise<number> {
  return stepupValidityMinutes(await getSetting('stepup_validity_minutes'));
}

// Stamp a fresh sudo window on `sid`, recording WHICH method was proven. Gates
// compare both the age AND the method against the scenario's accepted set.
export async function stampStepup(sid: string, method: StepupMethod): Promise<boolean> {
  const { idleHours, maxHours, transientMaxHours } = await getSessionWindows();
  const { rowCount } = await pool.query(`UPDATE sessions s SET stepup_at=now(),stepup_method=$2 FROM identities i
    WHERE s.sid=$1 AND i.sub=s.user_sub AND i.status='active' AND i.deleted_at IS NULL
      AND (s.login_flow_generation>i.login_generation OR (s.login_flow_generation IS NULL AND i.login_generation=0))
      AND s.last_seen>clock_timestamp()-($3::double precision*interval '1 hour')
      AND s.created_at>clock_timestamp()-((CASE WHEN s.persistent THEN $4 ELSE $5 END)::double precision*interval '1 hour')`,
  [sid, method, idleHours, maxHours, transientMaxHours]);
  return rowCount === 1;
}

// null stamp -> not verified; otherwise fresh iff younger than the window.
export async function isStepupFresh(stepupAt: number | null): Promise<boolean> {
  if (!stepupAt) return false;
  const minutes = await getStepupValidityMinutes();
  return stepupStampFresh(stepupAt, minutes);
}

export interface NewSession {
  userSub: string;
  loginFlowGeneration: string;
  amr: string[];
  acr?: string;
  ip?: string;
  userAgent?: string;
  country?: string; // cf-ipcountry at login (null/absent -> Unknown)
  city?: string; // cf-ipcity
  region?: string; // cf-region (full name, e.g. "British Columbia")
}

// Visitor location from the Cloudflare edge, for the Devices pane.
//
// cf-ipcountry ships with IP geolocation alone; city/region only arrive when the
// zone has the "Add visitor location headers" managed transform enabled. Absent
// headers are simply undefined, so the display falls back country-only and a
// non-Cloudflare (local/dev) request records nothing at all — no special-casing
// anywhere downstream. Captured once at login and never refreshed, same as
// country always has been: it describes where the session STARTED.
export function clientGeo(req: { headers: Record<string, unknown> }): Pick<NewSession, 'country' | 'city' | 'region'> {
  const h = (name: string): string | undefined => {
    const v = req.headers[name];
    return typeof v === 'string' && v.trim() ? v.trim() : undefined;
  };
  return { country: h('cf-ipcountry'), city: h('cf-ipcity'), region: h('cf-region') };
}

// Create an SSO master session: a server-side row keyed by sha-256 of the cookie
// secret. The opaque token goes to the browser as an httpOnly/Secure/SameSite=Lax
// cookie. `sid` is the public session id that travels in tokens / back-channel logout.
// Sessions are born TRANSIENT: a browser-session cookie (no Expires — dies with
// the browser) and the short transient absolute window. Answering "Stay signed
// in? Yes" upgrades via persistSession(). Pre-clearance: EVERY login seeds a
// fresh sudo stamp recording the method it proved (methodFromAmr) — even a
// password-only login is a `password` step-up. Scenarios that demand a stronger
// tier (org/settings need passkey/totp) re-challenge on the method check.
export async function createSession(res: Response, s: NewSession,
  database: Pick<pg.Pool, 'connect'> = pool): Promise<{ sid: string }> {
  const token = crypto.randomBytes(32).toString('base64url');
  const db = await database.connect();
  let sid: string;
  try {
    await db.query('BEGIN ISOLATION LEVEL READ COMMITTED');
    await db.query("SET LOCAL lock_timeout='5s'");
    await db.query("SET LOCAL statement_timeout='15s'");
    await db.query("SET LOCAL idle_in_transaction_session_timeout='10s'");
    await assertLoginFlow(db, s.userSub, s.loginFlowGeneration, { lock: true });
    const { transientMaxHours } = await getSessionWindows(db);
    const expires = new Date(Date.now() + transientMaxHours * 60 * 60 * 1000);
    const { rows } = await db.query<{ sid: string }>(
      `INSERT INTO sessions (user_sub, token_hash, amr, acr, auth_time, ip, user_agent, country, city, region, expires_at, stepup_at, stepup_method, login_flow_generation)
       VALUES ($1, $2, $3, $4, now(), $5, $6, $7, $8, $9, $10, now(), $11, $12)
       RETURNING sid`,
      [s.userSub, sha256(token), s.amr, s.acr ?? null, s.ip ?? null, s.userAgent ?? null, s.country ?? null,
       s.city ?? null, s.region ?? null, expires, methodFromAmr(s.amr), s.loginFlowGeneration],
    );
    if (rows.length !== 1 || typeof rows[0].sid !== 'string') throw new Error('session_creation_failed');
    sid = rows[0].sid;
    await db.query('COMMIT');
  } catch (error) {
    await db.query('ROLLBACK').catch(() => {});
    throw error;
  } finally { db.release(); }
  // No usable cookie before a confirmed commit, including ambiguous failures.
  res.cookie(SESSION_COOKIE, token, {
    httpOnly: true,
    secure: true,
    sameSite: 'lax',
    path: '/',
    // no expires/maxAge -> browser-session cookie
  });
  return { sid };
}

// KMSI "Yes": mark the session persistent and replace the cookie with an
// expiring one (full absolute window). The UPDATE is bound to BOTH the sid and
// the caller's cookie hash — a txn can never persist a session it doesn't hold.
export async function persistSession(req: Request, res: Response, sid: string): Promise<boolean> {
  const token = req.cookies?.[SESSION_COOKIE];
  if (!token) return false;
  const { maxHours } = await getSessionWindows();
  const expires = new Date(Date.now() + maxHours * 60 * 60 * 1000);
  const { rowCount } = await pool.query(
    `UPDATE sessions s SET persistent = true, expires_at = $3 FROM identities i
      WHERE s.sid = $1 AND s.token_hash = $2 AND i.sub = s.user_sub
        AND i.status = 'active' AND i.deleted_at IS NULL
        AND (s.login_flow_generation > i.login_generation
          OR (s.login_flow_generation IS NULL AND i.login_generation = 0))`,
    [sid, sha256(token), expires],
  );
  if (!rowCount) return false;
  res.cookie(SESSION_COOKIE, token, {
    httpOnly: true,
    secure: true,
    sameSite: 'lax',
    path: '/',
    expires,
  });
  return true;
}

export interface ActiveSession {
  sid: string;
  userSub: string;
  amr: string[];
  acr?: string;
  authTime: number; // epoch seconds — the ORIGINAL authentication time
  stepupAt: number | null; // epoch seconds — last verification (sudo window)
  stepupMethod: string | null; // method of that verification: passkey|totp|email|password
  persistent: boolean; // KMSI answer — picks which absolute window applies
  createdAt: number; // epoch seconds — anchors the absolute window
}

// last_seen write-coalescing (videosite's dirty-set/flusher idea, sized for a
// single native process): skip the UPDATE when this process touched the sid
// recently. Granularity trade-off is display-only (Devices pane "last seen").
const TOUCH_INTERVAL_MS = 60_000;
const lastTouched = new Map<string, number>();
function touchSession(sid: string): void {
  const now = Date.now();
  const prev = lastTouched.get(sid);
  if (prev && now - prev < TOUCH_INTERVAL_MS) return;
  lastTouched.set(sid, now);
  if (lastTouched.size > 10_000) lastTouched.clear(); // crude bound; repopulates on next touches
  pool.query('UPDATE sessions SET last_seen = now() WHERE sid = $1', [sid]).catch(() => {});
}

// Validate the sso_session cookie against the live master session: idle + absolute
// windows (settings-driven) AND the identity still active. Used by /authorize to
// reuse a session instead of re-prompting. Revocation = row delete.
export async function loadSession(req: Request): Promise<ActiveSession | null> {
  const token = req.cookies?.[SESSION_COOKIE];
  if (!token) return null;
  const { idleHours, maxHours, transientMaxHours } = await getSessionWindows();
  // The absolute window is per-row: persistent sessions get the full cap,
  // transient ones the short cap.
  const { rows } = await pool.query(
    `SELECT s.sid, s.user_sub, s.amr, s.acr, s.persistent,
            EXTRACT(EPOCH FROM s.auth_time)::bigint AS auth_time,
            EXTRACT(EPOCH FROM s.stepup_at)::bigint AS stepup_at, s.stepup_method,
            EXTRACT(EPOCH FROM s.created_at)::bigint AS created_at
       FROM sessions s JOIN identities i ON i.sub = s.user_sub
      WHERE s.token_hash = $1 AND s.last_seen > $2
        AND s.created_at > (CASE WHEN s.persistent THEN $3::timestamptz ELSE $4::timestamptz END)
        AND i.status = 'active' AND i.deleted_at IS NULL
        AND (s.login_flow_generation > i.login_generation
          OR (s.login_flow_generation IS NULL AND i.login_generation = 0))`,
    [sha256(token), hoursAgo(idleHours), hoursAgo(maxHours), hoursAgo(transientMaxHours)],
  );
  if (!rows[0]) return null;
  touchSession(rows[0].sid);
  return {
    sid: rows[0].sid,
    userSub: rows[0].user_sub,
    amr: rows[0].amr,
    acr: rows[0].acr ?? undefined,
    authTime: Number(rows[0].auth_time),
    stepupAt: rows[0].stepup_at != null ? Number(rows[0].stepup_at) : null,
    stepupMethod: rows[0].stepup_method ?? null,
    persistent: rows[0].persistent,
    createdAt: Number(rows[0].created_at),
  };
}

// Same liveness rules as loadSession, but keyed by sid instead of the cookie
// token — for the account portal's S2S access-token renewal (the BFF holds the
// sid from the id_token; the cookie token never leaves the browser<->SSO leg).
export async function loadSessionBySid(sid: string): Promise<ActiveSession | null> {
  const { idleHours, maxHours, transientMaxHours } = await getSessionWindows();
  const { rows } = await pool.query(
    `SELECT s.sid, s.user_sub, s.amr, s.acr, s.persistent,
            EXTRACT(EPOCH FROM s.auth_time)::bigint AS auth_time,
            EXTRACT(EPOCH FROM s.stepup_at)::bigint AS stepup_at, s.stepup_method,
            EXTRACT(EPOCH FROM s.created_at)::bigint AS created_at
       FROM sessions s JOIN identities i ON i.sub = s.user_sub
      WHERE s.sid = $1 AND s.last_seen > $2
        AND s.created_at > (CASE WHEN s.persistent THEN $3::timestamptz ELSE $4::timestamptz END)
        AND i.status = 'active' AND i.deleted_at IS NULL
        AND (s.login_flow_generation > i.login_generation
          OR (s.login_flow_generation IS NULL AND i.login_generation = 0))`,
    [sid, hoursAgo(idleHours), hoursAgo(maxHours), hoursAgo(transientMaxHours)],
  );
  if (!rows[0]) return null;
  touchSession(rows[0].sid);
  return {
    sid: rows[0].sid,
    userSub: rows[0].user_sub,
    amr: rows[0].amr,
    acr: rows[0].acr ?? undefined,
    authTime: Number(rows[0].auth_time),
    stepupAt: rows[0].stepup_at != null ? Number(rows[0].stepup_at) : null,
    stepupMethod: rows[0].stepup_method ?? null,
    persistent: rows[0].persistent,
    createdAt: Number(rows[0].created_at),
  };
}

// Expired-session deletion and logout delivery intent commit together. Failure
// retains the rows for a later sweep instead of silently losing RP revocation.
export async function cleanExpiredSessions(): Promise<void> {
  try {
    const { idleHours, maxHours, transientMaxHours } = await getSessionWindows();
    await revokeSessionSet({ expired: { idleBefore: hoursAgo(idleHours),
      persistentBefore: hoursAgo(maxHours), transientBefore: hoursAgo(transientMaxHours) } });
  } catch {
    console.error('cleanExpiredSessions failed: revocation_unavailable');
  }
}
