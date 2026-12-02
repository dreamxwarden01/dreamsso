import crypto from 'node:crypto';
import type pg from 'pg';
import { pool } from './db.js';
import { sealSecret, openSecret } from './secretbox.js';
import { isLoginFlowGeneration, LoginFlowInvalidatedError } from './oidc/loginFlow.js';

// Emailed one-time codes — videosite's semantics, ported:
//   - validity 5 min measured from sent_at (refreshed on every send/resend)
//   - resend within the window returns the SAME code (generated_at governs
//     regeneration); a new code resets the attempt counter
//   - 5 failed attempts kill the code (mustResend)
//   - per-user first-send-anchored 24h send limits: 60s cooldown, 20/day
// Codes are sealed at rest with KEY_ENCRYPTION_KEY (same as TOTP secrets).
const OTP_TTL_SECONDS = 300;
const MAX_ATTEMPTS = 5;
const COOLDOWN_SECONDS = 60;
const DAILY_CAP = 20;

export const otpValidityMinutes = OTP_TTL_SECONDS / 60;

const genCode = () => crypto.randomInt(0, 1_000_000).toString().padStart(6, '0');

// "person@example.com" -> "pe•••••@example.com" (videosite-style masking).
export function maskEmail(email: string): string {
  const [local, domain] = email.split('@');
  if (!domain) return '•••••';
  const keep = local.slice(0, Math.min(2, Math.max(1, local.length - 1)));
  return `${keep}•••••@${domain}`;
}

export type IssueResult =
  | { ok: true; code: string; recipient: string; nextBackoff: number; nextAllowedAt: number; remaining: number; canRetry: boolean }
  | { ok: false; reason: 'cooldown'; retryAfter: number }
  | { ok: false; reason: 'daily_limit'; retryAfter: number }; // seconds until the 24h window resets

export type OtpIssueContext = { loginFlowGeneration: string } | { sid: string };

async function otpIdentity(sub: string, context: OtpIssueContext,
  db: Pick<pg.PoolClient, 'query'> = pool, lock = false): Promise<{ generation: string; email: string | null; emailVerified: boolean }> {
  const login = 'loginFlowGeneration' in context;
  const proof = login ? context.loginFlowGeneration : context.sid;
  if (login ? !isLoginFlowGeneration(proof) : !/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(proof)) {
    throw new LoginFlowInvalidatedError('login_flow_expired');
  }
  // Bind the code to the observed account lifecycle, not to a newer generation
  // read after issuance. A late write from an old request remains unusable.
  const { rows: [identity] } = await db.query<{ status: string; deleted_at: unknown; generation: string; context_valid: boolean; email: string | null; email_verified: boolean }>(
    `SELECT i.status,i.deleted_at,i.login_generation::text AS generation,i.email,i.email_verified,
       ${login ? '$2::bigint>i.login_generation' : `EXISTS(SELECT 1 FROM sessions s WHERE s.sid=$2::uuid AND s.user_sub=i.sub
         AND (s.login_flow_generation>i.login_generation OR (s.login_flow_generation IS NULL AND i.login_generation=0)))`} AS context_valid
       FROM identities i WHERE i.sub=$1` + (lock ? ' FOR UPDATE OF i' : ''), [sub, proof]);
  if (!identity || identity.status !== 'active' || identity.deleted_at !== null) {
    throw new LoginFlowInvalidatedError('account_unavailable');
  }
  if (!identity.context_valid) throw new LoginFlowInvalidatedError('login_flow_expired');
  const generation = identity.generation;
  if (typeof generation !== 'string' || !/^(?:0|[1-9][0-9]{0,18})$/.test(generation)) throw new Error('email_otp_unavailable');
  return { generation, email: identity.email, emailVerified: identity.email_verified === true };
}

export class EmailOtpRecipientUnavailableError extends Error {
  constructor(readonly code: 'no_email' | 'no_verified_email') { super(code); }
}

export class EmailOtpUnavailableError extends Error {
  constructor() { super('email_otp_unavailable'); }
}

export async function issueEmailOtp(sub: string, purpose: string, context: OtpIssueContext): Promise<IssueResult> {
  const db = await pool.connect();
  let discard = false;
  const commit = async () => {
    const result = await db.query('COMMIT');
    // PostgreSQL answers COMMIT on an aborted transaction with ROLLBACK.
    // Never expose a code or quota response without a confirmed commit.
    if (result.command !== 'COMMIT') throw new EmailOtpUnavailableError();
  };
  try {
    await db.query('BEGIN ISOLATION LEVEL READ COMMITTED');
    await db.query("SET LOCAL lock_timeout='5s'");
    await db.query("SET LOCAL statement_timeout='15s'");
    await db.query("SET LOCAL idle_in_transaction_session_timeout='10s'");
    // One identity lock serializes all purposes, including the first request
    // before a quota row exists. Status writers use this same identity-first
    // order. No provider call happens while this transaction is open.
    const identity = await otpIdentity(sub, context, db, true);
    const generation = identity.generation;
    // The address and code belong to one locked identity snapshot. A caller
    // must never combine this code with an address read before/after issuance.
    const recipient = typeof identity.email === 'string' ? identity.email.trim() : '';
    if (!recipient || purpose === 'stepup' && !identity.emailVerified) {
      throw new EmailOtpRecipientUnavailableError(purpose === 'stepup' ? 'no_verified_email' : 'no_email');
    }
    const changedWhileIssuing = async (): Promise<never> => {
      await otpIdentity(sub, context, db);
      throw new EmailOtpUnavailableError();
    };

    // Conditional admission is atomic. Use one database timestamp after waiting
    // for the identity lock; transaction now() would incorrectly include that
    // wait in the cooldown/window. Failure later in issuance rolls this back.
    const { rows: [quota] } = await db.query<{ total_sent: number; next_allowed_at: number }>(
      `WITH issue_clock AS MATERIALIZED (SELECT clock_timestamp() AS at)
       INSERT INTO email_otp_limits AS budget (user_sub, first_sent, last_sent, total_sent)
         SELECT $1, at, at, 1 FROM issue_clock
       ON CONFLICT (user_sub) DO UPDATE SET
         first_sent = CASE WHEN budget.first_sent + interval '24 hours' <= EXCLUDED.last_sent THEN EXCLUDED.last_sent ELSE budget.first_sent END,
         last_sent = EXCLUDED.last_sent,
         total_sent = CASE WHEN budget.first_sent + interval '24 hours' <= EXCLUDED.last_sent THEN 1 ELSE budget.total_sent + 1 END
       WHERE budget.first_sent + interval '24 hours' <= EXCLUDED.last_sent
          OR (budget.total_sent < $2 AND budget.last_sent + ($3 || ' seconds')::interval <= EXCLUDED.last_sent)
       RETURNING total_sent,
         (EXTRACT(EPOCH FROM CASE WHEN total_sent >= $2 THEN first_sent + interval '24 hours'
           ELSE last_sent + ($3 || ' seconds')::interval END) * 1000)::double precision AS next_allowed_at`,
      [sub, DAILY_CAP, COOLDOWN_SECONDS],
    );
    if (!quota) {
      const { rows: [limit] } = await db.query<{ total_sent: number; retry_after: number }>(
        `SELECT total_sent,
           GREATEST(1, CEIL(EXTRACT(EPOCH FROM ((CASE WHEN total_sent >= $2 THEN first_sent + interval '24 hours'
             ELSE last_sent + ($3 || ' seconds')::interval END) - clock_timestamp()))))::int AS retry_after
           FROM email_otp_limits WHERE user_sub=$1`, [sub, DAILY_CAP, COOLDOWN_SECONDS]);
      if (!limit) throw new EmailOtpUnavailableError();
      await commit();
      return { ok: false, reason: limit.total_sent >= DAILY_CAP ? 'daily_limit' : 'cooldown', retryAfter: limit.retry_after };
    }

    if (!Number.isInteger(quota.total_sent) || quota.total_sent < 1 || quota.total_sent > DAILY_CAP) throw new EmailOtpUnavailableError();

    // Retain an eligible live code; otherwise mint a replacement. Verification
    // may race this read, so the conditional write still checks the exact code.
    const { rows: [existing] } = await db.query<{ code_enc: Buffer; fresh: boolean; attempts: number }>(
      `SELECT code_enc, attempts, generated_at > clock_timestamp() - ($3 || ' seconds')::interval AS fresh
         FROM email_otps WHERE user_sub=$1 AND purpose=$2 AND login_generation=$4::bigint`,
      [sub, purpose, OTP_TTL_SECONDS, generation]);
    let code: string | null = null;
    if (existing && existing.fresh && existing.attempts < MAX_ATTEMPTS) {
      try { code = openSecret(existing.code_enc); } catch { code = null; }
    }
    if (code) {
      const result = await db.query(`UPDATE email_otps e SET sent_at=clock_timestamp() FROM identities i
        WHERE e.user_sub=$1 AND e.purpose=$2 AND e.login_generation=$3::bigint AND e.code_enc=$4
          AND i.sub=e.user_sub AND i.status='active' AND i.deleted_at IS NULL AND i.login_generation=e.login_generation
          AND e.attempts<$5 AND e.generated_at>clock_timestamp()-($6 || ' seconds')::interval`,
        [sub, purpose, generation, existing.code_enc, MAX_ATTEMPTS, OTP_TTL_SECONDS]);
      if (!result.rowCount) return await changedWhileIssuing();
    } else {
      code = genCode();
      const result = await db.query(
        `INSERT INTO email_otps (user_sub, purpose, code_enc, login_generation, generated_at, sent_at)
           SELECT $1, $2, $3, $4::bigint, clock_timestamp(), clock_timestamp() FROM identities i
           WHERE i.sub=$1 AND i.status='active' AND i.deleted_at IS NULL AND i.login_generation=$4::bigint
           ON CONFLICT (user_sub, purpose) DO UPDATE
             SET code_enc=EXCLUDED.code_enc, generated_at=EXCLUDED.generated_at, sent_at=EXCLUDED.sent_at,
               attempts=0, login_generation=EXCLUDED.login_generation
             WHERE email_otps.login_generation<=EXCLUDED.login_generation`,
        [sub, purpose, sealSecret(code), generation]);
      if (!result.rowCount) return await changedWhileIssuing();
    }
    const { rows: [wait] } = await db.query<{ next_backoff: number }>(
      `SELECT GREATEST(0, CEIL(($1::double precision - EXTRACT(EPOCH FROM clock_timestamp()) * 1000) / 1000))::int AS next_backoff`,
      [quota.next_allowed_at]);
    if (!wait || !Number.isFinite(quota.next_allowed_at)) throw new EmailOtpUnavailableError();
    await commit();
    const windowElapsed = quota.total_sent === DAILY_CAP && wait.next_backoff === 0;
    return { ok: true, code, recipient, nextBackoff: wait.next_backoff, nextAllowedAt: quota.next_allowed_at,
      remaining: windowElapsed ? DAILY_CAP : DAILY_CAP - quota.total_sent, canRetry: quota.total_sent < DAILY_CAP || windowElapsed };
  } catch (error) {
    try { await db.query('ROLLBACK'); } catch { discard = true; }
    throw error;
  } finally { db.release(discard || undefined); }
}

export type VerifyOtpResult = { valid: true } | { valid: false; mustResend: boolean };

export async function verifyEmailOtp(sub: string, purpose: string, code: string, context: OtpIssueContext): Promise<VerifyOtpResult> {
  const login = 'loginFlowGeneration' in context;
  const proof = login ? context.loginFlowGeneration : context.sid;
  if (login ? !isLoginFlowGeneration(proof) : !/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(proof)) {
    return { valid: false, mustResend: true };
  }
  // Reserve a comparison atomically before opening the sealed code. Concurrent
  // requests cannot all compare against the last remaining attempt. Success
  // consumes this exact code/generation; a newer code is never deleted.
  const { rows: [row] } = await pool.query<{ code_enc: Buffer; attempts: number; generation: string }>(
    `UPDATE email_otps e SET attempts=e.attempts+1 FROM identities i
       WHERE e.user_sub=$1 AND e.purpose=$2 AND i.sub=e.user_sub
         AND i.status='active' AND i.deleted_at IS NULL AND e.login_generation=i.login_generation
         AND ${login ? '$5::bigint>i.login_generation' : `EXISTS(SELECT 1 FROM sessions s WHERE s.sid=$5::uuid AND s.user_sub=i.sub
           AND (s.login_flow_generation>i.login_generation OR (s.login_flow_generation IS NULL AND i.login_generation=0)))`}
         AND e.attempts<$4 AND e.sent_at>now()-($3 || ' seconds')::interval
       RETURNING e.code_enc,e.attempts,e.login_generation::text AS generation`,
    [sub, purpose, OTP_TTL_SECONDS, MAX_ATTEMPTS, proof],
  );
  if (!row) return { valid: false, mustResend: true };

  let stored: string | null = null;
  try {
    stored = openSecret(row.code_enc);
  } catch {
    /* treat as mismatch */
  }
  const match =
    stored != null && /^\d{6}$/.test(stored) && /^\d{6}$/.test(code) &&
    crypto.timingSafeEqual(Buffer.from(stored), Buffer.from(code));

  if (match) {
    const consumed = await pool.query(`DELETE FROM email_otps e USING identities i
      WHERE e.user_sub=$1 AND e.purpose=$2 AND e.login_generation=$3::bigint AND e.code_enc=$4
        AND e.attempts<=$5 AND e.sent_at>now()-($6 || ' seconds')::interval
        AND i.sub=e.user_sub AND i.status='active' AND i.deleted_at IS NULL AND i.login_generation=e.login_generation`,
      [sub, purpose, row.generation, row.code_enc, MAX_ATTEMPTS, OTP_TTL_SECONDS]);
    return consumed.rowCount === 1 ? { valid: true } : { valid: false, mustResend: true };
  }
  return { valid: false, mustResend: row.attempts >= MAX_ATTEMPTS };
}
