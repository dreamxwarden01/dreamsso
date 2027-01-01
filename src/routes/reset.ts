import { Router, type Request, type Response } from 'express';
import crypto from 'node:crypto';
import argon2 from 'argon2';
import { pool } from '../db.js';
import { config } from '../config.js';
import { getSetting, hasSetting, getSecretSetting } from '../settings.js';
import { findByUsernameOrEmail, type Identity } from '../oidc/identities.js';
import { createSession, clientGeo } from '../oidc/sessions.js';
import { createTxn } from '../oidc/transactions.js';
import { assertLoginFlow, LoginFlowInvalidatedError } from '../oidc/loginFlow.js';
import { revokeSessions, withSessionRevocation } from '../oidc/backchannel.js';
import { assertedPortal } from '../oidc/clientAssertion.js';
import type { AssertionOperation } from '../oidc/clientAssertionValidation.js';
import { countAuthenticators, verifyLoginTotp } from '../mfa.js';
import { countPasskeys, loginAuthOptions, verifyLoginAssertion } from '../webauthn.js';
import { sendEmail, isDefiniteMailFailure } from '../email.js';
import { renderPasswordResetEmail, renderPasswordChangedEmail } from '../emailTemplates.js';
import { renderErrorPage, renderLoginInterruptedPage } from '../views.js';
import { passwordComplexityOk } from './security.js';
import {
  issueResetToken, getResetToken, reserveResetAttempt, failResetAttempt, claimResetAttemptSuccess, consumeResetToken,
  reserveResetSend, releaseResetSend,
  storeResetPasskeyChallenge, takeResetPasskeyChallenge,
  mintLoginTicket, redeemLoginTicket,
  resetTokenValidityMinutes,
} from '../passwordReset.js';

// Password reset — the SSO owns the whole ceremony (lookup, rate limit, token,
// email, strong-factor challenge, password write, revocation, post-reset login
// ticket); the account portal's BFF fronts it (Turnstile gate + input
// validation) and proxies here over /internal/reset/*.
//
// Internal-endpoint auth: the SAME private_key_jwt client assertion the BFF
// already presents at /token, restricted to the account portal's client_id.
// The endpoints are otherwise capability-keyed (reset token), but /request
// takes a bare identifier and triggers email — without client auth it would
// be a public, Turnstile-free spray target.
export const resetRouter = Router();

const siteName = async () => (await getSetting('site_name', 'DreamSSO'))!;
const portalUrl = async () => (await getSetting('account_portal_url', config.accountPortalUrl))!;
const qstr = (v: unknown): string => (typeof v === 'string' ? v : '');

export function isPortalAssertion(body: Record<string, unknown>, operation: AssertionOperation): Promise<boolean> {
  return assertedPortal(body, operation);
}

// Same identifier rules as the portal's form (defense in depth): a bare
// username is videosite's 3–20 of [A-Za-z0-9_-]; anything with an @ is an
// email (RFC 5321 length cap).
export function identifierOk(id: string): boolean {
  if (id.includes('@')) return id.length <= 254 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(id);
  return /^[A-Za-z0-9_-]{3,20}$/.test(id);
}

// The reset's step-up requirement, mirroring the login challenge's method rule:
// only when the account MFA toggle is on AND a strong factor exists. Email OTP
// is never offered — the link already proved control of the email.
async function challengeFor(identity: Identity): Promise<{ methods: string[]; label: string } | null> {
  if (!identity.mfa_enabled) return null;
  const [passkeys, totp] = await Promise.all([
    countPasskeys(identity.sub),
    countAuthenticators(identity.sub),
  ]);
  const methods: string[] = [];
  if (passkeys > 0) methods.push('passkey');
  if (totp > 0) methods.push('totp');
  return methods.length ? { methods, label: identity.display_name || identity.username || 'your account' } : null;
}

async function liveIdentity(sub: string, loginFlowGeneration: string): Promise<Identity | null> {
  try { await assertLoginFlow(pool, sub, loginFlowGeneration); }
  catch (error) { if (error instanceof LoginFlowInvalidatedError) return null; throw error; }
  const { rows } = await pool.query(
    `SELECT sub, username, display_name, email, status, password_hash, mfa_enabled
       FROM identities WHERE sub = $1 AND deleted_at IS NULL`,
    [sub],
  );
  const id = rows[0] as Identity | undefined;
  return id && id.status === 'active' ? id : null;
}

// POST /internal/settings/turnstile — the BFF's server-side gate config. This
// hands over the sealed Turnstile secret (origin siteverify path) plus the
// edge gate's PUBLIC signing JWK (x-gate-assertion verification); assertion-
// authed, never public. Turnstile is enabled exactly when both keys are set.
resetRouter.post('/internal/settings/turnstile', async (req: Request, res: Response) => {
  const body = (req.body ?? {}) as Record<string, unknown>;
  if (!(await isPortalAssertion(body, { method: req.method, path: req.path }))) return res.status(401).json({ error: 'invalid_client' });
  const [siteKey, secret, gateJwkRaw] = await Promise.all([
    getSetting('turnstile_site_key'),
    getSecretSetting('turnstile_secret_key'),
    getSetting('gate_signing_public_jwk'),
  ]);
  let gateJwk: Record<string, unknown> | null = null;
  if (gateJwkRaw) {
    try { gateJwk = JSON.parse(gateJwkRaw) as Record<string, unknown>; } catch { /* unset */ }
  }
  res.setHeader('Cache-Control', 'no-store');
  res.json({
    enabled: !!siteKey && !!secret,
    site_key: siteKey,
    secret_key: secret,
    gate_public_jwk: gateJwk,
  });
});

// POST /internal/reset/request {identifier} — 204 up front, work in the
// background: existence, rate limit, and delivery are indistinguishable to the
// caller. The only sync failure is "email sending isn't configured at all"
// (503) — constant for every caller, so surfacing it leaks nothing per-user,
// and without it a misconfigured mailer would silently 204 forever.
resetRouter.post('/internal/reset/request', async (req: Request, res: Response) => {
  const body = (req.body ?? {}) as Record<string, unknown>;
  if (!(await isPortalAssertion(body, { method: req.method, path: req.path }))) return res.status(401).json({ error: 'invalid_client' });

  const identifier = qstr(body.identifier).trim();
  if (!identifierOk(identifier)) return res.status(422).json({ error: 'invalid_identifier' });

  const [mailFrom, cfAccount, tokenSet] = await Promise.all([
    getSetting('mail_from'), getSetting('cf_account_id'), hasSetting('cf_api_token'),
  ]);
  if (!mailFrom || !cfAccount || !tokenSet) return res.status(503).json({ error: 'email_not_configured' });

  res.status(204).end();

  void (async () => {
    const identity = await findByUsernameOrEmail(identifier);
    if (!identity || identity.status !== 'active' || !identity.email) return;
    const slot = await reserveResetSend(identity.email);
    if (!slot.ok) return; // Keep public reset responses independent of account/quota state.
    let providerStarted = false;
    try {
      const token = await issueResetToken(identity.sub);
      const [site, portal] = await Promise.all([siteName(), portalUrl()]);
      const message = { to: identity.email, ...renderPasswordResetEmail({
        siteName: site, username: identity.username,
        link: `${portal}/reset?token=${token}`, minutes: resetTokenValidityMinutes,
      }) };
      providerStarted = true;
      const sent = await sendEmail(message);
      if (!sent.ok) {
        if (isDefiniteMailFailure(sent)) await releaseResetSend(identity.email, slot.receipt);
        console.warn('password_reset_email_failed', sent.reason);
      }
    } catch (error) {
      if (!providerStarted) await releaseResetSend(identity.email, slot.receipt).catch(() => {});
      throw error;
    }

  })().catch((e) => console.warn('password reset request processing failed:', (e as Error).message));
});

// POST /internal/reset/validate {token} — is the link usable, and will confirm
// demand a strong-factor challenge?
resetRouter.post('/internal/reset/validate', async (req: Request, res: Response) => {
  const body = (req.body ?? {}) as Record<string, unknown>;
  if (!(await isPortalAssertion(body, { method: req.method, path: req.path }))) return res.status(401).json({ error: 'invalid_client' });

  const rec = await getResetToken(qstr(body.token));
  const identity = rec ? await liveIdentity(rec.sub, rec.loginFlowGeneration) : null;
  if (!rec || !identity) return res.json({ valid: false });
  res.json({ valid: true, challenge: await challengeFor(identity) });
});

// POST /internal/reset/passkey-options {token} — assertion options for the
// reset's passkey step; the challenge lives in Redis keyed by the token.
resetRouter.post('/internal/reset/passkey-options', async (req: Request, res: Response) => {
  const body = (req.body ?? {}) as Record<string, unknown>;
  if (!(await isPortalAssertion(body, { method: req.method, path: req.path }))) return res.status(401).json({ error: 'invalid_client' });

  const rec = await getResetToken(qstr(body.token));
  const identity = rec ? await liveIdentity(rec.sub, rec.loginFlowGeneration) : null;
  if (!rec || !identity) return res.status(422).json({ error: 'invalid_token' });
  const ch = await challengeFor(identity);
  if (!ch || !ch.methods.includes('passkey')) return res.status(400).json({ error: 'method_unavailable' });

  const options = await loginAuthOptions(identity.sub);
  await storeResetPasskeyChallenge(rec.hash, options.challenge);
  res.json(options);
});

// POST /internal/reset/confirm {token, password, method?, code?, credential?}
// Verifies the challenge when one is required, writes the password, consumes
// the token, revokes every existing session (scoped back-channel fan-out),
// notifies by email, and mints the one-time login ticket for the SSO hop.
resetRouter.post('/internal/reset/confirm', async (req: Request, res: Response) => {
  const body = (req.body ?? {}) as Record<string, unknown>;
  if (!(await isPortalAssertion(body, { method: req.method, path: req.path }))) return res.status(401).json({ error: 'invalid_client' });

  const rec = await getResetToken(qstr(body.token));
  const identity = rec ? await liveIdentity(rec.sub, rec.loginFlowGeneration) : null;
  if (!rec || !identity) return res.status(422).json({ error: 'invalid_token' });

  const password = body.password;
  if (typeof password !== 'string' || /\s/.test(password) || !passwordComplexityOk(password)) {
    return res.status(422).json({
      error: 'weak_password',
      error_description: 'At least 8 characters, no spaces, and 3 of: uppercase, lowercase, digits, special characters.',
    });
  }

  const ch = await challengeFor(identity);
  const method = qstr(body.method);
  if (ch && !ch.methods.includes(method)) return res.status(401).json({ error: 'challenge_required', challenge: ch });
  const expected = ch && method === 'passkey' ? await takeResetPasskeyChallenge(rec.hash) : null;
  if (ch && method === 'passkey' && !expected) return res.status(401).json({ error: 'challenge_expired' });
  const pending = () => res.status(409).json({ error: 'verification_pending' });
  const used = () => res.status(409).json({ error: 'verification_completed' });
  const admitted = await reserveResetAttempt(rec);
  if (!admitted.ok) {
    if (admitted.reason === 'pending') return pending();
    if (admitted.reason === 'completed') return used();
    return res.status(admitted.reason === 'exhausted' ? 403 : 422).json({
      error: admitted.reason === 'exhausted' ? 'too_many_attempts' : 'invalid_token' });
  }
  let claimSettled = false;
  try {
    const failed = async (error: string) => {
      const result = await failResetAttempt(admitted.claim);
      claimSettled = true;
      if (result.state === 'exhausted') return res.status(403).json({ error: 'too_many_attempts' });
      if (result.state === 'ended') return res.status(422).json({ error: 'invalid_token' });
      if (result.state === 'pending') return pending();
      return res.status(401).json({ error, attempts_left: result.remaining });
    };
    let challengeAmr: string | null = null;
    if (ch && method === 'totp') {
      const code = qstr(body.code).trim();
      if (!/^\d{6}$/.test(code) || !(await verifyLoginTotp(identity.sub, code))) return await failed('challenge_failed');
      challengeAmr = 'otp';
    } else if (ch && method === 'passkey') {
      let credential;
      try { credential = JSON.parse(qstr(body.credential)); }
      catch { return await failed('challenge_failed'); }
      const verified = await verifyLoginAssertion(credential, expected!, identity.sub);
      if (!verified.ok) return await failed('challenge_failed');
      challengeAmr = 'passkey';
    }

    const hash = await argon2.hash(password, { type: argon2.argon2id });
    // Only one already-reserved valid proof may perform the password mutation.
    // A failed/unknown completion requires a new link; never replay side effects.
    const completed = await claimResetAttemptSuccess(admitted.claim);
    claimSettled = true;
    if (!completed.ok) return completed.reason === 'missing'
      ? res.status(422).json({ error: 'invalid_token' }) : used();
    try {
      await withSessionRevocation(async db => {
        // Take the write lock first: concurrent password resets must not both
        // hold a shared identity lock and then deadlock upgrading it.
        await db.query('SELECT sub FROM identities WHERE sub=$1 FOR UPDATE', [identity.sub]);
        await assertLoginFlow(db, identity.sub, rec.loginFlowGeneration, { lock: true });
        await db.query('UPDATE identities SET password_hash=$2,password_changed_at=now() WHERE sub=$1', [identity.sub, hash]);
        await revokeSessions(db, { subject: identity.sub });
      });
    } catch (error) {
      if (error instanceof LoginFlowInvalidatedError) return res.status(422).json({ error: 'invalid_token' });
      throw error;
    }
    await consumeResetToken(rec);

    // Best-effort notification — never blocks the reset.
    void (async () => {
      if (!identity.email) return;
      const [site, portal] = await Promise.all([siteName(), portalUrl()]);
      await sendEmail({
        to: identity.email,
        ...renderPasswordChangedEmail({ siteName: site, username: identity.username, portalUrl: portal }),
      });
    })().catch((e) => console.warn('password changed notification failed:', (e as Error).message));

    // amr reflects what the ceremony actually proved: the emailed link (email)
    // plus the strong factor when one was demanded — which also pre-clears the
    // step-up window via isStrongAmr, exactly like a strong-factor login.
    const amr = challengeAmr ? ['email', challengeAmr] : ['email'];
    const acr = challengeAmr ? 'urn:dreamsso:2fa' : 'urn:dreamsso:1fa';
    const ticket = await mintLoginTicket({
      sub: identity.sub, amr, acr,
      userLabel: identity.display_name || identity.username || 'your account',
      loginFlowGeneration: rec.loginFlowGeneration,
    });
    res.json({ complete_url: `${config.issuer}/reset/complete?ticket=${ticket}` });
  } finally {
    if (!claimSettled) {
      // Retire a known admitted claim on verifier/hash failure or an early exit.
      // Never refund the attempt or reopen an already selected winner.
      try { await failResetAttempt(admitted.claim); }
      catch { console.warn('reset_proof_cleanup_unavailable'); }
    }
  }
});

// GET /reset/complete?ticket= — the browser hop that turns a finished reset
// into a signed-in user. On the SSO's own origin: redeem the one-time ticket,
// open the master session (transient — KMSI decides), then run the standard
// KMSI page via a local txn whose next stop is the portal's OIDC login start
// (silent code flow against the brand-new session).
resetRouter.get('/reset/complete', async (req: Request, res: Response) => {
  const ticket = await redeemLoginTicket(qstr(req.query.ticket));
  const site = await siteName();
  const portal = await portalUrl();
  if (!ticket) {
    const nonce = crypto.randomBytes(16).toString('base64');
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader(
      'Content-Security-Policy',
      `default-src 'none'; img-src 'self'; font-src 'self'; style-src 'self' 'nonce-${nonce}'; base-uri 'none'; frame-ancestors 'none'`,
    );
    return res.status(400).send(renderErrorPage(nonce, {
      title: 'Link expired',
      message: 'This sign-in link has expired or was already used. Your password was still changed — just sign in normally.',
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
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('Content-Security-Policy', `default-src 'none'; img-src 'self'; font-src 'self'; style-src 'self' 'nonce-${nonce}'; base-uri 'none'; frame-ancestors 'none'`);
    return res.status(error.code === 'account_unavailable' ? 403 : 400).type('html').send(renderLoginInterruptedPage(nonce, {
      reason: error.code === 'account_unavailable' ? 'account_unavailable' : 'login_invalidated',
      siteName: site, restartUrl: `${portal}/auth/login`,
    }));
  }
  const next = `${portal}/auth/login`;
  const txnId = await createTxn({
    // No OIDC client — a local txn. redirectUri feeds the KMSI page's CSP
    // form-action (the post-answer redirect goes to the portal origin).
    clientId: '', redirectUri: next, codeChallenge: '', codeChallengeMethod: '', scope: '',
    clientName: site, localNext: next,
    kmsi: {
      sid, sub: ticket.sub, userLabel: ticket.userLabel,
      amr: ticket.amr, acr: ticket.acr, authTime: Math.floor(Date.now() / 1000),
    },
  });
  res.redirect(`/login?txn=${encodeURIComponent(txnId)}`);
});
