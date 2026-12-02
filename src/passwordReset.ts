import crypto from 'node:crypto';
import { redis } from './redis.js';
import { reserveMailSend, releaseMailSend, type MailSendReceipt } from './mailSendLimit.js';
import { isLoginFlowGeneration, startLoginFlow } from './oidc/loginFlow.js';
import { reserveProofAttempt, failProofAttempt, claimProofAttemptSuccess, consumeProofRecord,
  type ProofAttemptClaim } from './proofAttempts.js';

// Password-reset state — all Redis, mirroring the login-txn pattern:
//   pwreset:tok:<sha256(token)>   the live reset token: {sub, attempts}.
//                                 Single-use, 30 min, burned by 5 failed
//                                 challenge attempts.
//   pwreset:user:<sub>            pointer to the live token hash — issuing a
//                                 new link invalidates the previous one
//                                 (latest-wins), and consumption clears both.
//   pwreset:rl:<email>            per-address send limiter {first, count, last}:
//                                 3 sends per first-admission-anchored24h +120s cooldown
//                                 since the last send. Reserve-then-send —
//                                 the slot is taken atomically BEFORE the
//                                 (slow) email call so concurrent requests
//                                 can't all pass at count=2; a failed send
//                                 releases only its owned slot on definite failure.
//                                 Unknown outcomes retain quota; cooldown remains.
//   pwreset:pk:<sha256(token)>    in-flight WebAuthn challenge for the reset's
//                                 strong-factor ceremony (consumed per attempt).
//   pwreset:ticket:<sha256>       one-time login ticket for the post-reset
//                                 session hop onto the SSO origin (60s).

const TOKEN_TTL_SECONDS = 30 * 60;
const TICKET_TTL_SECONDS = 60;
const PK_TTL_SECONDS = 300;
const RL_MAX_SENDS = 3;
const RL_WINDOW_SECONDS = 24 * 3600;
const RL_COOLDOWN_SECONDS = 120;

export const resetTokenValidityMinutes = TOKEN_TTL_SECONDS / 60;

const sha256 = (s: string) => crypto.createHash('sha256').update(s).digest('hex');
const tokKey = (hash: string) => `pwreset:tok:${hash}`;
const userKey = (sub: string) => `pwreset:user:${sub}`;
const rlKey = (email: string) => `pwreset:rl:${email.toLowerCase()}`;
const pkKey = (hash: string) => `pwreset:pk:${hash}`;
const ticketKey = (hash: string) => `pwreset:ticket:${hash}`;

// Lua proof transitions round-trip this record through cjson. Preserve the
// generation as a string; future empty arrays or precision-sensitive numeric
// fields need explicit encoding rather than assuming a lossless JSON round-trip.
export interface ResetTokenRecord {
  sub: string;
  attempts: number;
  loginFlowGeneration: string;
}

export async function issueResetToken(sub: string): Promise<string> {
  // Keep the original flow marker through verification and the final browser
  // ticket. A status change must never be repaired by relabelling an old proof.
  const loginFlowGeneration = await startLoginFlow();
  const token = crypto.randomBytes(32).toString('base64url');
  const hash = sha256(token);
  // Latest-wins: kill the previous outstanding link (and any half-done ceremony).
  const rec: ResetTokenRecord = { sub, attempts: 0, loginFlowGeneration };
  const issued = await redis.eval(`
    local previous=redis.call('GET',KEYS[1])
    if previous and #previous==64 and string.match(previous,'^%x+$') then
      local oldkey='pwreset:tok:'..previous
      local raw=redis.call('GET',oldkey)
      if previous==ARGV[1] then
        -- A retry of this exact command must not reset attempts or its expiry.
        if not raw or redis.call('PTTL',oldkey)<=0 then return 0 end
        local ok,old=pcall(cjson.decode,raw)
        return ok and type(old)=='table' and old.loginFlowGeneration==ARGV[4] and 1 or 0
      end
      if raw then
        local ok,old=pcall(cjson.decode,raw)
        local gen=ok and type(old)=='table' and old.loginFlowGeneration or nil
        if type(gen)=='string' and #gen<=19 and string.match(gen,'^[1-9]%d*$')
          and (#gen<19 or gen<='9223372036854775807') and redis.call('PTTL',oldkey)>0
          and (#gen>#ARGV[4] or (#gen==#ARGV[4] and gen>ARGV[4])) then return 0 end
      end
      redis.call('DEL','pwreset:tok:'..previous,'pwreset:pk:'..previous)
    end
    redis.call('SET',KEYS[2],ARGV[2],'EX',ARGV[3])
    redis.call('SET',KEYS[1],ARGV[1],'EX',ARGV[3])
    return 1
  `,2,userKey(sub),tokKey(hash),hash,JSON.stringify(rec),String(TOKEN_TTL_SECONDS),loginFlowGeneration);
  if (Number(issued) !== 1) throw new Error('reset_request_superseded');
  return token;
}

export async function getResetToken(
  token: string,
): Promise<(ResetTokenRecord & { hash: string }) | null> {
  if (typeof token !== 'string' || token.length < 20 || token.length > 100) return null;
  const hash = sha256(token);
  const raw = await redis.get(tokKey(hash));
  if (!raw) return null;
  let rec: ResetTokenRecord;
  try { rec = JSON.parse(raw) as ResetTokenRecord; } catch { return null; }
  if (!rec || !isLoginFlowGeneration(rec.loginFlowGeneration)) return null;
  if (await redis.pttl(tokKey(hash)) <= 0 || await redis.get(userKey(rec.sub)) !== hash) return null;
  return { ...rec, hash };
}

function resetAttemptOptions(rec: ResetTokenRecord & { hash: string }) {
  return { key: tokKey(rec.hash), location: 'root' as const,
    binding: { sub: rec.sub, loginFlowGeneration: rec.loginFlowGeneration },
    cleanup: { challengeKey: pkKey(rec.hash), pointerKey: userKey(rec.sub), pointerValue: rec.hash } };
}
export const reserveResetAttempt = (rec: ResetTokenRecord & {hash:string}) => reserveProofAttempt<ResetTokenRecord>(resetAttemptOptions(rec));
export const failResetAttempt = (claim: ProofAttemptClaim) => failProofAttempt<ResetTokenRecord>(claim);
export const claimResetAttemptSuccess = (claim: ProofAttemptClaim) => claimProofAttemptSuccess<ResetTokenRecord>(claim);

export async function consumeResetToken(rec: ResetTokenRecord & { hash: string }): Promise<void> {
  await consumeProofRecord(resetAttemptOptions(rec));
}

// --- send limiter:3emails/address/first-admission-anchored24h +120s ---
const SEND_POLICY = { maximum: RL_MAX_SENDS, windowSeconds: RL_WINDOW_SECONDS,
  backoffs: [0, RL_COOLDOWN_SECONDS, RL_COOLDOWN_SECONDS] } as const;
export const reserveResetSend = (email: string) => reserveMailSend(rlKey(email), SEND_POLICY);
export const releaseResetSend = (email: string, receipt: MailSendReceipt) => releaseMailSend(rlKey(email), receipt);

// --- WebAuthn challenge for the reset's strong-factor step (consumed per attempt) ---

export async function storeResetPasskeyChallenge(tokenHash: string, challenge: string): Promise<void> {
  await redis.set(pkKey(tokenHash), challenge, 'EX', PK_TTL_SECONDS);
}

export async function takeResetPasskeyChallenge(tokenHash: string): Promise<string | null> {
  return redis.getdel(pkKey(tokenHash));
}

// --- one-time login ticket: reset complete -> session on the SSO origin ---

export interface LoginTicket {
  sub: string;
  amr: string[];
  acr: string;
  userLabel: string; // KMSI chip: display_name || username
  loginFlowGeneration: string;
}

export async function mintLoginTicket(t: LoginTicket): Promise<string> {
  if (!isLoginFlowGeneration(t.loginFlowGeneration)) throw new Error('invalid_login_flow_generation');
  const ticket = crypto.randomBytes(32).toString('base64url');
  await redis.set(ticketKey(sha256(ticket)), JSON.stringify(t), 'EX', TICKET_TTL_SECONDS);
  return ticket;
}

export async function redeemLoginTicket(ticket: string): Promise<LoginTicket | null> {
  if (typeof ticket !== 'string' || ticket.length < 20 || ticket.length > 100) return null;
  const raw = await redis.getdel(ticketKey(sha256(ticket)));
  if (!raw) return null;
  let ticketData: LoginTicket;
  try { ticketData = JSON.parse(raw) as LoginTicket; } catch { return null; }
  return ticketData && isLoginFlowGeneration(ticketData.loginFlowGeneration) ? ticketData : null;
}
