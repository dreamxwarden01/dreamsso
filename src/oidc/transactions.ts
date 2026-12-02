import crypto from 'node:crypto';
import { redis } from '../redis.js';
import { startLoginFlow, isLoginFlowGeneration } from './loginFlow.js';

// A login transaction holds the in-flight /authorize request while the user
// authenticates. Server-side (Redis), referenced by an unguessable id. Replaces
// CAS's fat client-side `execution` blob. ~10 min TTL.
// Atomic updates round-trip this shape through Redis Lua cjson. Keep array
// fields non-empty when present (omit optional empty collections), and store
// precision-sensitive identifiers as strings; cjson cannot preserve [] or
// arbitrary-precision JSON numbers. Review that contract when adding fields.
export interface LoginTxn {
  // Allocated once before any proof; never refreshed on MFA/page transitions.
  readonly loginFlowGeneration: string;
  clientId: string;
  redirectUri: string;
  state?: string;
  nonce?: string;
  codeChallenge: string;
  codeChallengeMethod: string;
  scope: string;
  acrValues?: string;
  clientName?: string;
  // First-party local login (e.g. /admin): after auth, redirect to this local
  // path instead of minting a code. No OIDC client involved; the OIDC fields
  // above are empty strings for these txns.
  localNext?: string;
  // First-factor passkey challenge, minted at login-page render (conditional UI
  // + the explicit button share it). Reused across sheet-reopens; consumed per
  // verification attempt (regenerated on failure).
  passkey?: string;
  // Set after the password is verified when a second factor is required — the
  // txn then represents the CHALLENGE phase (no session exists yet).
  mfa?: {
    sub: string;
    userLabel: string; // challenge-chip label: the TYPED identifier at login (username or email);
                       // the display name for a step-up challenge (already authenticated).
    kmsiLabel?: string; // display name to show on the KMSI page after a login MFA challenge.
    methods: string[]; // computed server-side: only what the user owns
    attempts: number;
    // Private atomic admission state. Generic page updates must preserve it.
    _attemptState?: { pending: Record<string, true>; winner?: string };
    maskedEmail?: string; // present when 'email' is the method
    emailSent?: boolean; // the offer was clicked — render the entry state
    passkeyChallenge?: string; // challenge-phase assertion challenge (same consume rules)
    // Step-up mode (the /admin door): success STAMPS this existing session's sudo
    // window instead of creating a session; localNext carries the return path.
    stepupSid?: string;
    // OIDC step-up mode (an RP like videosite): success MINTS a code for this
    // existing session (fresh factor amr, no new session, no KMSI) and returns it
    // to the RP via the txn's redirectUri/state. Distinct from stepupSid, which
    // is local-only. The RP records its own sudo window from the returned token.
    stepupReturn?: { sid: string };
  };
  // Auth complete, "Stay signed in?" pending: the session exists (transient
  // cookie already set); the answer optionally persists it, then the code is
  // minted / localNext redirected.
  kmsi?: {
    sid: string;
    sub: string;
    userLabel: string;
    amr: string[];
    acr: string;
    authTime: number;
  };
  csrf: string;
}

const KEY = (id: string) => `txn:${id}`;
const TTL_SECONDS = 600;

export async function createTxn(data: Omit<LoginTxn, 'csrf' | 'loginFlowGeneration'>): Promise<string> {
  const loginFlowGeneration = await startLoginFlow();
  const id = crypto.randomBytes(24).toString('base64url');
  const txn: LoginTxn = { ...data, loginFlowGeneration, csrf: crypto.randomBytes(24).toString('base64url') };
  await redis.set(KEY(id), JSON.stringify(txn), 'EX', TTL_SECONDS);
  return id;
}

export async function getTxn(id: string): Promise<LoginTxn | null> {
  if (!id) return null;
  const raw = await redis.get(KEY(id));
  if (!raw) return null;
  if ((await redis.pttl(KEY(id))) <= 0) return null;
  let txn: LoginTxn;
  try { txn = JSON.parse(raw) as LoginTxn; } catch { return null; }
  // Legacy transactions cannot silently acquire a post-reactivation marker.
  return txn && isLoginFlowGeneration(txn.loginFlowGeneration) ? txn : null;
}

// Preserve the current attempt budget and winner when a delayed renderer or
// challenge sender writes an older copy. A completed phase cannot go backwards.
const UPDATE = `
if redis.call('PTTL',KEYS[1])<=0 then return 0 end
local raw=redis.call('GET',KEYS[1])
if not raw then return 0 end
local ok,current=pcall(cjson.decode,raw)
local incoming=cjson.decode(ARGV[1])
if not ok or type(current)~='table' or type(incoming)~='table'
  or current.loginFlowGeneration~=incoming.loginFlowGeneration or current.csrf~=incoming.csrf then return 0 end
if current.kmsi then
  if not incoming.kmsi or current.kmsi.sid~=incoming.kmsi.sid or current.kmsi.sub~=incoming.kmsi.sub then return 0 end
end
if current.mfa then
  local state=current.mfa._attemptState
  if state and state.winner then
    if not incoming.mfa or not incoming.mfa._attemptState or incoming.mfa._attemptState.winner~=state.winner then return 0 end
  elseif state and incoming.kmsi then
    return 0
  end
  if not incoming.mfa then
    incoming.mfa=current.mfa
  else
    if incoming.mfa.sub~=current.mfa.sub then return 0 end
    incoming.mfa.attempts=math.max(tonumber(current.mfa.attempts) or 0,tonumber(incoming.mfa.attempts) or 0)
    incoming.mfa._attemptState=state
  end
end
redis.call('SET',KEYS[1],cjson.encode(incoming),'KEEPTTL','XX')
return 1
`;

export async function updateTxn(id: string, txn: LoginTxn): Promise<boolean> {
  return Number(await redis.eval(UPDATE, 1, KEY(id), JSON.stringify(txn))) === 1;
}

export async function consumeTxn(id: string): Promise<void> {
  await redis.del(KEY(id));
}
