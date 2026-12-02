import { randomUUID } from 'node:crypto';
import { redis } from './redis.js';
import type { StepupMethod } from './oidc/sessions.js';

// Preserve the existing shared per-user policy. The rank only controls which
// successful proof may clear this window; it does not create separate quotas.
const MAX_ATTEMPTS = 5;
const WINDOW_MS = 120_000;
const rank = (method: unknown): number =>
  method === 'passkey' ? 4 : method === 'totp' ? 3 : method === 'email' ? 2 : method === 'password' ? 1 : 0;
const key = (sub: string) => `stepup:fail:${sub}`;

const RESERVE = `
-- Redis 6.2 needs effects replication when TIME influences a write; Redis 7+
-- uses effects replication unconditionally.
if redis.replicate_commands then redis.replicate_commands() end
local kind=redis.call('TYPE',KEYS[1]).ok
local ttl=redis.call('PTTL',KEYS[1])
local windowMs=tonumber(ARGV[4])
local repairExpiry=ttl<=0 or ttl>windowMs
local count=0
local highest=0
local function newWindow()
  -- The request nonce is stable across command retries, but an expired window
  -- is a different window even if that exact old command is replayed later.
  local now=redis.call('TIME')
  return ARGV[1]..':'..now[1]..':'..now[2]
end
local window=newWindow()
if kind=='string' then
  -- Legacy counters cannot tell us which method failed. Preserve their count
  -- and deadline, and conservatively require the strongest proof to clear them.
  count=tonumber(redis.call('GET',KEYS[1])) or tonumber(ARGV[3])
  highest=4
  redis.call('DEL',KEYS[1])
elseif kind=='hash' then
  count=tonumber(redis.call('HGET',KEYS[1],'count')) or tonumber(ARGV[3])
  highest=tonumber(redis.call('HGET',KEYS[1],'rank')) or 4
  window=redis.call('HGET',KEYS[1],'window') or window
elseif kind~='none' then
  -- Unknown data must still fail closed, but cannot create a permanent block.
  -- A later denial keeps this repaired deadline instead of restarting it.
  if ttl<0 or ttl>windowMs then redis.call('PEXPIRE',KEYS[1],windowMs) end
  return redis.error_reply('invalid_stepup_counter')
end
if ttl==0 or ttl==-2 then
  redis.call('DEL',KEYS[1])
  count=0
  highest=0
  window=newWindow()
  ttl=windowMs
elseif ttl<0 or ttl>windowMs then
  -- Bound missing or corrupt extended expiry without dropping attempts,
  -- method rank, window identity or receipts. Ordinary denials do not renew it.
  ttl=windowMs
end
if count<0 or count~=math.floor(count) then count=tonumber(ARGV[3]);highest=4 end
if highest<0 or highest>4 or highest~=math.floor(highest) then highest=4 end
if window=='' then window=newWindow() end
count=math.min(count,tonumber(ARGV[3]))
redis.call('HSET',KEYS[1],'count',count,'rank',highest,'window',window)
if kind~='hash' or repairExpiry then redis.call('PEXPIRE',KEYS[1],ttl) end
local receipt='r:'..ARGV[1]
local priorRank=redis.call('HGET',KEYS[1],receipt)
if priorRank then
  if tonumber(priorRank)~=tonumber(ARGV[2]) then return redis.error_reply('stepup_attempt_reused') end
  return {1,window}
end
if count>=tonumber(ARGV[3]) then return {0,math.max(1,math.ceil(ttl/1000))} end
count=count+1
highest=math.max(highest,tonumber(ARGV[2]))
-- There are at most five receipts: denied requests do not add fields.
redis.call('HSET',KEYS[1],'count',count,'rank',highest,receipt,ARGV[2])
return {1,window}
`;

const CLEAR = `
if redis.call('TYPE',KEYS[1]).ok~='hash' then return 0 end
if redis.call('HGET',KEYS[1],'window')~=ARGV[1] then return 0 end
local highest=tonumber(redis.call('HGET',KEYS[1],'rank'))
if not highest or highest>tonumber(ARGV[2]) then return 0 end
return redis.call('DEL',KEYS[1])
`;

export type StepupAdmission = { ok: true; window: string } | { ok: false; retryAfter: number };

export async function reserveStepupAttempt(sub: string, method: unknown): Promise<StepupAdmission> {
  const result = await redis.eval(RESERVE, 1, key(sub), randomUUID(), rank(method), MAX_ATTEMPTS, WINDOW_MS) as [number, string | number];
  return result[0] === 1
    ? { ok: true, window: String(result[1]) }
    : { ok: false, retryAfter: Math.max(1, Number(result[1])) };
}

export async function clearStepupAttempts(sub: string, admission: Extract<StepupAdmission, { ok: true }>, method: StepupMethod): Promise<boolean> {
  return Number(await redis.eval(CLEAR, 1, key(sub), admission.window, rank(method))) === 1;
}
