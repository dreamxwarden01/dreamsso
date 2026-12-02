import crypto from 'node:crypto';
import { redis } from './redis.js';

/** Existing per-recipient limits; callers retain their own policy constants. */
export interface MailSendPolicy {
  readonly maximum: number;
  readonly windowSeconds: number;
  /** Cooldown indexed by already charged slots, clamped to the final entry. */
  readonly backoffs: readonly number[];
}

/** Server-internal compensation handle. Never include it in a public response. */
export interface MailSendReceipt {
  readonly windowId: string;
  readonly reservationId: string;
}

export type MailSendReservation =
  | { ok: true; receipt: MailSendReceipt; nextBackoff: number; canRetry: boolean; remaining: number }
  | { ok: false; retryAfter: number; canRetry: boolean; remaining: number };

export interface MailSendRelease {
  released: boolean;
  /** Null means the window is absent/different. False plus values is a read-only current state. */
  retryAfter: number | null;
  canRetry: boolean | null;
  remaining: number | null;
}

type RedisEval = Pick<typeof redis, 'eval'>;
const UUID = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i;
const NO_RELEASE: MailSendRelease = Object.freeze({ released: false, retryAfter: null, canRetry: null, remaining: null });

const RESERVE = `
if redis.replicate_commands then redis.replicate_commands() end
local time=redis.call('TIME')
local now=tonumber(time[1])*1000+math.floor(tonumber(time[2])/1000)
local win=tonumber(ARGV[3])
local cap=tonumber(ARGV[4])
local function integer(v)
  return v and v>=0 and v<9007199254740991 and v==math.floor(v)
end
local function id(v)
  return v and #v==36 and string.match(v,'^%x%x%x%x%x%x%x%x%-%x%x%x%x%-%x%x%x%x%-%x%x%x%x%-%x%x%x%x%x%x%x%x%x%x%x%x$')
end
local function backoff(count)
  return tonumber(ARGV[5+math.min(count,cap-1)])
end
local function seconds(ms)
  return math.max(0,math.ceil(ms/1000))
end
local field='reservation:'..ARGV[2]
local policy=table.concat(ARGV,':',3,#ARGV)
local kind=redis.call('TYPE',KEYS[1]).ok
if kind~='none' and kind~='hash' then
  local ttl=redis.call('PTTL',KEYS[1])
  if ttl<0 or ttl>win then redis.call('PEXPIRE',KEYS[1],win) end
  return redis.error_reply('mail_limit_invalid_state')
end
if kind=='hash' then
  local prior=redis.call('HGET',KEYS[1],field)
  if prior then
    local ok,entry=pcall(cjson.decode,prior)
    local currentWindow=redis.call('HGET',KEYS[1],'window_id')
    -- A duplicate live command must prove the same request, policy and actual
    -- window before any normalization or quota check can change this hash.
    if not ok or type(entry)~='table' or not id(currentWindow) or entry.window~=currentWindow
      or entry.nonce~=ARGV[1] or entry.policy~=policy then
      return redis.error_reply('mail_limit_reservation_mismatch')
    end
    local ends=tonumber(redis.call('HGET',KEYS[1],'window_end'))
    local first=tonumber(redis.call('HGET',KEYS[1],'first_ms'))
    local count=tonumber(redis.call('HGET',KEYS[1],'count'))
    local maximum=tonumber(redis.call('HGET',KEYS[1],'maximum'))
    local cooldown=tonumber(redis.call('HGET',KEYS[1],'cooldown_until'))
    if not integer(ends) or not integer(first) or not integer(count) or count<1
      or not integer(cooldown) then return redis.error_reply('mail_limit_invalid_state') end
    if maximum~=cap or ends~=first+win then return redis.error_reply('mail_limit_reservation_mismatch') end
    if ends<=now then
      redis.call('DEL',KEYS[1])
      return redis.error_reply('mail_limit_reservation_expired')
    end
    -- Reapplying the same absolute deadline repairs a lost TTL without
    -- extending it. No hash field or cooldown is rewritten by a retry.
    redis.call('PEXPIREAT',KEYS[1],ends)
    if count>=cap then return {1,seconds(ends-now),0,0,currentWindow} end
    return {1,seconds(math.max(0,math.min(cooldown,ends)-now)),1,cap-count,currentWindow}
  end
end
local first=now
local count=0
local cooldown=0
local window=ARGV[1]
if kind=='hash' then
  local ttl=redis.call('PTTL',KEYS[1])
  count=tonumber(redis.call('HGET',KEYS[1],'count'))
  if not integer(count) or count>2147483647 then
    -- Do not turn corrupt usage into free quota. Bound an immortal corrupt key
    -- once, without extending an existing expiry on subsequent denials.
    if ttl<0 or ttl>win then redis.call('PEXPIRE',KEYS[1],win) end
    return redis.error_reply('mail_limit_invalid_state')
  end
  first=tonumber(redis.call('HGET',KEYS[1],'first_ms'))
  if not integer(first) then
    local old=tonumber(redis.call('HGET',KEYS[1],'first'))
    if integer(old) then first=old*1000 end
  end
  local knownFirst=integer(first) and first<=now
  if not knownFirst then
    -- Legacy/corrupt timestamps cannot erase already charged slots or leave a
    -- permanent block. Prefer a still-live TTL when recovering their anchor.
    local remaining=win
    if ttl>0 then remaining=math.min(ttl,win) end
    first=now+remaining-win
  end
  if first+win<=now then
    redis.call('DEL',KEYS[1])
    first=now
    count=0
  else
    local oldWindow=redis.call('HGET',KEYS[1],'window_id')
    if id(oldWindow) then window=oldWindow end
    cooldown=tonumber(redis.call('HGET',KEYS[1],'cooldown_until'))
    if not integer(cooldown) then
      local last=tonumber(redis.call('HGET',KEYS[1],'last'))
      if integer(last) and last*1000<=now then
        cooldown=last*1000+backoff(math.max(1,count))
      elseif count>0 or knownFirst then
        -- Old unowned refunds removed last; retain one ordinary wait instead
        -- of granting an immediate retry. Migration records it only once.
        cooldown=now+backoff(math.max(1,count))
      else
        cooldown=0
      end
    end
  end
end
local ends=first+win
cooldown=math.min(cooldown,ends)
redis.call('HSET',KEYS[1],'version','2','first',math.floor(first/1000),'first_ms',first,
  'count',count,'window_id',window,'window_end',ends,'maximum',cap,'cooldown_until',cooldown)
-- Reapply the anchored deadline, never a fresh duration from this request.
redis.call('PEXPIREAT',KEYS[1],ends)
if count>=cap then return {0,seconds(ends-now),0,0} end
if cooldown>now then return {0,seconds(cooldown-now),1,cap-count} end
count=count+1
cooldown=math.min(ends,now+backoff(count))
redis.call('HSET',KEYS[1],'count',count,'last',math.floor(now/1000),'last_ms',now,
  'cooldown_until',cooldown,field,cjson.encode({window=window,nonce=ARGV[1],policy=policy}))
if count>=cap then return {1,seconds(ends-now),0,0,window} end
return {1,seconds(cooldown-now),1,cap-count,window}
`;

const RELEASE = `
if redis.replicate_commands then redis.replicate_commands() end
local kind=redis.call('TYPE',KEYS[1]).ok
if kind=='none' then return {0} end
if kind~='hash' then return redis.error_reply('mail_limit_invalid_state') end
if redis.call('HGET',KEYS[1],'window_id')~=ARGV[1] then return {0} end
local field='reservation:'..ARGV[2]
local prior=redis.call('HGET',KEYS[1],field)
-- Older in-process handles used a plain marker. They remain releasable, but
-- cannot prove command-replay ownership in RESERVE above.
if prior and prior~='1' then
  local ok,entry=pcall(cjson.decode,prior)
  if not ok or type(entry)~='table' or entry.window~=ARGV[1] then return {0} end
end
local time=redis.call('TIME')
local now=tonumber(time[1])*1000+math.floor(tonumber(time[2])/1000)
local ends=tonumber(redis.call('HGET',KEYS[1],'window_end'))
local count=tonumber(redis.call('HGET',KEYS[1],'count'))
local cap=tonumber(redis.call('HGET',KEYS[1],'maximum'))
local cooldown=tonumber(redis.call('HGET',KEYS[1],'cooldown_until'))
local function integer(v)
  return v and v>=0 and v<9007199254740991 and v==math.floor(v)
end
if not integer(ends) or not integer(count) or not integer(cap) or cap<1 or not integer(cooldown) then
  return redis.error_reply('mail_limit_invalid_state')
end
if ends<=now then
  if prior then redis.call('DEL',KEYS[1]) end
  return {0}
end
local function state(released)
  if count>=cap then return {released,math.ceil((ends-now)/1000),0,0} end
  return {released,math.max(0,math.ceil((math.min(cooldown,ends)-now)/1000)),1,cap-count}
end
-- The original refund may have completed while its response was lost. A
-- missing slot proves no further refund, but this same live window can still
-- report its CURRENT wait without changing any state or retaining tombstones.
if not prior then return state(0) end
redis.call('PEXPIREAT',KEYS[1],ends)
if count<1 then return redis.error_reply('mail_limit_invalid_state') end
redis.call('HDEL',KEYS[1],field)
count=count-1
redis.call('HSET',KEYS[1],'count',count)
-- A failed delivery can return its slot, never the attempt's abuse cooldown.
-- Keeping count=0 also keeps this first-reservation-anchored window intact.
return state(1)
`;

function validatePolicy(policy: MailSendPolicy): void {
  if (!Number.isSafeInteger(policy.maximum) || policy.maximum < 1 || policy.maximum > 1000
    || !Number.isSafeInteger(policy.windowSeconds) || policy.windowSeconds < 1 || policy.windowSeconds > 2_147_483_647
    || policy.backoffs.length !== policy.maximum
    || policy.backoffs.some(value => !Number.isSafeInteger(value) || value < 0 || value > policy.windowSeconds)) {
    throw new TypeError('Invalid mail-send policy.');
  }
}

function response(value: unknown): Array<number | string> {
  if (!Array.isArray(value) || value.some(item => typeof item !== 'number' && typeof item !== 'string')) {
    throw new Error('mail_limit_invalid_response');
  }
  return value;
}

function wait(value: number | string | undefined): number {
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < 0) throw new Error('mail_limit_invalid_response');
  return value;
}

export async function reserveMailSend(key: string, policy: MailSendPolicy, client: RedisEval = redis): Promise<MailSendReservation> {
  validatePolicy(policy);
  const reservationId = crypto.randomUUID();
  const r = response(await client.eval(RESERVE, 1, key, crypto.randomUUID(), reservationId,
    policy.windowSeconds * 1000, policy.maximum, ...policy.backoffs.map(value => value * 1000)));
  const retry = wait(r[1]), remaining = wait(r[3]);
  if ((r[2] !== 0 && r[2] !== 1) || remaining > policy.maximum) throw new Error('mail_limit_invalid_response');
  if (r[0] === 0) return { ok: false, retryAfter: Math.max(1, retry), canRetry: r[2] === 1, remaining };
  if (r[0] !== 1 || typeof r[4] !== 'string' || !UUID.test(r[4])) throw new Error('mail_limit_invalid_response');
  return { ok: true, receipt: Object.freeze({ windowId: r[4], reservationId }), nextBackoff: retry, canRetry: r[2] === 1, remaining };
}

// Live outstanding commands can be retried by Redis transport without charging
// twice. Refunded receipts are removed to keep metadata bounded by the cap;
// arbitrary raw-command replay after refund/expiry is not an operation API.

export async function releaseMailSend(key: string, receipt: MailSendReceipt | null | undefined,
  client: RedisEval = redis): Promise<MailSendRelease> {
  // A legacy/unknown operation has no provable ownership: retain its quota.
  if (!receipt || !UUID.test(receipt.windowId) || !UUID.test(receipt.reservationId)) return NO_RELEASE;
  const r = response(await client.eval(RELEASE, 1, key, receipt.windowId, receipt.reservationId));
  if (r[0] === 0 && r.length === 1) return NO_RELEASE;
  if ((r[0] !== 0 && r[0] !== 1) || (r[2] !== 0 && r[2] !== 1)) throw new Error('mail_limit_invalid_response');
  return { released: r[0] === 1, retryAfter: wait(r[1]), canRetry: r[2] === 1, remaining: wait(r[3]) };
}
