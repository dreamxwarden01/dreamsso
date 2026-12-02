import { randomUUID } from 'node:crypto';
import { redis } from './redis.js';

// The two existing five-attempt proofs (login MFA and password reset) keep
// their own records and deadlines. This is their atomic state transition, not
// a new rate policy or a separately configurable quota.
export interface ProofAttemptOptions {
  key: string;
  location: 'mfa' | 'root';
  binding: { sub: string; loginFlowGeneration: string; csrf?: string };
  cleanup?: { challengeKey?: string; pointerKey?: string; pointerValue?: string };
}
export interface ProofAttemptClaim extends ProofAttemptOptions { id: string }
export type ProofAdmission<T> = { ok: true; claim: ProofAttemptClaim; record: T }
  | { ok: false; reason: 'missing' | 'exhausted' | 'pending' | 'completed' };
export type ProofFailure<T> = { state: 'retry' | 'pending'; remaining: number; record: T }
  | { state: 'exhausted' } | { state: 'ended' };

const COMMON = `
local max=5
local function cleanup()
  local removed=redis.call('DEL',KEYS[1])
  if KEYS[2]~='' then redis.call('DEL',KEYS[2]) end
  if KEYS[3]~='' and ARGV[6]~='' and redis.call('GET',KEYS[3])==ARGV[6] then redis.call('DEL',KEYS[3]) end
  return removed
end
local function load()
  if redis.call('PTTL',KEYS[1])<=0 then return nil,nil,'missing' end
  local raw=redis.call('GET',KEYS[1])
  if not raw then return nil,nil,'missing' end
  local ok,record=pcall(cjson.decode,raw)
  if not ok or type(record)~='table' or record.loginFlowGeneration~=ARGV[1]
    or (ARGV[3]~='' and record.csrf~=ARGV[3]) then return nil,nil,'missing' end
  if ARGV[4]=='mfa' and record.kmsi then return nil,nil,'completed' end
  local proof=ARGV[4]=='mfa' and record.mfa or record
  if type(proof)~='table' or proof.sub~=ARGV[2] then return nil,nil,'missing' end
  local attempts=proof.attempts
  if type(attempts)~='number' or attempts<0 or attempts~=math.floor(attempts) then return nil,nil,'missing' end
  local state=proof._attemptState
  if state==nil then state={pending={}};proof._attemptState=state end
  if type(state)~='table' or type(state.pending)~='table' then return nil,nil,'missing' end
  return record,proof,nil
end
local function save(record)
  redis.call('SET',KEYS[1],cjson.encode(record),'KEEPTTL','XX')
end
local function pendingCount(state)
  local n=0
  for _ in pairs(state.pending) do n=n+1 end
  return n
end
`;

const RESERVE = COMMON + `
local record,proof,reason=load()
if not record then return {0,reason} end
local state=proof._attemptState
if state.winner then return {0,'completed'} end
-- A client may resend the same Redis command after losing its reply. Reuse
-- the still-pending claim rather than charging a second comparison slot.
if state.pending[ARGV[5]] then return {1,cjson.encode(record)} end
if proof.attempts>=max then
  if pendingCount(state)>0 then return {0,'pending'} end
  cleanup();return {0,'exhausted'}
end
proof.attempts=proof.attempts+1
state.pending[ARGV[5]]=true
save(record)
return {1,cjson.encode(record)}
`;

const FAILURE = COMMON + `
local record,proof=load()
if not record then return {'ended'} end
local state=proof._attemptState
if state.winner or not state.pending[ARGV[5]] then return {'ended'} end
state.pending[ARGV[5]]=nil
local remaining=math.max(0,max-proof.attempts)
if remaining==0 and pendingCount(state)==0 then cleanup();return {'exhausted'} end
save(record)
return {remaining==0 and 'pending' or 'retry',remaining,cjson.encode(record)}
`;

const SUCCESS = COMMON + `
local record,proof,reason=load()
if not record then return {0,reason} end
local state=proof._attemptState
if state.winner then
  if state.winner==ARGV[5] then return {1,cjson.encode(record)} end
  return {0,'completed'}
end
if not state.pending[ARGV[5]] then return {0,'missing'} end
state.winner=ARGV[5]
state.pending={}
save(record)
return {1,cjson.encode(record)}
`;

const CONSUME = COMMON + `
local raw=redis.call('GET',KEYS[1])
if raw then
  local ok,record=pcall(cjson.decode,raw)
  if not ok or type(record)~='table' or record.loginFlowGeneration~=ARGV[1]
    or (ARGV[3]~='' and record.csrf~=ARGV[3]) then return 0 end
  local proof=ARGV[4]=='mfa' and record.mfa or record
  if type(proof)~='table' or proof.sub~=ARGV[2] then return 0 end
end
return cleanup()
`;

function snapshot(options: ProofAttemptOptions, id: string): ProofAttemptClaim {
  return { key: options.key, location: options.location, binding: { ...options.binding },
    cleanup: options.cleanup ? { ...options.cleanup } : undefined, id };
}
function args(options: ProofAttemptClaim) {
  const { key, location, binding, cleanup, id } = options;
  if (!key || !binding.sub || !binding.loginFlowGeneration || !['mfa', 'root'].includes(location)) throw new Error('invalid_proof_attempt_binding');
  return [key, cleanup?.challengeKey ?? '', cleanup?.pointerKey ?? '', binding.loginFlowGeneration,
    binding.sub, binding.csrf ?? '', location, id, cleanup?.pointerValue ?? ''];
}

export async function reserveProofAttempt<T>(options: ProofAttemptOptions): Promise<ProofAdmission<T>> {
  const claim = snapshot(options, randomUUID());
  const result = await redis.eval(RESERVE, 3, ...args(claim)) as [number, string];
  if (result[0] === 1) return { ok: true, claim, record: JSON.parse(result[1]) as T };
  if (!['missing', 'exhausted', 'pending', 'completed'].includes(result[1])) throw new Error('proof_attempt_state_unavailable');
  return { ok: false, reason: result[1] as 'missing' | 'exhausted' | 'pending' | 'completed' };
}

export async function failProofAttempt<T>(claim: ProofAttemptClaim): Promise<ProofFailure<T>> {
  const result = await redis.eval(FAILURE, 3, ...args(snapshot(claim, claim.id))) as [string, number?, string?];
  if (result[0] === 'retry' || result[0] === 'pending') {
    return { state: result[0], remaining: Number(result[1]), record: JSON.parse(result[2]!) as T };
  }
  if (result[0] !== 'exhausted' && result[0] !== 'ended') throw new Error('proof_attempt_state_unavailable');
  return { state: result[0] };
}

export async function claimProofAttemptSuccess<T>(claim: ProofAttemptClaim): Promise<{ ok: true; record: T } | { ok: false; reason: 'missing' | 'completed' }> {
  const result = await redis.eval(SUCCESS, 3, ...args(snapshot(claim, claim.id))) as [number, string?];
  if (result[0] === 1) return { ok: true, record: JSON.parse(result[1]!) as T };
  if (result[1] !== 'missing' && result[1] !== 'completed') throw new Error('proof_attempt_state_unavailable');
  return { ok: false, reason: result[1] };
}

/** Final cleanup preserves a newer reset token's owner pointer. Authentication
 * callers must claim success before their side effects, then consume this proof. */
export async function consumeProofRecord(options: ProofAttemptOptions): Promise<boolean> {
  return Number(await redis.eval(CONSUME, 3, ...args(snapshot(options, '')))) === 1;
}
