import type pg from 'pg';
import { pool } from '../db.js';

const MAX_GENERATION = 9_223_372_036_854_775_807n;
type Query = Pick<pg.PoolClient, 'query'>;

/** Positive PostgreSQL bigint, represented exactly across Redis/JSON boundaries. */
export function isLoginFlowGeneration(value: unknown): value is string {
  return typeof value === 'string' && /^[1-9][0-9]{0,18}$/.test(value)
    && BigInt(value) <= MAX_GENERATION;
}

export class LoginFlowInvalidatedError extends Error {
  constructor(readonly code: 'account_unavailable' | 'login_flow_expired') { super(code); }
}

/**
 * Allocate once when a login starts, before any credential verification. The
 * same marker follows the transaction/MFA/ticket unchanged. This global ordering
 * also fences anonymous passkey challenges whose account is not yet known.
 */
export async function startLoginFlow(db: Query = pool): Promise<string> {
  const { rows } = await db.query<{ generation: string }>(
    "SELECT nextval('sso_login_flow_seq')::text AS generation");
  const generation = rows[0]?.generation;
  if (!isLoginFlowGeneration(generation)) throw new Error('login_generation_unavailable');
  return generation;
}

/**
 * Advisory reads do not take locks. A caller-owned final transaction explicitly
 * requests the identity lock before session rows, so suspension either deletes
 * the session we commit first, or prevents our later INSERT.
 * Missing legacy markers fail closed; never replace them with a current marker.
 */
export async function assertLoginFlow(db: Query, subject: string, generation: unknown,
  { lock = false }: { lock?: boolean } = {}): Promise<void> {
  if (!isLoginFlowGeneration(generation)) throw new LoginFlowInvalidatedError('login_flow_expired');
  const { rows } = await db.query<{ status: string; deleted_at: unknown; login_generation: string }>(
    'SELECT status,deleted_at,login_generation::text FROM identities WHERE sub=$1' + (lock ? ' FOR SHARE' : ''), [subject]);
  const identity = rows[0];
  if (!identity || identity.deleted_at !== null || identity.status !== 'active') {
    throw new LoginFlowInvalidatedError('account_unavailable');
  }
  const cutoff = identity.login_generation;
  if (typeof cutoff !== 'string' || !/^(?:0|[1-9][0-9]{0,18})$/.test(cutoff)
    || BigInt(cutoff) > MAX_GENERATION) throw new Error('login_generation_unavailable');
  if (BigInt(generation) <= BigInt(cutoff)) throw new LoginFlowInvalidatedError('login_flow_expired');
}
