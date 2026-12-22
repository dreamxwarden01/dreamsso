import { isUtf8 } from 'node:buffer';
import { createDecipheriv, createHash, createPrivateKey, createPublicKey, X509Certificate } from 'node:crypto';
import type pg from 'pg';
import { publicSigningJwk } from '../publicJwkPolicy.js';

export const sealedSettings = Object.freeze(['cf_api_token', 'turnstile_secret_key', 'mtls_private_key', 'mtls_pending_key'] as const);
const secrets = sealedSettings;
const settings = [...secrets, 'mtls_cert', 'mtls_enforce'];
const schema: Record<string, Record<string, string>> = {
  signing_keys: { kid: 'text', alg: 'text', public_jwk: 'jsonb', status: 'text', private_key_enc: 'bytea' },
  totp_credentials: { secret_enc: 'bytea', confirmed_at: 'timestamptz?' },
  email_otps: { code_enc: 'bytea' },
  email_change_operations: { token_enc: 'bytea?', token_hash: 'bytea', completed_at: 'timestamptz?' },
  invitation_mail_jobs: { payload_enc: 'bytea?', proof_hash: 'bytea', state: 'text', expires_at: 'timestamptz' },
  settings: { key: 'text', value: 'text' },
  registration_completions: { request_hash: 'bytea', proof_hash: 'bytea', completed_at: 'timestamptz', retry_until: 'timestamptz' },
};

// Restrict the scan to ordinary tables in the expected schema. In particular,
// RLS, a view, or a new encrypted column must not silently shrink its scope.
async function knownSchema(db: pg.PoolClient): Promise<boolean> {
  const { rows } = await db.query(`
    SELECT c.relname AS relation, a.attname AS col, t.typname AS kind, a.attnotnull AS required,
           c.relkind = 'r' AND NOT c.relrowsecurity AND NOT c.relispartition AND NOT c.relhassubclass
             AND a.attgenerated = '' AND t.typnamespace = 'pg_catalog'::regnamespace AS plain
      FROM pg_catalog.pg_attribute a
      JOIN pg_catalog.pg_class c ON a.attrelid = c.oid
      JOIN pg_catalog.pg_type t ON t.oid = a.atttypid
     WHERE c.relnamespace = 'public'::regnamespace AND a.attnum > 0 AND NOT a.attisdropped
       AND c.relkind IN ('r','p','v','m','f')
       AND (c.relname = ANY($1::text[]) OR a.attname ~* '(_enc|_encrypted|ciphertext)$')`,
    [Object.keys(schema)]);
  const missing = new Set(Object.entries(schema).flatMap(([table, columns]) =>
    Object.keys(columns).map(column => table + '.' + column)));
  for (const row of rows) {
    const field = row.relation + '.' + row.col;
    if (!missing.delete(field)) {
      if (/(_enc|_encrypted|ciphertext)$/i.test(row.col)) return false;
      continue;
    }
    if (!row.plain || schema[row.relation][row.col] !== row.kind + (row.required ? '' : '?')) return false;
  }
  return missing.size === 0;
}

// All projections are fixed below. A non-holdable cursor requires an explicit
// transaction and keeps at most one small batch in application memory.
async function scan(db: pg.PoolClient, query: string, visit: (row: pg.QueryResultRow) => void) {
  await db.query('DECLARE kek_inventory NO SCROLL CURSOR FOR ' + query);
  for (;;) {
    const { rows } = await db.query('FETCH FORWARD 64 FROM kek_inventory');
    for (const row of rows) visit(row);
    if (rows.length < 64) break;
  }
  await db.query('CLOSE kek_inventory');
}

function check(condition: unknown): asserts condition {
  if (!condition) throw new Error('invalid_ciphertext');
}

export function withKekPlaintext(key: Buffer, sealed: Buffer, validate: (data: Buffer) => void): void {
  check(Buffer.isBuffer(sealed) && sealed.length > 28);
  const decipher = createDecipheriv('aes-256-gcm', key, sealed.subarray(0, 12));
  decipher.setAuthTag(sealed.subarray(12, 28));
  const data = decipher.update(sealed.subarray(28));
  try {
    check(decipher.final().length === 0 && isUtf8(data));
    validate(data);
  } finally {
    data.fill(0);
  }
}

export function settingCiphertext(value: string): Buffer {
  check(typeof value === 'string' && value.startsWith('enc:v1:'));
  const bytes = Buffer.from(value.slice(7), 'base64');
  check('enc:v1:' + bytes.toString('base64') === value);
  return bytes;
}

function privateKey(data: Buffer) {
  check(data.indexOf('-----BEGIN PRIVATE KEY-----') === 0);
  return createPrivateKey({ key: data, format: 'pem' });
}

function count(value: unknown): number {
  const result = Number(value);
  check(typeof value === 'string' && Number.isSafeInteger(result) && result >= 0);
  return result;
}

/**
 * Caller owns BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY and ROLLBACK.
 * No setup, signer selection, settings cache, service startup or pool creation.
 * Never expose per-record identifiers, underlying errors or secret material.
 */
export async function inspectKekDatabase(db: pg.PoolClient, key: Buffer) {
  return inspect(db, key, 'read');
}

/** The rewrapper performs the same strict inventory while holding all seven
 * table locks. Never broaden the separate read-only CLI's admission policy. */
export async function countRewrappable(db: pg.PoolClient, key: Buffer): Promise<number> {
  const report = await inspect(db, key, 'rewrap');
  if (report.blockers.length) throw Error('kek_database_blocked');
  return report.counts.ciphertexts;
}

async function inspect(db: pg.PoolClient, key: Buffer, mode: 'read' | 'rewrap'):
Promise<{ counts: Record<string, number>; blockers: string[] }> {
  const counts = {
    signing_keys: 0, signing_current: 0, signing_next: 0, signing_retired: 0,
    totp_credentials: 0, totp_pending: 0, email_otps: 0,
    email_change_operations: 0, email_change_tokens: 0,
    invitation_mail_jobs: 0, invitation_payloads: 0, invitation_sending: 0,
    settings_sealed: 0, settings_cf_api_token: 0, settings_turnstile_secret_key: 0,
    settings_mtls_private_key: 0, settings_mtls_pending_key: 0, settings_unknown: 0,
    registration_completions: 0, registration_retry_active: 0, registration_retry_expired: 0, registration_receipt_invalid: 0,
    ciphertexts: 0, invalid_ciphertexts: 0,
  };
  const blockers = new Set<string>();
  function inspect(reason: string, verify: () => void) {
    counts.ciphertexts++;
    try { verify(); } catch {
      counts.invalid_ciphertexts++;
      blockers.add(reason);
    }
  }
  if (!Buffer.isBuffer(key) || key.length !== 32 || !key.some(byte => byte !== 0)) {
    return { counts, blockers: ['db_key_invalid'] };
  }
  try {
    const { rows: [transaction] } = await db.query(mode === 'read' ? `
      SELECT pg_catalog.current_setting('transaction_read_only') = 'on'
         AND pg_catalog.current_setting('transaction_isolation') IN ('repeatable read','serializable') AS safe` : `
      SELECT pg_catalog.current_setting('transaction_read_only') = 'off'
         AND pg_catalog.current_setting('transaction_isolation') = 'serializable' AS safe`);
    if (transaction?.safe !== true) return { counts, blockers: ['db_read_only_required'] };
    if (!await knownSchema(db)) return { counts, blockers: ['db_schema_unknown'] };

    await scan(db, 'SELECT kid, alg, status, public_jwk, private_key_enc FROM public.signing_keys', row => {
      counts.signing_keys++;
      if (row.status === 'current') counts.signing_current++;
      else if (row.status === 'retired') counts.signing_retired++;
      else if (row.status === 'next') counts.signing_next++;
      else blockers.add('db_signing_state_invalid');
      inspect('db_signing_invalid', () => withKekPlaintext(key, row.private_key_enc, data => {
        const expected = publicSigningJwk(row.public_jwk);
        const signer = privateKey(data);
        check(row.alg === 'EdDSA' && row.kid === expected.kid && signer.asymmetricKeyType === 'ed25519'
          && createPublicKey(signer).export({ format: 'jwk' }).x === expected.x);
      }));
    });
    if (counts.signing_next) blockers.add('db_signing_rotation_pending');

    await scan(db, 'SELECT secret_enc, confirmed_at IS NULL AS pending FROM public.totp_credentials', row => {
      counts.totp_credentials++;
      if (row.pending) counts.totp_pending++;
      inspect('db_totp_invalid', () => withKekPlaintext(key, row.secret_enc, data =>
        check(data.every(b => (b >= 65 && b <= 90) || (b >= 50 && b <= 55)))));
    });
    await scan(db, 'SELECT code_enc FROM public.email_otps', row => {
      counts.email_otps++;
      inspect('db_otp_invalid', () => withKekPlaintext(key, row.code_enc, data =>
        check(data.length === 6 && data.every(b => b >= 48 && b <= 57))));
    });
    await scan(db, `SELECT token_enc, token_hash, completed_at IS NOT NULL AS complete
                      FROM public.email_change_operations`, row => {
      counts.email_change_operations++;
      if ((row.token_enc === null) !== row.complete) blockers.add('db_email_change_state_invalid');
      if (row.token_enc === null) return;
      counts.email_change_tokens++;
      inspect('db_email_change_invalid', () => withKekPlaintext(key, row.token_enc, data => {
        check(data.length === 47 && data.indexOf('ec1.') === 0 && data.subarray(4).every(b =>
          (b >= 65 && b <= 90) || (b >= 97 && b <= 122) || (b >= 48 && b <= 57) || b === 45 || b === 95));
        check(createHash('sha256').update(data).digest().equals(row.token_hash));
      }));
    });
    await scan(db, `SELECT state, payload_enc, proof_hash, expires_at > pg_catalog.clock_timestamp() AS live
                      FROM public.invitation_mail_jobs`, row => {
      counts.invitation_mail_jobs++;
      if (row.state === 'sending') counts.invitation_sending++;
      if (row.payload_enc === null) {
        if (row.live && row.state === 'queued') blockers.add('db_invitation_payload_missing');
        return;
      }
      counts.invitation_payloads++;
      inspect('db_invitation_invalid', () => withKekPlaintext(key, row.payload_enc, data => {
        check(data.length === 96 && data.every(b => (b >= 48 && b <= 57) || (b >= 97 && b <= 102)));
        check(createHash('sha256').update(data).digest().equals(row.proof_hash));
      }));
    });
    if (counts.invitation_sending) blockers.add('db_invitation_sending');

    const { rows } = await db.query('SELECT key, value FROM public.settings WHERE key = ANY($1::text[])', [settings]);
    const values = new Map<string, string>(rows.map(row => [row.key, row.value]));
    const cert = values.get('mtls_cert'), enforce = values.get('mtls_enforce');
    const active = values.has('mtls_private_key');
    if (rows.length !== values.size || (enforce !== undefined && !['true', 'false'].includes(enforce))
      || (enforce === 'true' && !active) || active !== values.has('mtls_cert')) blockers.add('db_mtls_invalid');
    for (const name of secrets) {
      if (!values.has(name)) continue;
      counts.settings_sealed++;
      counts[`settings_${name}`]++;
      inspect('db_settings_invalid', () => withKekPlaintext(key, settingCiphertext(values.get(name)!), data => {
        if (name === 'mtls_private_key') {
          check(cert);
          const leaf = new X509Certificate(cert);
          check(leaf.checkPrivateKey(privateKey(data)));
          const now = Date.now();
          if (enforce === 'true' && !(Date.parse(leaf.validFrom) <= now && now < Date.parse(leaf.validTo))) {
            blockers.add('db_mtls_invalid');
          }
        } else if (name === 'mtls_pending_key') {
          // Setup retains the pending private key and CN, but no CSR to compare.
          privateKey(data);
        }
      }));
    }
    const unknown = await db.query(`SELECT count(*)::text AS n FROM public.settings
      WHERE key <> ALL($1::text[]) AND ltrim(value) ILIKE 'enc:%'`, [secrets]);
    counts.settings_unknown = count(unknown.rows[0].n);
    if (counts.settings_unknown) blockers.add('db_settings_unknown');

    // Two clock_timestamp() calls create each ten-minute window. Allow one
    // second of scheduling skew. Only inspect shape and timing, never the HMAC.
    const receipts = await db.query(`SELECT count(*)::text AS total,
      (count(*) FILTER (WHERE retry_until > pg_catalog.statement_timestamp()))::text AS active,
      (count(*) FILTER (WHERE octet_length(request_hash) <> 32 OR octet_length(proof_hash) <> 32
        OR CASE WHEN NOT pg_catalog.isfinite(completed_at) OR NOT pg_catalog.isfinite(retry_until) THEN true
                ELSE completed_at > pg_catalog.statement_timestamp() OR retry_until <= completed_at
                  OR abs(extract(epoch FROM retry_until - completed_at) - 600) > 1 END))::text AS invalid
      FROM public.registration_completions`);
    counts.registration_completions = count(receipts.rows[0].total);
    counts.registration_retry_active = count(receipts.rows[0].active);
    counts.registration_retry_expired = counts.registration_completions - counts.registration_retry_active;
    counts.registration_receipt_invalid = count(receipts.rows[0].invalid);
    if (counts.registration_retry_active) blockers.add('db_registration_retry_active');
    if (counts.registration_receipt_invalid) blockers.add('db_registration_receipt_invalid');
  } catch {
    blockers.add('db_inventory_incomplete');
  }
  return { counts, blockers: [...blockers].sort() };
}
