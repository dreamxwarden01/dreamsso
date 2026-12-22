import { createCipheriv, createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import type pg from 'pg';
import { countRewrappable, sealedSettings, settingCiphertext, withKekPlaintext } from './kekDatabase.js';

// The write surface is narrower than an inventory. Reject schema drift,
// user triggers and rewrite rules rather than attempting a best-effort rewrite.
const tables = [
  { name: 'signing_keys', pk: ['kid'], field: 'private_key_enc',
    columns: 'kid:text alg:text public_jwk:jsonb private_key_enc:bytea status:text created_at:timestamptz activated_at:timestamptz retired_at:timestamptz rotation_id:uuid published_at:timestamptz activate_after:timestamptz' },
  { name: 'totp_credentials', pk: ['id'], field: 'secret_enc',
    columns: 'id:uuid user_sub:uuid secret_enc:bytea label:text confirmed_at:timestamptz created_at:timestamptz last_used_at:timestamptz' },
  { name: 'email_otps', pk: ['user_sub','purpose'], field: 'code_enc',
    columns: 'user_sub:uuid purpose:text login_generation:int8 code_enc:bytea generated_at:timestamptz sent_at:timestamptz attempts:int4' },
  { name: 'email_change_operations', pk: ['user_sub'], field: 'token_enc',
    columns: 'user_sub:uuid request_id:uuid revision:int8 kind:text new_email:citext token_hash:bytea token_enc:bytea created_at:timestamptz expires_at:timestamptz last_sent_at:timestamptz completed_at:timestamptz' },
  { name: 'invitation_mail_jobs', pk: ['id'], field: 'payload_enc',
    columns: 'id:uuid invitation_id:uuid request_id:uuid actor_key:text email:citext proof_hash:bytea payload_enc:bytea expires_at:timestamptz created_at:timestamptz state:text lease_id:uuid lease_until:timestamptz finished_at:timestamptz error_code:text' },
  { name: 'settings', pk: ['key'], field: 'value', columns: 'key:text value:text updated_at:timestamptz' },
  // The keyed digest is irreversible. Only expired, well-formed receipts
  // are admissible, and their contents remain part of the comparison.
  { name: 'registration_completions', pk: ['proof_hash'], field: null,
    columns: 'proof_hash:bytea user_sub:uuid request_hash:bytea completed_at:timestamptz retry_until:timestamptz' },
] as const;
type Table = typeof tables[number];

function check(condition: unknown): asserts condition {
  if (!condition) throw Error('kek_database_invalid');
}

async function lock(db: pg.PoolClient) {
  // Lock before the first snapshot. The caller already holds the deployment
  // maintenance gate and has drained writers before opening the transaction.
  await db.query('LOCK TABLE ' + tables.map(t => 'public.' + t.name).join(', ') + ' IN EXCLUSIVE MODE');
  const { rows: [tx] } = await db.query(`
    SELECT pg_catalog.current_setting('transaction_read_only') = 'off'
       AND pg_catalog.current_setting('transaction_isolation') = 'serializable' AS safe`);
  check(tx?.safe === true);
  // Stable formatting for JSON projections, including bytea and timestamptz.
  await db.query("SET LOCAL TIME ZONE 'UTC'");
  await db.query("SET LOCAL DateStyle = 'ISO, YMD'");
  await db.query("SET LOCAL bytea_output = 'hex'");
  const { rows } = await db.query(`
    SELECT c.relname AS relation,
      ARRAY(SELECT CASE WHEN a.attgenerated = '' AND a.attidentity = ''
                         THEN a.attname::text || ':' || t.typname::text END
        FROM pg_catalog.pg_attribute a JOIN pg_catalog.pg_type t ON t.oid = a.atttypid
        WHERE a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped) AS columns,
      ARRAY(SELECT a.attname::text FROM pg_catalog.unnest(p.conkey) WITH ORDINALITY AS k(attnum, ord)
        JOIN pg_catalog.pg_attribute a ON a.attrelid = c.oid AND a.attnum = k.attnum ORDER BY k.ord) AS pk
    FROM pg_catalog.pg_class c JOIN pg_catalog.pg_constraint p ON p.conrelid = c.oid AND p.contype = 'p'
    WHERE c.relnamespace = 'public'::regnamespace AND c.relname = ANY($1::text[])
      AND c.relkind = 'r' AND NOT c.relrowsecurity AND NOT c.relispartition AND NOT c.relhassubclass
      AND NOT c.relhasrules AND NOT EXISTS
        (SELECT FROM pg_catalog.pg_trigger t WHERE t.tgrelid = c.oid AND NOT t.tgisinternal)`,
    [tables.map(t => t.name)]);
  check(rows.length === tables.length);
  for (const t of tables) {
    const row = rows.find(r => r.relation === t.name);
    check(row && JSON.stringify(row.pk) === JSON.stringify(t.pk)
      && JSON.stringify(row.columns.sort()) === JSON.stringify(t.columns.split(' ').sort()));
  }
}

type Keys = { from: Buffer; to: Buffer };

function reseal(old: Buffer | string, {from, to}: Keys): Buffer | string {
  const wrapped = typeof old === 'string';
  let result: Buffer | undefined;
  withKekPlaintext(from, wrapped ? settingCiphertext(old) : old, data => {
    // Match the existing IV || tag || ciphertext layout without importing
    // the service configuration or ever sending cleartext to PostgreSQL.
    const iv = randomBytes(12);
    const cipher = createCipheriv('aes-256-gcm', to, iv);
    const body = Buffer.concat([cipher.update(data), cipher.final()]);
    result = Buffer.concat([iv, cipher.getAuthTag(), body]);
    withKekPlaintext(to, result, recovered => check(timingSafeEqual(data, recovered)));
  });
  check(result);
  return wrapped ? 'enc:v1:' + result.toString('base64') : result;
}

// Every identifier is a compile-time table descriptor. Values, including
// both ciphertexts and every component of the primary key, stay parameters.
async function replace(db: pg.PoolClient, t: Table, row: pg.QueryResultRow, keys: Keys) {
  check(t.field && (t.name === 'settings' ? typeof row.sealed === 'string' : Buffer.isBuffer(row.sealed)));
  const next = reseal(row.sealed, keys);
  const condition = t.pk.map((name, i) => name + ' = $' + (i + 3)).join(' AND ');
  const reply = await db.query(`UPDATE public.${t.name} SET ${t.field} = $1
    WHERE ${t.field} = $2 AND ${condition} RETURNING ${t.field} AS sealed`,
    [next, row.sealed, ...t.pk.map(name => row[name])]);
  const stored = reply.rows[0]?.sealed;
  check(reply.rowCount === 1 && (typeof next === 'string' ? next === stored
    : Buffer.isBuffer(stored) && next.equals(stored)));
  return next;
}

// Compute the exact expected ciphertext image while writing. A second
// independent scan after all updates verifies every row (including nulls,
// plain settings, timestamps and receipts), in stable primary key order.
async function image(db: pg.PoolClient, keys?: Keys) {
  const hash = createHash('sha256').update('sso-kek-database-v1\n');
  let changed = 0;
  for (const t of tables) {
    const fields = t.field
      ? `(pg_catalog.to_jsonb(r) - '${t.field}')::text AS other, r.${t.field} AS sealed`
      : 'pg_catalog.to_jsonb(r)::text AS other, NULL AS sealed';
    const order = t.pk.map(name => ['key','kid','purpose'].includes(name) ? name + ' COLLATE "C"' : name);
    await db.query(`DECLARE kek_image NO SCROLL CURSOR FOR
      SELECT ${t.pk.join(', ')}, ${fields} FROM public.${t.name} r ORDER BY ${order.join(', ')}`);
    for (;;) {
      const {rows} = await db.query('FETCH FORWARD 64 FROM kek_image');
      for (const row of rows) {
        let sealed = row.sealed;
        if (keys && t.field && sealed !== null && (t.name !== 'settings' || sealedSettings.includes(row.key))) {
          sealed = await replace(db,t,row,keys);
          changed++;
        }
        check(typeof row.other === 'string' && (sealed === null || Buffer.isBuffer(sealed) || typeof sealed === 'string'));
        hash.update(JSON.stringify([t.name, row.other, Buffer.isBuffer(sealed) ? sealed.toString('base64') : sealed]) + '\n');
      }
      if (rows.length < 64) break;
    }
    await db.query('CLOSE kek_image');
  }
  return { digest: hash.digest('hex'), changed };
}

export async function lockedDatabaseDigest(db: pg.PoolClient): Promise<string> {
  try {
    await lock(db);
    return (await image(db)).digest;
  } catch { throw Error('kek_database_snapshot_failed'); }
}

export async function assertKekDatabase(db: pg.PoolClient, key: Buffer): Promise<void> {
  try {
    await lock(db);
    await countRewrappable(db, key);
  } catch { throw Error('kek_database_blocked'); }
}

/** The caller owns the SERIALIZABLE READ WRITE transaction, its epoch marker,
 * COMMIT and recovery. Always abort the outer transaction on failure. */
export async function rewrapDatabase(db: pg.PoolClient, from: Buffer, to: Buffer): Promise<number> {
  let pending = false;
  try {
    for (const key of [from,to]) check(Buffer.isBuffer(key) && key.length === 32 && key.some(b => b !== 0));
    check(!timingSafeEqual(from,to));
    await lock(db);
    const count = await countRewrappable(db,from);
    await db.query('SAVEPOINT kek_rewrap_data');
    pending = true;
    const expected = await image(db,{from,to});
    check(expected.changed === count);
    check(await countRewrappable(db,to) === count);
    check((await image(db)).digest === expected.digest);
    await db.query('RELEASE SAVEPOINT kek_rewrap_data');
    return count;
  } catch {
    if (pending) await db.query('ROLLBACK TO SAVEPOINT kek_rewrap_data').catch(() => {});
    throw Error('kek_database_rewrap_failed');
  }
}
