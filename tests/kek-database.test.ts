import 'reflect-metadata';
import assert from 'node:assert/strict';
import { createCipheriv, createHash, generateKeyPairSync, randomBytes, webcrypto } from 'node:crypto';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import * as x509 from '@peculiar/x509';
import type pg from 'pg';
import { inspectKekDatabase } from '../src/ops/kekDatabase.js';

// A synthetic read-only client. Build the relevant column metadata from the
// checked-in schema so newly introduced encrypted columns fail the happy path.
function fixture() {
  const schema = readFileSync(new URL('../db/schema.sql', import.meta.url), 'utf8');
  const catalog = [...schema.matchAll(/CREATE TABLE (?:IF NOT EXISTS )?(\w+) \(([^]*?)\n\);/g)].flatMap(([, relation, body]) =>
    [...body.matchAll(/^\s*(\w+)\s+(text|bytea|jsonb|timestamptz)\b(.*)$/gm)].map(([, col, kind, rest]) => ({
      relation, col, kind, plain: true, required: /NOT NULL|PRIMARY KEY/.test(rest),
    })));
  const tables: Record<string, pg.QueryResultRow[]> = {
    signing_keys: [], totp_credentials: [], email_otps: [], email_change_operations: [], invitation_mail_jobs: [],
  };
  const settings: Record<string, string> = {};
  const state = { safe: true, unknown: '0', receipts: { total: '0', active: '0', invalid: '0' }, fail: false };
  let cursor: pg.QueryResultRow[] | undefined, offset = 0;
  const statements: string[] = [];
  async function query(text: string) {
    const sql = text.trim();
    statements.push(sql);
    if (sql.includes('transaction_read_only')) return { rows: [{ safe: state.safe }] };
    if (sql.includes('pg_catalog.pg_attribute')) return { rows: catalog };
    if (sql.startsWith('DECLARE ')) {
      const table = sql.match(/FROM public\.(\w+)$/)?.[1];
      if (!table || !tables[table] || cursor) throw Error('Unexpected table');
      cursor = tables[table];
      offset = 0;
      return { rows: [] };
    }
    if (sql === 'FETCH FORWARD 64 FROM kek_inventory' && cursor) {
      if (state.fail) throw Error('DO-NOT-LOG-IDENTIFIER');
      const rows = cursor.slice(offset, offset + 64);
      offset += rows.length;
      return { rows };
    }
    if (sql === 'CLOSE kek_inventory') { cursor = undefined; return { rows: [] }; }
    if (sql.startsWith('SELECT key, value FROM public.settings')) {
      return { rows: Object.entries(settings).map(([key, value]) => ({ key, value })) };
    }
    if (sql.includes('FROM public.settings')) return { rows: [{ n: state.unknown }] };
    if (sql.includes('FROM public.registration_completions')) return { rows: [state.receipts] };
    throw Error('Unexpected query');
  }
  return { catalog, tables, state, statements, settings, db: { query } as unknown as pg.PoolClient };
}

const key = randomBytes(32);
function seal(data: string | Buffer) {
  const iv = randomBytes(12), cipher = createCipheriv('aes-256-gcm', key, iv);
  const bytes = Buffer.concat([cipher.update(Buffer.from(data)), cipher.final()]);
  return Buffer.concat([iv, cipher.getAuthTag(), bytes]);
}
const setting = (value: string | Buffer) => 'enc:v1:' + seal(value).toString('base64');
const digest = (value: string) => createHash('sha256').update(value).digest();
function signing(status: string) {
  const pair = generateKeyPairSync('ed25519');
  const kid = 'synthetic-' + status;
  return {
    kid, alg: 'EdDSA', status, public_jwk: { ...pair.publicKey.export({ format: 'jwk' }), kid },
    private_key_enc: seal(pair.privateKey.export({ format: 'pem', type: 'pkcs8' })),
  };
}

test('read-only snapshot counts empty tables and refuses incomplete or unexpected schemas', async () => {
  const f = fixture();
  const empty = await inspectKekDatabase(f.db, key);
  assert.deepEqual(empty.blockers, []);
  assert.ok(Object.values(empty.counts).every(n => n === 0));
  assert.ok(f.statements.every(sql => /^(SELECT|DECLARE|FETCH|CLOSE) /.test(sql)));
  const extra = { relation: 'untracked', col: 'new_enc', kind: 'bytea', required: true, plain: true };
  f.catalog.push(extra);
  assert.deepEqual((await inspectKekDatabase(f.db, key)).blockers, ['db_schema_unknown']);
  f.catalog.pop();
  const field = f.catalog.find(row => row.col === 'code_enc')!;
  field.plain = false;
  assert.deepEqual((await inspectKekDatabase(f.db, key)).blockers, ['db_schema_unknown']);
  field.plain = true;
  field.kind = 'text';
  assert.deepEqual((await inspectKekDatabase(f.db, key)).blockers, ['db_schema_unknown']);
});

test('unsafe transactions, absent KEK and SQL failures do not expose errors or issue writes', async () => {
  const f = fixture();
  assert.deepEqual((await inspectKekDatabase(f.db, Buffer.alloc(32))).blockers, ['db_key_invalid']);
  assert.equal(f.statements.length, 0);
  f.state.safe = false;
  assert.deepEqual((await inspectKekDatabase(f.db, key)).blockers, ['db_read_only_required']);
  assert.equal(f.statements.length, 1);
  f.state.safe = true;
  f.state.fail = true;
  const failed = await inspectKekDatabase(f.db, key);
  assert.deepEqual(failed.blockers, ['db_inventory_incomplete']);
  assert.ok(!JSON.stringify(failed).includes('DO-NOT-LOG'));
});

test('the inventory validates all six secret classes, retired keys, null receipts and multiple batches', async () => {
  const { db, tables, settings, state, statements } = fixture();
  const token = 'ec1.' + randomBytes(32).toString('base64url'), proof = randomBytes(48).toString('hex');
  tables.signing_keys.push(signing('current'), signing('retired'));
  tables.totp_credentials.push({ pending: true, secret_enc: seal('JBSWY3DPEHPK3PXP') });
  tables.email_otps.push(...Array.from({ length: 129 }, () => ({ code_enc: seal('001234') })));
  tables.email_change_operations.push({ token_enc: seal(token), token_hash: digest(token), complete: false },
    { token_enc: null, complete: true });
  tables.invitation_mail_jobs.push({ state: 'queued', live: true, payload_enc: seal(proof), proof_hash: digest(proof) },
    { state: 'sent', payload_enc: null }, { state: 'queued', live: false, payload_enc: null });
  settings.cf_api_token = setting('DO-NOT-LOG');
  settings.turnstile_secret_key = setting('DO-NOT-LOG');
  const pending = generateKeyPairSync('ec', { namedCurve: 'secp384r1' }).privateKey;
  settings.mtls_pending_key = setting(pending.export({ type: 'pkcs8', format: 'pem' }));
  state.receipts.total = '2';
  const oldKey = Buffer.from(key);
  const { counts, blockers } = await inspectKekDatabase(db, key);
  assert.deepEqual(blockers, []);
  assert.equal(counts.signing_retired, 1);
  assert.equal(counts.totp_pending, 1);
  assert.equal(counts.email_otps, 129);
  assert.equal(counts.email_change_tokens, 1);
  assert.equal(counts.invitation_payloads, 1);
  assert.equal(counts.settings_mtls_pending_key, 1);
  assert.equal(counts.registration_retry_expired, 2);
  assert.equal(counts.ciphertexts, 137);
  assert.ok(oldKey.equals(key));
  for (const secret of [token, proof, 'DO-NOT-LOG']) {
    assert.ok(!JSON.stringify({ counts, blockers, statements }).includes(secret));
  }
  const wrong = await inspectKekDatabase(db, randomBytes(32));
  assert.equal(wrong.counts.invalid_ciphertexts, counts.ciphertexts);
});

test('bad pairings, non-canonical encoding and one late invalid ciphertext are never silently skipped', async () => {
  const { db, tables, state, settings } = fixture();
  const record = signing('retired');
  record.public_jwk.x = signing('current').public_jwk.x;
  tables.signing_keys.push(record);
  tables.email_otps.push(...Array.from({ length: 64 }, () => ({ code_enc: seal('001234') })), { code_enc: seal('not-an-otp') });
  tables.totp_credentials.push({ pending: false, secret_enc: Buffer.alloc(29) });
  tables.email_change_operations.push({ token_enc: seal('ec1.' + 'A'.repeat(43)), complete: false, token_hash: randomBytes(32) });
  tables.invitation_mail_jobs.push({ state: 'queued', payload_enc: seal('a'.repeat(96)), proof_hash: randomBytes(32) });
  settings.turnstile_secret_key = setting('valid') + ' ';
  settings.cf_api_token = 'enc:v2:unknown';
  state.unknown = '1';
  const result = await inspectKekDatabase(db, key);
  assert.equal(result.counts.invalid_ciphertexts, 7);
  assert.deepEqual(result.blockers, ['db_email_change_invalid', 'db_invitation_invalid', 'db_otp_invalid',
    'db_settings_invalid', 'db_settings_unknown', 'db_signing_invalid', 'db_totp_invalid']);
});

test('pending rotations, in-flight mail, retry receipts and unexpected receipt shape block a cutover', async () => {
  const { db, tables, state } = fixture();
  tables.signing_keys.push(signing('next'));
  tables.invitation_mail_jobs.push({ state: 'sending', payload_enc: null });
  state.receipts = { total: '5', active: '2', invalid: '1' };
  const { counts, blockers } = await inspectKekDatabase(db, key);
  assert.equal(counts.registration_retry_active, 2);
  assert.equal(counts.registration_retry_expired, 3);
  assert.equal(counts.registration_receipt_invalid, 1);
  assert.deepEqual(blockers, ['db_invitation_sending', 'db_registration_receipt_invalid',
    'db_registration_retry_active', 'db_signing_rotation_pending']);
});

test('active mTLS settings require the matching certificate and private key', async () => {
  const { db, settings } = fixture();
  x509.cryptoProvider.set(webcrypto as unknown as Crypto);
  const algorithm = { name: 'ECDSA', namedCurve: 'P-384', hash: 'SHA-384' };
  const keys = await webcrypto.subtle.generateKey(algorithm, true, ['sign', 'verify']) as CryptoKeyPair;
  const cert = await x509.X509CertificateGenerator.createSelfSigned({
    name: 'CN=Synthetic Client', keys, serialNumber: '01', signingAlgorithm: algorithm,
    notBefore: new Date(Date.now() - 86_400_000), notAfter: new Date(Date.now() + 86_400_000),
  });
  settings.mtls_cert = cert.toString('pem');
  settings.mtls_enforce = 'true';
  assert.deepEqual((await inspectKekDatabase(db, key)).blockers, ['db_mtls_invalid']);
  const pem = Buffer.from(await webcrypto.subtle.exportKey('pkcs8', keys.privateKey)).toString('base64');
  settings.mtls_private_key = setting('-----BEGIN PRIVATE KEY-----\n' + pem + '\n-----END PRIVATE KEY-----');
  assert.deepEqual((await inspectKekDatabase(db, key)).blockers, []);
  settings.mtls_private_key = setting(generateKeyPairSync('ec', { namedCurve: 'secp384r1' })
    .privateKey.export({ type: 'pkcs8', format: 'pem' }));
  assert.deepEqual((await inspectKekDatabase(db, key)).blockers, ['db_settings_invalid']);
});
