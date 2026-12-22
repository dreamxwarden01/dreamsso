import 'reflect-metadata';
import { createHash, createHmac, generateKeyPairSync, hkdfSync, randomBytes, randomUUID, webcrypto } from 'node:crypto';
import * as x509 from '@peculiar/x509';
import { calculateJwkThumbprint, exportJWK, exportPKCS8, generateKeyPair } from 'jose';
import { generateSecret } from 'otplib';
import type pg from 'pg';
import { uuidv7 } from 'uuidv7';

const digest = (data: string) => createHash('sha256').update(data).digest();

async function clientSettings(seal: (text: string) => Buffer) {
  x509.cryptoProvider.set(webcrypto as unknown as Crypto);
  const algorithm = { name: 'ECDSA', namedCurve: 'P-384', hash: 'SHA-384' };
  const keys = await webcrypto.subtle.generateKey(algorithm, true, ['sign', 'verify']) as CryptoKeyPair;
  const cert = await x509.X509CertificateGenerator.createSelfSigned({
    name: 'CN=synthetic.invalid', serialNumber: '01', keys, signingAlgorithm: algorithm,
    notBefore: new Date(Date.now() - 86_400_000), notAfter: new Date(Date.now() + 86_400_000),
  });
  const pending = generateKeyPairSync('ec', { namedCurve: 'secp384r1' }).privateKey;
  const encoded = (text: string) => 'enc:v1:' + seal(text).toString('base64');
  return {
    cf_api_token: encoded('synthetic-never-print-13579'),
    turnstile_secret_key: encoded(randomBytes(32).toString('hex')),
    mtls_private_key: encoded(await exportPKCS8(keys.privateKey)),
    mtls_pending_key: encoded(pending.export({ format: 'pem', type: 'pkcs8' }).toString()),
    mtls_cert: cert.toString('pem'),
    mtls_pending_cn: 'pending.synthetic.invalid',
    mtls_enforce: 'true',
  };
}

/** Only for the disposable, network-isolated rehearsal database. No app pool,
 * live config, external clients or actual message senders are initialized. */
export async function seedKekDatabase(db: pg.Client, key: Buffer): Promise<void> {
  if (process.env.DOTENV_CONFIG_PATH !== '/dev/null' || process.env.KEY_ENCRYPTION_KEY || process.env.DATABASE_URL
    || key.length !== 32 || !key.some(Boolean)) throw new Error('invalid_rehearsal_environment');
  const target = await db.query('SELECT pg_catalog.current_database() AS name');
  if (target.rows[0]?.name !== 'sso_kek_inventory') throw new Error('invalid_rehearsal_database');
  const { config } = await import('../../src/config.js');
  if (config.keyEncryptionKey || config.databaseUrl) throw new Error('invalid_rehearsal_config');
  const { sealSecret } = await import('../../src/secretbox.js');
  config.keyEncryptionKey = key.toString('hex');
  try {
    await db.query('BEGIN');
    await db.query('SET LOCAL search_path = pg_catalog, public');
    const check = await db.query(`SELECT NOT EXISTS (
        SELECT 1 FROM public.identities UNION ALL SELECT 1 FROM public.signing_keys
        UNION ALL SELECT 1 FROM public.settings UNION ALL SELECT 1 FROM public.invitation_codes
        UNION ALL SELECT 1 FROM public.registration_completions) AS empty`);
    if (check.rows[0]?.empty !== true) throw new Error('fixture_not_empty');

    // A queued item is compared across restore. No application workers run.
    await db.query(`INSERT INTO public.oauth_clients(client_id,name,redirect_uris,events_uri,disabled_at)
      SELECT id, id, ARRAY['https://' || id || '.synthetic.invalid/callback'],
             'https://' || id || '.synthetic.invalid/events',
             CASE WHEN id='suspended' THEN now() END
        FROM unnest(ARRAY['account','waiting','suspended','active']) AS id`);
    await db.query("INSERT INTO public.event_destinations(client_id) VALUES('waiting')");
    await db.query(`INSERT INTO public.event_outbox(kind,target_client_id,payload,status,attempts)
      VALUES('backchannel_logout','waiting','{}','pending',2)`);
    for (const status of ['current', 'retired']) {
      const { publicKey, privateKey } = await generateKeyPair('EdDSA', { crv: 'Ed25519', extractable: true });
      const jwk = await exportJWK(publicKey);
      const kid = await calculateJwkThumbprint(jwk);
      await db.query(`INSERT INTO public.signing_keys(kid, alg, public_jwk, private_key_enc, status, activated_at, retired_at)
        VALUES ($1,'EdDSA',$2,$3,$4,now(),CASE WHEN $4 = 'retired' THEN now() END)`,
        [kid, { ...jwk, kid, alg: 'EdDSA', use: 'sig' }, sealSecret(await exportPKCS8(privateKey)), status]);
    }

    const users = [uuidv7(), uuidv7()];
    await db.query(`INSERT INTO public.identities(sub, username, display_name, email)
      VALUES ($1, 'alpha', 'Alpha', 'alpha@synthetic.invalid'), ($2, 'beta', 'Beta', 'beta@synthetic.invalid')`, users);
    await db.query(`INSERT INTO public.totp_credentials(user_sub, secret_enc, confirmed_at)
      VALUES ($1,$2,now()), ($3,$4,NULL)`, [users[0], sealSecret(generateSecret()), users[1], sealSecret(generateSecret())]);
    await db.query(`INSERT INTO public.email_otps(user_sub, code_enc, attempts) VALUES ($1,$2,1)`,
      [users[0], sealSecret('123456')]);
    const change = () => 'ec1.' + randomBytes(32).toString('base64url');
    const token = change();
    await db.query(`INSERT INTO public.email_change_operations
      (user_sub, request_id, revision, kind, new_email, token_hash, token_enc, expires_at, completed_at)
      VALUES ($1,gen_random_uuid(),1,'change','new@synthetic.invalid',$2,$3,now()+interval '30 minutes',NULL),
             ($4,gen_random_uuid(),1,'confirm','beta@synthetic.invalid',$5,NULL,now()+interval '30 minutes',clock_timestamp())`,
      [users[0], digest(token), sealSecret(token), users[1], digest(change())]);

    await db.query("INSERT INTO public.org_roles(slug,label) VALUES ('fixture','Fixture')");
    for (const state of ['queued', 'sent']) {
      const email = state + '@synthetic.invalid', id = randomUUID();
      const proof = randomBytes(48).toString('hex');
      await db.query(`INSERT INTO public.invitation_codes
        (id,code,created_by,created_by_label,invited_role_slug,expires_at,delivery,bound_email,bound_at,binding_source,mail_state)
        VALUES ($1,$2,$3,'Alpha','fixture',now()+interval '1 day','email',$4,now(),'creation',$5)`,
        [id, randomBytes(6).toString('hex').toUpperCase(), users[0], email, state]);
      await db.query(`INSERT INTO public.invitation_mail_jobs
        (invitation_id,request_id,actor_key,email,proof_hash,payload_enc,expires_at,state,finished_at)
        VALUES ($1,gen_random_uuid(),'fixture',$2,$3,$4,now()+interval '30 minutes',$5,CASE WHEN $5 = 'sent' THEN now() END)`,
        [id, email, digest(proof), state === 'queued' ? sealSecret(proof) : null, state]);
    }
    for (const [name, value] of Object.entries(await clientSettings(sealSecret))) {
      await db.query('INSERT INTO public.settings(key, value) VALUES ($1,$2)', [name, value]);
    }
    const receiptKey = Buffer.from(hkdfSync('sha256', key, Buffer.alloc(0), 'dreamsso:registration-receipt:v1', 32));
    try {
      const request = JSON.stringify(['alpha@synthetic.invalid', 'alpha', 'Alpha', randomBytes(32).toString('hex')]);
      const hash = createHmac('sha256', receiptKey).update(request).digest();
      await db.query(`INSERT INTO public.registration_completions(proof_hash,user_sub,request_hash,completed_at,retry_until)
        VALUES ($1,$2,$3,now()-interval '20 minutes',now()-interval '10 minutes')`, [randomBytes(32), users[0], hash]);
    } finally { receiptKey.fill(0); }
    await db.query('COMMIT');
  } catch {
    await db.query('ROLLBACK').catch(() => {});
    throw new Error('fixture_seed_failed');
  } finally { config.keyEncryptionKey = ''; }
}
