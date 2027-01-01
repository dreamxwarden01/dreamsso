import assert from 'node:assert/strict';
import test from 'node:test';
import { createHash, generateKeyPairSync, randomBytes, randomUUID, sign } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import pg from 'pg';
import { isoCBOR } from '@simplewebauthn/server/helpers';
import { passkeyProfile } from '../src/passkeyProfile.js';

const rpId = 'accounts.example.test', origin = 'https://' + rpId;
const hash = (s: string | Buffer) => createHash('sha256').update(s).digest();
const base64 = (b: Uint8Array) => Buffer.from(b).toString('base64url');

// Disposable UV-capable software authenticator, using the same RP and user
// handle before and after a contact change. No real hardware or credentials.
function authenticator() {
  const pair = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const key = pair.publicKey.export({ format: 'jwk' });
  const cose = isoCBOR.encode(new Map<number, number | Uint8Array>([
    [1, 2], [3, -7], [-1, 1], [-2, Buffer.from(key.x!, 'base64url')], [-3, Buffer.from(key.y!, 'base64url')],
  ]));
  const id = randomBytes(32);
  const credential = { id: base64(id), rawId: base64(id), type: 'public-key' as const, clientExtensionResults: {} };
  const client = (type: string, challenge: string) => Buffer.from(JSON.stringify({ type, origin, challenge, crossOrigin: false }));
  return {
    enroll(challenge: string) {
      const authData = Buffer.concat([hash(rpId), Buffer.from([0x45, 0, 0, 0, 0]), Buffer.alloc(16), Buffer.from([0, id.length]), id, cose]);
      const obj = isoCBOR.encode(new Map([['fmt', 'none'], ['attStmt', new Map()], ['authData', authData]] as any));
      return { ...credential, response: { clientDataJSON: base64(client('webauthn.create', challenge)), attestationObject: base64(obj) } };
    },
    login(challenge: string, userHandle: string) {
      const data = client('webauthn.get', challenge);
      const auth = Buffer.concat([hash(rpId), Buffer.from([5, 0, 0, 0, 1])]);
      const signature = sign('sha256', Buffer.concat([auth, hash(data)]), pair.privateKey);
      return { ...credential, response: { userHandle, clientDataJSON: base64(data), authenticatorData: base64(auth), signature: base64(signature) } };
    },
  };
}

test('legacy-only, mixed and fresh labels are independent of the passkey login identity', async () => {
  const dbUrl = new URL(process.env.DREAMSSO_ROLE_SYNC_TEST_DATABASE_URL!);
  const cache = new URL(process.env.DREAMSSO_AUTH_TEST_REDIS_URL!);
  assert.equal(dbUrl.hostname, '127.0.0.1');
  assert.equal(dbUrl.pathname, '/dreamsso_role_sync_test');
  assert.equal(cache.hostname, '127.0.0.1');
  assert.equal(cache.pathname, '/15');
  const schema = 'passkey_labels_' + randomUUID().replaceAll('-', '');
  const admin = new pg.Pool({ connectionString: dbUrl.href });
  await admin.query('CREATE EXTENSION IF NOT EXISTS citext WITH SCHEMA public');
  await admin.query('CREATE EXTENSION IF NOT EXISTS pgcrypto WITH SCHEMA public');
  await admin.query(`CREATE SCHEMA ${schema}`);
  dbUrl.searchParams.set('options', `-c search_path=${schema},public`);
  Object.assign(process.env, { DATABASE_URL: dbUrl.href, REDIS_URL: cache.href, WEBAUTHN_RP_ID: rpId,
    WEBAUTHN_ORIGINS: origin, DOTENV_CONFIG_PATH: '/dev/null' });
  const { pool } = await import('../src/db.js');
  const { redis } = await import('../src/redis.js');
  const w = await import('../src/webauthn.js');
  try {
    await pool.query((await readFile(new URL('../db/schema.sql', import.meta.url),'utf8')).replace(/^CREATE EXTENSION[^\n]*$/gm, ''));
    const sub = randomUUID(), userId = base64(Buffer.from(sub)), auth = authenticator();
    const id = { username: null, email: 'member@example.test', email_verified: true, display_name: 'Member' };
    await pool.query('INSERT INTO identities(sub,username,email,email_verified,display_name) VALUES($1,NULL,$2,true,$3)', [sub,id.email,id.display_name]);
    const reg = await w.startRegistration(sub, passkeyProfile(id)!);
    assert.ok('challenge' in reg);
    assert.deepEqual(reg.user, { id: userId, name: id.email, displayName: id.display_name });
    assert.equal(await w.currentPasskeyDetails(sub), null);
    const key = 'acct:webauthn:reg:' + sub;
    await redis.set(key, reg.challenge, 'EX', 30); // old in-flight challenge
    const old = await w.finishRegistration(sub,auth.enroll(reg.challenge),'Earlier key');
    assert.equal(old.ok, true);
    assert.equal(await w.currentPasskeyDetails(sub), null);
    const second = authenticator();
    const fresh = await w.startRegistration(sub,passkeyProfile(id)!);
    assert.ok('challenge' in fresh);
    assert.equal(fresh.excludeCredentials?.length, 1);
    assert.ok(!(await redis.get(key))!.includes(id.email));
    const registration = second.enroll(fresh.challenge);
    const created = await w.finishRegistration(sub,registration,'New key');
    assert.equal(created.ok,true);
    assert.equal((await w.finishRegistration(sub,registration,'Replay')).ok,false);
    const expected = { rpId, userId, name: id.email, displayName: id.display_name };
    assert.deepEqual(await w.currentPasskeyDetails(sub), expected);
    await pool.query("UPDATE identities SET email='changed@example.test',display_name='Changed', username='chosen' WHERE sub=$1", [sub]);
    assert.deepEqual(await w.currentPasskeyDetails(sub),{...expected, name:'changed@example.test', displayName:'Changed'});
    const {rows} = await pool.query('SELECT label,label_source FROM webauthn_credentials WHERE user_sub=$1 ORDER BY label',[sub]);
    assert.deepEqual(rows,[{label:'Earlier key',label_source:'legacy'},{label:'New key',label_source:'email'}]);
    for (const tool of [auth,second]) {
      const login = await w.loginAuthOptions();
      assert.deepEqual(await w.verifyLoginAssertion(tool.login(login.challenge,userId),login.challenge), {ok:true,sub});
    }
    await w.removePasskey(sub,created.id!);
    assert.equal(await w.currentPasskeyDetails(sub),null);
    await pool.query('UPDATE identities SET email=NULL,email_verified=false WHERE sub=$1',[sub]);
    const alt = await w.startRegistration(sub,passkeyProfile({...id,email:null,username:'chosen'})!);
    assert.ok('challenge' in alt);
    assert.equal(alt.user.name,'chosen');
    const fallback = await w.finishRegistration(sub,authenticator().enroll(alt.challenge),'Third key');
    assert.equal(fallback.ok,true);
    assert.equal((await pool.query('SELECT label_source FROM webauthn_credentials WHERE id=$1',[fallback.id])).rows[0].label_source,'username');
    assert.equal((await w.currentPasskeyDetails(sub))?.name,'chosen');
    await pool.query("UPDATE identities SET status='disabled' WHERE sub=$1",[sub]);
    assert.equal(await w.currentPasskeyDetails(sub),null);
  } finally {
    await redis.quit(); await pool.end();
    await admin.query(`DROP SCHEMA ${schema} CASCADE`); await admin.end();
  }
});
