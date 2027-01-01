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

test('both pre-upgrade and new passkeys share current account details and retain independent device labels', async () => {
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
    const emailOnly=randomUUID();
    const signup={username:null, email:'signup@example.test',email_verified:true,display_name:'New member'};
    await pool.query('INSERT INTO identities(sub,display_name,email,email_verified) VALUES($1,$2,$3,true)',[emailOnly,signup.display_name,signup.email]);
    const options=await w.startRegistration(emailOnly,passkeyProfile(signup)!);
    assert.ok('challenge' in options);
    const user=base64(Buffer.from(emailOnly));
    assert.deepEqual(options.user,{id:user,name:signup.email,displayName:signup.display_name});
    assert.equal(await w.currentPasskeyDetails(emailOnly),null);
    assert.equal((await w.finishRegistration(emailOnly,authenticator().enroll(options.challenge),'First')).ok,true);
    assert.deepEqual(await w.currentPasskeyDetails(emailOnly),{rpId,userId:user,name:signup.email,displayName:signup.display_name});
    await pool.query('UPDATE identities SET email_verified=false WHERE sub=$1',[emailOnly]);
    assert.equal(await w.currentPasskeyDetails(emailOnly),null);

    const id = { username: 'member', email: 'member@example.test', email_verified: true, display_name: 'Member' };
    await pool.query('INSERT INTO identities(sub,username,email,email_verified,display_name) VALUES($1,$2,$3,true,$4)', [sub,id.username,id.email,id.display_name]);
    assert.equal(await w.currentPasskeyDetails(sub),null);

    // An older issuer used the raw Redis challenge and the subject's UTF-8 handle.
    const key = 'acct:webauthn:reg:' + sub;
    const prior = base64(randomBytes(32));
    await redis.set(key, prior, 'EX', 30);
    const old = await w.finishRegistration(sub,auth.enroll(prior),'Earlier key');
    assert.equal(old.ok, true);
    assert.equal(await redis.get(key),null);
    const expected = { rpId, userId, name: id.email, displayName: id.display_name };
    assert.deepEqual(await w.currentPasskeyDetails(sub),expected);
    await pool.query('UPDATE identities SET email_verified=false WHERE sub=$1',[sub]);
    assert.deepEqual(await w.currentPasskeyDetails(sub),{...expected,name:id.username});
    await pool.query('UPDATE identities SET email_verified=true WHERE sub=$1',[sub]);

    const second = authenticator();
    const stale = await w.startRegistration(sub,passkeyProfile(id)!);
    const fresh = await w.startRegistration(sub,passkeyProfile(id)!);
    assert.ok('challenge' in stale && 'challenge' in fresh);
    assert.deepEqual(fresh.user, { id: userId, name: id.email, displayName: id.display_name });
    assert.equal(fresh.excludeCredentials?.length, 1);
    assert.equal(await redis.get(key),fresh.challenge);
    const seconds = await redis.ttl(key);
    assert.ok(seconds>0 && seconds<=300);
    assert.equal((await w.finishRegistration(sub,second.enroll(stale.challenge),'Late key')).ok,false);
    assert.equal(await redis.get(key),fresh.challenge);
    const registration = second.enroll(fresh.challenge);
    const created = await w.finishRegistration(sub,registration,'New key');
    assert.equal(created.ok,true);
    assert.equal((await w.finishRegistration(sub,registration,'Replay')).ok,false);
    assert.deepEqual(await w.currentPasskeyDetails(sub), expected);
    await pool.query("UPDATE identities SET email='changed@example.test',display_name='Changed', username='chosen' WHERE sub=$1", [sub]);
    const changed={...expected, name:'changed@example.test', displayName:'Changed'};
    assert.deepEqual(await w.currentPasskeyDetails(sub),changed);
    const {rows} = await pool.query('SELECT label FROM webauthn_credentials WHERE user_sub=$1 ORDER BY label',[sub]);
    assert.deepEqual(rows,[{label:'Earlier key'},{label:'New key'}]);
    for (const tool of [auth,second]) {
      const login = await w.loginAuthOptions();
      assert.deepEqual(await w.verifyLoginAssertion(tool.login(login.challenge,userId),login.challenge), {ok:true,sub});
    }
    assert.equal(await w.removePasskey(sub,created.id!),true);
    assert.deepEqual(await w.currentPasskeyDetails(sub),changed);
    await pool.query('UPDATE identities SET email=NULL,email_verified=false WHERE sub=$1',[sub]);
    assert.deepEqual(await w.currentPasskeyDetails(sub),{...changed,name:'chosen'});
    assert.equal(await w.removePasskey(sub,old.id!),true);
    assert.equal(await w.currentPasskeyDetails(sub),null);
    const alt = await w.startRegistration(sub,passkeyProfile({...id,email:null,username:'chosen'})!);
    assert.ok('challenge' in alt);
    assert.equal(alt.user.name,'chosen');
    const fallback = await w.finishRegistration(sub,authenticator().enroll(alt.challenge),'Third key');
    assert.equal(fallback.ok,true);
    assert.equal((await w.listPasskeys(sub))[0].label,'Third key');
    assert.equal((await w.currentPasskeyDetails(sub))?.name,'chosen');
    await pool.query("UPDATE identities SET status='disabled' WHERE sub=$1",[sub]);
    assert.equal(await w.currentPasskeyDetails(sub),null);
    await pool.query("UPDATE identities SET status='active',deleted_at=now() WHERE sub=$1",[sub]);
    assert.equal(await w.currentPasskeyDetails(sub),null);
  } finally {
    await redis.quit(); await pool.end();
    await admin.query(`DROP SCHEMA ${schema} CASCADE`); await admin.end();
  }
});
