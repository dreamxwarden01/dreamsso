import assert from 'node:assert/strict';
import { createCipheriv, createDecipheriv, createHash, generateKeyPairSync, randomBytes, randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import type pg from 'pg';
import { inspectKekDatabase } from '../src/ops/kekDatabase.js';
import { assertKekDatabase, lockedDatabaseDigest, rewrapDatabase } from '../src/ops/kekRewrapDatabase.js';

const a = randomBytes(32), b = randomBytes(32);
const sha = (s: string) => createHash('sha256').update(s).digest();
function seal(value: string | Buffer, key = a) {
  const iv = randomBytes(12), codec = createCipheriv('aes-256-gcm', key, iv);
  const body = Buffer.concat([codec.update(value),codec.final()]);
  return Buffer.concat([iv,codec.getAuthTag(),body]);
}
function read(key: Buffer, bytes: Buffer) {
  const codec = createDecipheriv('aes-256-gcm',key,bytes.subarray(0,12));
  codec.setAuthTag(bytes.subarray(12,28));
  return Buffer.concat([codec.update(bytes.subarray(28)),codec.final()]).toString();
}
const primary: Record<string,string[]> = {
  signing_keys: ['kid'], totp_credentials: ['id'], email_otps: ['user_sub','purpose'],
  email_change_operations: ['user_sub'], invitation_mail_jobs: ['id'], settings: ['key'],
  registration_completions: ['proof_hash'],
};

type Row = pg.QueryResultRow;

// Shape the cursor data from the checked-in SQL, independent of the
// migration's column allowlist. Actual SQL is exercised by the Linux drill.
function fixture() {
  const schema = readFileSync(new URL('../db/schema.sql',import.meta.url),'utf8');
  const definitions = [...schema.matchAll(/CREATE TABLE (?:IF NOT EXISTS )?(\w+) \(([^]*?)\n\);/g)]
    .filter(([,name]) => Object.hasOwn(primary,name));
  const catalog = definitions.flatMap(([,relation,body]) => [...body.matchAll(
    /^\s*(\w+)\s+(text|citext|uuid|bytea|jsonb|timestamptz|bigint|int)\b(.*)$/gm
  )].map(([,col,kind,rest]) => ({relation,col,kind,plain:true,required:/NOT NULL|PRIMARY KEY/.test(rest)})));
  const columns = definitions.map(([,relation]) => ({
    relation,pk:primary[relation],columns:catalog.filter(c=>c.relation===relation)
      .map(c=>c.col+':'+(c.kind==='int'?'int4':c.kind==='bigint'?'int8':c.kind)),
  }));

  const pair = generateKeyPairSync('ed25519');
  const change = 'ec1.'+randomBytes(32).toString('base64url'), invitation = randomBytes(48).toString('hex');
  const tables: Record<string,Row[]> = {
    signing_keys:[{kid:'retired',status:'retired',alg:'EdDSA',
      public_jwk:{ ...pair.publicKey.export({format:'jwk'}),kid:'retired' },
      private_key_enc:seal(pair.privateKey.export({type:'pkcs8',format:'pem'}))}],
    totp_credentials:[{id:randomUUID(),secret_enc:seal('JBSWY3DPEHPK3PXP')}],
    email_otps:Array.from({length:65},(_,i) => ({user_sub:'same-id',purpose:'case'+i,code_enc:seal('123456'),attempts:2})),
    email_change_operations:[{user_sub:'next',token_enc:seal(change),token_hash:sha(change),complete:false},
      {user_sub:'done',token_enc:null,complete:true}],
    invitation_mail_jobs:[{id:randomUUID(),payload_enc:seal(invitation),proof_hash:sha(invitation),state:'queued'},
      {id:randomUUID(),payload_enc:null,state:'sent'}],
    settings:[{key:'cf_api_token', value:'enc:v1:'+seal('fixture-value').toString('base64'), updated_at:'fixed'},
      {key:'ordinary',value:'plain',updated_at:'fixed'}],
    registration_completions:[{proof_hash:randomBytes(32),request_hash:randomBytes(32)}],
  };
  let cursor: Row[]|undefined, undo: (()=>void)[] = [];
  const options = { safe:true, active:false, lockDenied:false, fault:'', updates:0 };
  const queries:string[] = [];
  async function query(raw:string, args:unknown[]=[]) {
    const sql = raw.trim();
    queries.push(sql);
    if (sql.startsWith('LOCK TABLE ')) {
      if (options.lockDenied) throw Error('synthetic_lock_details');
      return;
    }
    if (sql.includes('transaction_read_only'))
      return {rows:[{safe:options.safe && sql.includes("transaction_read_only') = 'off'")}]};
    if (sql.startsWith('SET LOCAL ')) return;
    if (sql.includes('pg_catalog.pg_constraint')) return {rows:columns};
    if (sql.includes('pg_catalog.pg_attribute')) return {rows:catalog};
    if (sql === 'SAVEPOINT kek_rewrap_data') { undo=[]; return; }
    if (sql === 'RELEASE SAVEPOINT kek_rewrap_data') { undo=[]; return; }
    if (sql === 'ROLLBACK TO SAVEPOINT kek_rewrap_data') {
      cursor = undefined;
      for (const restore of undo.reverse()) restore();
      return;
    }
    if (sql.startsWith('DECLARE ')) {
      const table = sql.match(/FROM public\.(\w+)/)![1];
      if (cursor || !tables[table]) throw Error('bad_cursor');
      const rows = tables[table];
      if (sql.startsWith('DECLARE kek_inventory')) cursor=rows.slice();
      else {
        const field = sql.match(/r\.(\w+) AS sealed/)?.[1];
        cursor = rows.map(original => {
          const copy = {...original};
          const sealed = field ? copy[field] : null;
          if (field) delete copy[field];
          return {...copy,sealed,other:JSON.stringify(copy)};
        });
      }
      return;
    }
    if (sql.startsWith('FETCH ') && cursor) return {rows:cursor.splice(0,64)};
    if (sql.startsWith('CLOSE ') && cursor) { cursor=undefined; return; }
    if (sql.startsWith('SELECT key, value FROM public.settings')) return {rows:tables.settings};
    if (sql.includes('FROM public.settings')) return {rows:[{n:'0'}]};
    if (sql.includes('FROM public.registration_completions'))
      return {rows:[{total:String(tables.registration_completions.length),active:options.active?'1':'0',invalid:'0'}]};
    const update = sql.match(/^UPDATE public\.(\w+) SET (\w+) = /);
    if (!update) throw Error('unexpected_statement');
    const [,table,field] = update, pk = primary[table];
    const row = tables[table].find(row=>pk.every((k,i) =>
      sql.includes(k+' = $'+(i+3)) && row[k]===args[i+2]));
    if (!row || args[1] !== row[field]) throw Error('missing_compare_and_swap');
    if (++options.updates===67 && options.fault==='conflict') return {rows:[],rowCount:0};
    const old = {...row};
    undo.push(()=>Object.assign(row,old));
    row[field]=args[0];
    if (options.fault==='changed' && table==='settings') row.updated_at='changed';
    if (options.fault==='database') throw Error('synthetic_server_details');
    return {rowCount:1,rows:[{sealed:options.fault==='returning'?args[1]:row[field]}]};
  }
  return {db:{query} as unknown as pg.PoolClient,options,queries,tables,columns};
}

test('forward and reverse resealing preserve all logical rows and post-release writes', async () => {
  const {db,tables,queries}=fixture();
  const original=await lockedDatabaseDigest(db);
  assert.match(original,/^[a-f0-9]{64}$/);
  await assertKekDatabase(db,a);
  assert.equal(await rewrapDatabase(db,a,b),70);
  assert.ok(original!==await lockedDatabaseDigest(db));
  await assert.rejects(assertKekDatabase(db,a),/kek_database_blocked/);
  await assertKekDatabase(db,b);
  assert.equal(tables.email_change_operations[1].token_enc,null);
  assert.equal(tables.invitation_mail_jobs[1].payload_enc,null);
  assert.equal(tables.settings[1].value,'plain');
  assert.ok(read(b,Buffer.from(tables.settings[0].value.slice(7),'base64'))==='fixture-value');
  tables.totp_credentials.push({id:randomUUID(),secret_enc:seal('MZXW6YTBOI',b)});
  tables.email_otps[0].attempts++;
  assert.equal(await rewrapDatabase(db,b,a),71);
  await assertKekDatabase(db,a);
  assert.ok(read(a,tables.totp_credentials[1].secret_enc)==='MZXW6YTBOI');
  assert.equal(tables.email_otps[0].attempts,3);
  assert.equal(tables.settings[0].updated_at,'fixed');
  assert.ok(queries[0].startsWith('LOCK TABLE ') && Object.keys(primary).every(n=>queries[0].includes('public.'+n)));
  assert.ok(!queries.some(q=>/^(BEGIN|COMMIT|UPDATE public\.registration_completions)/.test(q)));
  assert.ok(!queries.some(q=>q.includes('fixture-value')));
});

test('the maintenance path cannot relax the read-only inventory or act outside its transaction',async()=>{
  const f=fixture();
  assert.deepEqual((await inspectKekDatabase(f.db,a)).blockers,['db_read_only_required']);
  f.options.safe=false;
  await assert.rejects(rewrapDatabase(f.db,a,b),/kek_database_rewrap_failed/);
  await assert.rejects(lockedDatabaseDigest(f.db),/kek_database_snapshot_failed/);
  assert.equal(f.options.updates,0);
});

test('same, missing, incorrect or mixed keys, active receipts, changed schema and busy locks fail before mutation', async()=>{
  const f=fixture();
  for (const key of [a, Buffer.alloc(32),randomBytes(31)]) await assert.rejects(rewrapDatabase(f.db,a,key));
  await assert.rejects(rewrapDatabase(f.db,b,a));
  f.options.active=true;
  await assert.rejects(rewrapDatabase(f.db,a,b));
  f.options.active=false;
  f.options.lockDenied=true;
  await assert.rejects(rewrapDatabase(f.db,a,b),/^Error: kek_database_rewrap_failed$/);
  f.options.lockDenied=false;
  f.tables.email_otps[64].code_enc=seal('123456',b);
  await assert.rejects(rewrapDatabase(f.db,a,b));
  f.columns[0].columns.push('unexpected');
  await assert.rejects(lockedDatabaseDigest(f.db));
  assert.equal(f.options.updates,0);
});

test('late conflicts, altered metadata, failed return verification and SQL errors roll back the batch', async()=>{
  for (const fault of ['conflict','changed','returning','database']) {
    const f=fixture(), before=await lockedDatabaseDigest(f.db);
    f.options.fault=fault;
    await assert.rejects(rewrapDatabase(f.db,a,b),/^Error: kek_database_rewrap_failed$/);
    assert.ok(f.options.updates>0);
    assert.ok(f.queries.includes('ROLLBACK TO SAVEPOINT kek_rewrap_data'));
    assert.ok(read(a,f.tables.totp_credentials[0].secret_enc)==='JBSWY3DPEHPK3PXP');
    assert.ok(await lockedDatabaseDigest(f.db)===before);
  }
});

test('empty stores and receipt-only changes are represented in the ciphertext image',async()=>{
  const {db,tables}=fixture();
  const old=await lockedDatabaseDigest(db);
  tables.registration_completions[0].request_hash=randomBytes(32);
  assert.ok(await lockedDatabaseDigest(db)!==old);
  for (const table of Object.keys(tables)) tables[table]=[];
  const empty=await lockedDatabaseDigest(db);
  assert.equal(await rewrapDatabase(db,a,b),0);
  assert.ok(await lockedDatabaseDigest(db)===empty);
});
