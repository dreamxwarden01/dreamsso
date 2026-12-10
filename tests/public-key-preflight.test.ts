import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import {mkdtemp,writeFile,rm,readFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {execFile} from 'node:child_process';
import {promisify} from 'node:util';
import {createRequire} from 'node:module';
import {auditPublicKeyBoundaries,CLIENT_PUBLIC_KEYS_QUERY,PUBLISHED_PUBLIC_KEYS_QUERY,type PreflightPool} from '../src/publicKeyPreflight.js';
import {auditLegacyPublishedSet,MAX_LEGACY_JWKS_BYTES} from '../src/publicKeyPreflightPolicy.js';
// Cross-project import is test-only: the SSO image never copies Account source.
import {publicSsoJwks,fetchSsoPublicJwks} from '../account/server/src/sso-public-jwks.js';

const key=(kid='current')=>({...crypto.generateKeyPairSync('ed25519').publicKey.export({format:'jwk'}),kid});
function fixture(options:{clients?:Record<string,unknown>[];signing?:Record<string,unknown>[];fail?:string;rollbackFail?:boolean;closeFail?:boolean;connectFail?:boolean}={}) {
  const calls:string[]=[],releases:boolean[]=[];let closed=0;
  const pool:PreflightPool={
    async connect(){
      if(options.connectFail)throw Error('synthetic-password-and-db-url');
      return{async query(sql:string){
        calls.push(sql);
        if(sql===options.fail||sql==='ROLLBACK'&&options.rollbackFail)throw Error('synthetic-password-and-db-url');
        if(sql===CLIENT_PUBLIC_KEYS_QUERY)return{rows:options.clients??[{client_id:'account',has_remote_jwks:false,jwks:{keys:[key()]}}]};
        if(sql===PUBLISHED_PUBLIC_KEYS_QUERY)return{rows:(options.signing??[{kid:'current',public_jwk:key()}]).map(row=>({alg:'EdDSA',...row}))};
        return{rows:[]};
      },release(destroy=false){releases.push(destroy);}};
    },
    async end(){closed++;if(options.closeFail)throw Error('synthetic-pool-private-error');},
  };
  return{pool,calls,releases,closed:()=>closed};
}

test('public-key preflight accepts existing legacy public keys and reports stored inline/snapshot coverage only',async()=>{
  const f=fixture({clients:[{client_id:'inline',has_remote_jwks:false,jwks:{keys:[key()]}},
    {client_id:'remote',has_remote_jwks:true,jwks:{keys:[key('old'),key('next')]}},
    {client_id:'remote-no-snapshot',has_remote_jwks:true,jwks:null}]});
  const result=await auditPublicKeyBoundaries(f.pool,'synthetic-preflight');
  assert.equal(result.status,'pass');assert.deepEqual(result.issues,[]);
  assert.equal(result.target_label,'synthetic-preflight');assert.equal(new Date(result.checked_at).toISOString(),result.checked_at);
  assert.deepEqual(result.counts,{clients:3,inline_sets:1,snapshot_sets:1,clients_without_stored_keys:1,remote_endpoints_not_fetched:2,non_ed25519_client_keys:0,published_signing_keys:1,issues:0});
  assert.equal(f.calls[0],'BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY');assert.equal(f.calls.at(-1),'ROLLBACK');
  assert.deepEqual(f.releases,[false]);assert.equal(f.closed(),1);
});

test('unused private members and invalid signing use block preflight without emitting any key or secret material',async()=>{
  const secret='synthetic-secret-that-must-never-appear';
  const f=fixture({clients:[{client_id:'inline',has_remote_jwks:false,jwks:{keys:[key(),{...key('unused'),priv:secret,d:secret}]}},
    {client_id:'snapshot',has_remote_jwks:true,jwks:{keys:[{...key('snapshot-kid'),oth:[{r:secret}]}]}},
    {client_id:'unsafe\n'+secret,has_remote_jwks:false,jwks:{keys:[{...key('unsafe\n'+secret),k:secret}]}},
    {client_id:'invalid-container',has_remote_jwks:false,jwks:{other:secret}}],
    signing:[{kid:'bad-use',public_jwk:{...key('bad-use'),use:'enc'}},{kid:'private',public_jwk:{...key('private'),priv:secret}},
      {kid:'malformed',public_jwk:{...key('malformed'),x:secret}}]});
  const result=await auditPublicKeyBoundaries(f.pool,'synthetic-preflight');assert.equal(result.status,'blocked');assert.equal(result.counts.issues,7);
  assert.ok(result.issues.some(issue=>issue.client_id==='inline'&&issue.kid==='unused'&&issue.code==='private_member'));
  assert.ok(result.issues.some(issue=>issue.kid==='bad-use'&&issue.code==='invalid_use'));
  const serialized=JSON.stringify(result);assert.ok(!serialized.includes(secret));assert.doesNotMatch(serialized,/"(?:x|d|priv|jwks|public_jwk|password|jwks_uri)"/);
  assert.deepEqual(f.releases,[false]);assert.equal(f.closed(),1);
});

test('preflight SQL selects only public columns and pins the same publication window as getJwks',async()=>{
  assert.match(CLIENT_PUBLIC_KEYS_QUERY,/SELECT client_id, \(jwks_uri IS NOT NULL AND jwks_uri <> ''\) AS has_remote_jwks, jwks/);
  assert.match(PUBLISHED_PUBLIC_KEYS_QUERY,/SELECT kid, alg, public_jwk FROM signing_keys/);
  assert.match(PUBLISHED_PUBLIC_KEYS_QUERY,/status IN \('current','next'\)/);
  assert.match(PUBLISHED_PUBLIC_KEYS_QUERY,/status = 'retired' AND retired_at > now\(\) - interval '24 hours'/);
  assert.doesNotMatch(CLIENT_PUBLIC_KEYS_QUERY+PUBLISHED_PUBLIC_KEYS_QUERY,/SELECT\s+\*|private_key_enc|password|FOR UPDATE|FOR SHARE|INSERT|DELETE|UPDATE/);
  const source=await readFile(new URL('../src/keys.ts',import.meta.url),'utf8');
  const interval=source.match(/const RETIRED_JWKS_WINDOW = "([^"]+)"/)?.[1];assert.ok(interval);
  const template=source.match(/const text=`(SELECT public_jwk FROM signing_keys[\s\S]*?)`;/)?.[1];assert.ok(template);
  const window=(sql:string)=>sql.slice(sql.indexOf('FROM signing_keys')).replace(/\s+/g,' ').trim();
  assert.equal(window(PUBLISHED_PUBLIC_KEYS_QUERY),window(template.replace('${RETIRED_JWKS_WINDOW}',interval)));
});

test('empty published set blocks deployment; all failure paths roll back, dispose uncertain connections and close the pool',async()=>{
  const empty=fixture({signing:[]}),result=await auditPublicKeyBoundaries(empty.pool,'synthetic-preflight');
  assert.equal(result.status,'blocked');assert.deepEqual(result.issues,[{source:'signing_keys',code:'no_published_signing_keys'}]);
  for(const options of [{fail:'BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY'},{fail:CLIENT_PUBLIC_KEYS_QUERY},
    {fail:PUBLISHED_PUBLIC_KEYS_QUERY},{rollbackFail:true},{fail:CLIENT_PUBLIC_KEYS_QUERY,rollbackFail:true},{connectFail:true},{closeFail:true}]){
    const f=fixture(options),failed=await auditPublicKeyBoundaries(f.pool,'synthetic-preflight');
    assert.equal(failed.status,'unavailable');assert.equal(f.closed(),1);
    if(!options.connectFail){assert.equal(f.calls.at(-1),'ROLLBACK');assert.deepEqual(f.releases,[!!options.rollbackFail]);}
    else assert.deepEqual(f.releases,[]);
    assert.ok(!JSON.stringify(failed).includes('synthetic-password'));assert.ok(!JSON.stringify(failed).includes('synthetic-pool'));
  }
});

test('audit validates row algorithms and key binding, canonical x, duplicate public kids and the maximum ring',async()=>{
  const base=key(),rows=(count:number)=>Array.from({length:count},(_,i)=>({kid:'k'.repeat(196)+String(i).padStart(4,'0'),public_jwk:{...base,kid:'k'.repeat(196)+String(i).padStart(4,'0')}}));
  assert.equal((await auditPublicKeyBoundaries(fixture({signing:rows(512)}).pool,'max-ring')).status,'pass');
  const large=await auditPublicKeyBoundaries(fixture({signing:rows(513)}).pool,'over-ring');
  assert.ok(large.issues.some(issue=>issue.code==='published_key_count'));
  const cases:[Record<string,unknown>[],string][]=[
    [[{kid:'current',alg:'ES256',public_jwk:key()}],'invalid_algorithm'],
    [[{kid:'db-kid',public_jwk:key('public-kid')}],'kid_mismatch'],
    [[{kid:'current',public_jwk:{...key(),x:'A'.repeat(42)+'B'}}],'noncanonical_public_key'],
    [[{kid:'one',public_jwk:key('same')},{kid:'two',public_jwk:key('same')}],'duplicate_published_kid'],
  ];
  for(const [signing,code] of cases){const result=await auditPublicKeyBoundaries(fixture({signing}).pool,'bad-ring');assert.equal(result.status,'blocked');assert.ok(result.issues.some(issue=>issue.code===code),code);}
});

test('audit-only projected-set policy conforms to the real Account reader, including exact byte boundary',async()=>{
  const base=key(),max=Array.from({length:512},(_,i)=>({...base,kid:'key_'+i}));
  const cases=[[],[base],max,[...max,{...base,kid:'overflow'}],[base,{...base}],
    [{...base,x:'A'.repeat(42)+'B'}],[{...base,priv:'synthetic-private'}],[{...base,alg:'ES256'}],
    [{...base,key_ops:['sign']}],[{...base,kid:'bad kid'}]];
  for(const keys of cases){let accepts=true;try{publicSsoJwks({keys});}catch{accepts=false;}
    assert.equal(auditLegacyPublishedSet(keys).length===0,accepts);
  }
  const padded={...base,padding:''};const overhead=Buffer.byteLength(JSON.stringify({keys:[padded]}));
  padded.padding='x'.repeat(MAX_LEGACY_JWKS_BYTES-overhead);
  for(const extra of ['', 'x']){
    const keys=[{...padded,padding:padded.padding+extra}],body=JSON.stringify({keys});
    const response=()=>fetchSsoPublicJwks('https://synthetic.invalid/jwks',{},async()=>new Response(body));
    if(!extra){assert.deepEqual(auditLegacyPublishedSet(keys),[]);assert.equal((await response()).status,200);}
    else{assert.ok(auditLegacyPublishedSet(keys).some(issue=>issue.code==='published_key_bytes'));await assert.rejects(response(),error=>(error as {code:string}).code==='too_large');}
  }
});

test('non-Ed25519 RP keys are counted for review without inventing a new client acceptance policy',async()=>{
  const result=await auditPublicKeyBoundaries(fixture({clients:[{client_id:'other-rp',has_remote_jwks:false,jwks:{keys:[{kty:'EC',crv:'P-384',kid:'other'}]}}]}).pool,'informational');
  assert.equal(result.status,'pass');assert.equal(result.counts.non_ed25519_client_keys,1);
});

test('missing or unsafe target labels cannot connect and never echo untrusted label data',async()=>{
  for(const label of [undefined,'','secret\nlabel','https://db.invalid',null]){
    const f=fixture(),result=await auditPublicKeyBoundaries(f.pool,label);
    assert.equal(result.status,'unavailable');assert.equal(result.target_label,null);assert.ok(result.checked_at);
    assert.deepEqual(f.calls,[]);assert.deepEqual(f.releases,[]);assert.equal(f.closed(),1);
    assert.ok(!JSON.stringify(result).includes('secret'));assert.ok(!JSON.stringify(result).includes('db.invalid'));
  }
});

test('CLI ignores local dotenv targets and requires explicitly supplied database and label',async()=>{
  const dir=await mkdtemp(join(tmpdir(),'sso-public-preflight-cli-'));
  const script=fileURLToPath(new URL('../scripts/audit-public-key-boundaries.ts',import.meta.url));
  const loader=createRequire(import.meta.url).resolve('tsx');
  try{
    const file=join(dir,'.env');await writeFile(file,'DATABASE_URL=postgres://synthetic-secret@127.0.0.1:1/no_connect\nAUDIT_TARGET_LABEL=implicit-target\n',{mode:0o600});
    const env={...process.env,DOTENV_CONFIG_PATH:file};delete env.DATABASE_URL;delete env.AUDIT_TARGET_LABEL;
    for(const label of [undefined,'explicit-fixture','secret\nlabel']){
      const next={...env,...(label===undefined?{}:{AUDIT_TARGET_LABEL:label})};
      const result=await promisify(execFile)(process.execPath,['--import',loader,script],{cwd:dir,env:next}).then(()=>{throw Error('expected exit2');},error=>error as {code:number;stdout:string;stderr:string});
      assert.equal(result.code,2);assert.equal(result.stderr,'');assert.ok(!result.stdout.includes('synthetic-secret'));assert.ok(!result.stdout.includes('implicit-target'));
      const value=JSON.parse(result.stdout);assert.equal(value.status,'unavailable');assert.ok(value.checked_at);
      assert.equal(value.target_label,label==='explicit-fixture'?label:null);
      assert.equal(value.error_code,label===undefined?'audit_target_label_required':label==='explicit-fixture'?'database_url_required':'invalid_audit_target_label');
    }
  }finally{await rm(dir,{recursive:true,force:true});}
});
