import * as accountTrust from '../account/server/src/account-trust.js';
import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import vm from 'node:vm';
import ts from 'typescript';
import {SignJWT,jwtVerify,importJWK,calculateJwkThumbprint} from 'jose';
import {encodePrivateStore,decodePrivateStore,clearPrivateStore,privateSlotFromPkcs8,importPrivateStoreSigner,
  type PrivateStoreState} from '../account/server/src/client-private-codec.js';
import {provisionClientPrivateStore,applyClientPrivateProvisionLocked,getPrivateClientPublicJwks,applyClientPrivateOperationLocked,assertPrivateClientLegacyOnly} from '../account/server/src/client-private-key-state.js';
import {selectedClientKeyFile,selectClientSigningKey,getClientPublicJwks,getClientKeyStatus} from '../account/server/src/client-key-store.js';
import * as keyStore from '../account/server/src/client-key-store.js';
import {createAccountOidcCrypto} from '../account/server/src/oidc-crypto.js';
import * as signaturePolicy from '../account/server/src/signature-policy.js';
import {CLIENT_KEY_PROPAGATION_MS,CLIENT_KEY_RETENTION_MS,publishClientKeyBytes,applyClientKeyOperationLocked,clientKeyTemporaryPrefix} from '../account/server/src/client-key-state.js';

// Unit fixtures own their unique directory exclusively; actual flock/provision
// dispatch is exercised by account-private-store-linux.mjs in the pinned image.
async function provision(file:string,value:PrivateStoreState,legacy:string){
  const bytes=await encodePrivateStore(value);try{await applyClientPrivateProvisionLocked(file,legacy,bytes);}finally{bytes.fill(0);}
}
async function state(both=true):Promise<PrivateStoreState> {
  const result:PrivateStoreState={version:1,generation:'0',legacyBinding:{path:'/synthetic-legacy/key.json',kid:'',thumbprint:''},rings:{}};
  for(const alg of both?['EdDSA','ML-DSA-65'] as const:['EdDSA'] as const){
    const der=crypto.generateKeyPairSync(alg==='EdDSA'?'ed25519':'ml-dsa-65').privateKey.export({type:'pkcs8',format:'der'});
    try{result.rings[alg]={current:await privateSlotFromPkcs8(der,alg),rotated_at:null,pending:null,retired:[]};}finally{der.fill(0);}
  }
  const pub=result.rings.EdDSA!.current.publicJwk;result.legacyBinding.kid=pub.kid;result.legacyBinding.thumbprint=await calculateJwkThumbprint(pub);
  return result;
}
async function fixture(both=true){
  const root=fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(),'account-private-store-')));
  const old=path.join(root,'legacy'),directory=path.join(root,'private');for(const dir of [old,directory])fs.mkdirSync(dir,{mode:0o700});
  const legacy=path.join(old,'key.json'),file=path.join(directory,'keys.bin'),value=await state(both);
  value.legacyBinding.path=legacy;
  const native=crypto.createPrivateKey({key:value.rings.EdDSA!.current.privateDer,format:'der',type:'pkcs8'});
  fs.writeFileSync(legacy,JSON.stringify({...native.export({format:'jwk'}),kid:value.rings.EdDSA!.current.publicJwk.kid}),{mode:0o600});
  return{root,directory,legacy,file,value,close(){clearPrivateStore(value);fs.rmSync(root,{recursive:true,force:true});}};
}
function privateDigest(value:PrivateStoreState){return crypto.createHash('sha256').update(value.rings['ML-DSA-65']!.current.privateDer).digest('hex');}

test('opaque container validates Ed25519 and offline ML-DSA-65 pairs and projects public-only rings',async()=>{
  const input=await state(),bytes=await encodePrivateStore(input);let decoded:PrivateStoreState|undefined;
  try{
    assert.throws(()=>JSON.parse(bytes.toString('utf8')));assert.equal(bytes.subarray(0,1).toString(), 'D');
    decoded=await decodePrivateStore(bytes);assert.equal(decoded.generation,'0');
    for(const alg of ['EdDSA','ML-DSA-65'] as const){
      const slot=decoded.rings[alg]!.current,key=await importPrivateStoreSigner(slot,alg);
      assert.equal(key.extractable,false);assert.ok(!('d' in slot.publicJwk)&&!('priv' in slot.publicJwk));
      const token=await new SignJWT({fixture:true}).setProtectedHeader({alg,kid:slot.publicJwk.kid}).sign(key);
      assert.equal((await jwtVerify(token,await importJWK(slot.publicJwk,alg),{algorithms:[alg]})).payload.fixture,true);
    }
  }finally{clearPrivateStore(input);if(decoded)clearPrivateStore(decoded);bytes.fill(0);}
});

test('malformed format, changed metadata, unknown versions and private/public mismatches fail closed',async()=>{
  const input=await state(),bytes=await encodePrivateStore(input),other=await state();
  try{
    for(const corrupt of [Buffer.from('{}'),Buffer.concat([bytes,Buffer.from([0])]),bytes.subarray(0,bytes.length-1)])await assert.rejects(decodePrivateStore(corrupt));
    const changed=Buffer.from(bytes);changed[changed.length-40]^=1;await assert.rejects(decodePrivateStore(changed));changed.fill(0);
    for(const invalid of [{...input,version:2},{...input,generation:'01'},{...input,rings:{unexpected:input.rings.EdDSA}},
      {...input,rings:{EdDSA:{...input.rings.EdDSA,current:{...input.rings.EdDSA!.current,publicJwk:other.rings.EdDSA!.current.publicJwk}}}},
      {...input,rings:{'ML-DSA-65':{...input.rings['ML-DSA-65'],current:{...input.rings['ML-DSA-65']!.current,publicJwk:{...input.rings['ML-DSA-65']!.current.publicJwk,priv:'must-not-be-public'}}}}}])
      await assert.rejects(encodePrivateStore(invalid as PrivateStoreState));
  }finally{clearPrivateStore(input);clearPrivateStore(other);bytes.fill(0);}
});

test('decoder rejects forged public metadata or truncated private slots even with a recomputed checksum',async()=>{
  const input=await state(),other=await state(),bytes=await encodePrivateStore(input),header=Buffer.from('DREAMSSO-ACCOUNT-PRIVATE\0\x01','binary').length;
  try{
    const size=bytes.readUInt32BE(header),meta=JSON.parse(bytes.subarray(header+4,header+4+size).toString()),tail=bytes.subarray(header+4+size,bytes.length-32);
    const wrap=(metadata:unknown,slots:Buffer)=>{
      const encoded=Buffer.from(JSON.stringify(metadata)),length=Buffer.alloc(4);length.writeUInt32BE(encoded.length);
      const body=Buffer.concat([bytes.subarray(0,header),length,encoded,slots]);
      const result=Buffer.concat([body,crypto.createHash('sha256').update(body).digest()]);body.fill(0);return result;
    };
    for(const alg of ['EdDSA','ML-DSA-65'] as const){
      const changed=structuredClone(meta);changed.rings.find((r:any)=>r.alg===alg).current=other.rings[alg]!.current.publicJwk;
      const forged=wrap(changed,tail);try{await assert.rejects(decodePrivateStore(forged));}finally{forged.fill(0);}
    }
    const truncated=wrap(meta,tail.subarray(0,tail.length-1));try{await assert.rejects(decodePrivateStore(truncated));}finally{truncated.fill(0);}
  }finally{bytes.fill(0);clearPrivateStore(input);clearPrivateStore(other);}
});

test('explicit new-store selection never generates, imports, publishes PQ through legacy JWKS or falls back on failure',async()=>{
  const f=await fixture(),before=fs.readFileSync(f.legacy);
  try{
    const old=await selectClientSigningKey(f.legacy);assert.ok('jwk' in old);
    await assert.rejects(selectClientSigningKey(f.legacy,f.file));assert.equal(fs.existsSync(f.file),false);
    await provision(f.file,f.value,f.legacy);const publishedBytes=fs.readFileSync(f.file);await provision(f.file,f.value,f.legacy);assert.deepEqual(fs.readFileSync(f.file),publishedBytes);publishedBytes.fill(0);
    const current=await selectClientSigningKey(f.legacy,f.file);assert.ok('key' in current);assert.equal(current.kid,old.kid);
    const published=await getClientPublicJwks(f.legacy,f.file);assert.equal(published.keys.length,1);assert.equal(published.keys[0].alg,'EdDSA');
    assert.equal((await getPrivateClientPublicJwks(f.file,f.legacy,'ML-DSA-65')).keys[0].alg,'ML-DSA-65');
    fs.writeFileSync(f.file,'broken');await assert.rejects(selectClientSigningKey(f.legacy,f.file));await assert.rejects(getClientPublicJwks(f.legacy,f.file));
    assert.deepEqual(fs.readFileSync(f.legacy),before);
  }finally{before.fill(0);f.close();}
});

test('the pinned old JSON exporter cannot publish an opaque store even if its legacy setting is mispointed',async()=>{
  const f=await fixture();
  try{
    await provision(f.file,f.value,f.legacy);
    // Exact source from 8085b9a, before private-field allowlisting. This is the
    // dangerous rollback reader; no real old image or private mount is accessed.
    const source=fs.readFileSync(new URL('./fixtures/account-legacy-jwks-router.ts',import.meta.url),'utf8');
    const output=ts.transpileModule(source,{compilerOptions:{module:ts.ModuleKind.CommonJS,target:ts.ScriptTarget.ES2022}}).outputText;
    let handler!:Function;const exported:Record<string,any>={};
    vm.runInNewContext(output,{exports:exported,require(name:string){assert.equal(name,'express');return{Router:()=>({all(_path:string,...handlers:Function[]){handler=handlers.at(-1)!;}})};}});
    exported.createAccountJwksRouter(()=>fs.readFileSync(f.file,'utf8'),()=>{});
    const res={code:200,body:undefined as unknown,headers:{} as Record<string,string>,set(name:string,value:string){this.headers[name]=value;return this;},status(code:number){this.code=code;return this;},json(body:unknown){this.body=body;return this;}};
    await handler({method:'GET'},res);
    assert.equal(res.code,500);assert.equal(res.headers['Cache-Control'],'no-store');assert.equal(JSON.stringify(res.body),'{"error":"keys_unavailable"}');
    assert.equal((await getClientPublicJwks(f.legacy,f.file)).keys[0].alg,'EdDSA');
    assert.equal(fs.existsSync(path.join(path.dirname(f.legacy),'keys.bin')),false,'new store never lives in the legacy mount');
  }finally{f.close();}
});

test('a PQ-only prepared store never becomes an operational signer or silently uses the existing legacy key',async()=>{
  const f=await fixture();
  try{
    const ed=f.value.rings.EdDSA!;ed.current.privateDer.fill(0);delete f.value.rings.EdDSA;
    await assert.rejects(provision(f.file,f.value,f.legacy));
    const bytes=await encodePrivateStore(f.value);try{fs.writeFileSync(f.file,bytes,{mode:0o600});}finally{bytes.fill(0);}
    await assert.rejects(selectClientSigningKey(f.legacy,f.file));await assert.rejects(getClientPublicJwks(f.legacy,f.file));await assert.rejects(getClientKeyStatus(f.legacy,f.file));
    assert.ok('jwk' in await selectClientSigningKey(f.legacy));
  }finally{f.close();}
});

test('explicit provisioning and each operational read bind the unchanged legacy identity and configured path',async()=>{
  const f=await fixture(),other=await state(false),old=fs.readFileSync(f.legacy);
  try{
    const wrong={...f.value,rings:{...f.value.rings,EdDSA:other.rings.EdDSA}};
    await assert.rejects(provision(f.file,wrong,f.legacy));assert.equal(fs.existsSync(f.file),false);
    await provision(f.file,f.value,f.legacy);
    await assert.rejects(selectClientSigningKey(path.join(path.dirname(f.legacy),'another.json'),f.file));
    const replacement=crypto.createPrivateKey({key:other.rings.EdDSA!.current.privateDer,format:'der',type:'pkcs8'}).export({format:'jwk'});
    fs.writeFileSync(f.legacy,JSON.stringify({...replacement,kid:other.rings.EdDSA!.current.publicJwk.kid}));
    await assert.rejects(selectClientSigningKey(f.legacy,f.file));await assert.rejects(getClientPublicJwks(f.legacy,f.file));
    fs.writeFileSync(f.legacy,old);assert.ok('key' in await selectClientSigningKey(f.legacy,f.file));
    fs.unlinkSync(f.legacy);await assert.rejects(selectClientSigningKey(f.legacy,f.file));assert.equal(fs.existsSync(f.legacy),false);
  }finally{old.fill(0);clearPrivateStore(other);f.close();}
});

test('actual setup helper never creates or replaces either key when the separate store is configured',async()=>{
  const f=await fixture(false),before=fs.readFileSync(f.legacy);
  try{
    const config={clientKeyFile:f.legacy,clientPrivateStoreFile:f.file,clientId:'account'};
    const envFile=path.join(f.root,'setup.env');fs.writeFileSync(envFile,'ORIGINAL=yes\n');
    const env:Record<string,string>={SETUP_ENV_FILE:envFile},mutations={config:0,redis:0};
    const imports:Record<string,unknown>={'node:crypto':{...crypto,generateKeyPairSync(){throw Error('must-not-generate');}},'node:fs':fs,'node:path':path,
      ioredis:class{},jose:{calculateJwkThumbprint},'../config.js':{config,applyConfig(){mutations.config++;}},'../redis.js':{reconnectRedis:async()=>{mutations.redis++;}},'../client-key-store.js':keyStore};
    const source=fs.readFileSync(new URL('../account/server/src/setup/config.ts',import.meta.url),'utf8');
    const output=ts.transpileModule(source,{compilerOptions:{module:ts.ModuleKind.CommonJS,target:ts.ScriptTarget.ES2022,esModuleInterop:true}}).outputText;
    const exported:Record<string,any>={};vm.runInNewContext(output,{exports:exported,URL,Buffer,process:{env,cwd:()=>f.root},
      require(name:string){assert.ok(Object.hasOwn(imports,name),name);return imports[name];}});
    assert.equal(exported.readEnvState().hasClientKey,false);
    await assert.rejects(exported.ensureClientKey());assert.equal(fs.existsSync(f.file),false);assert.deepEqual(fs.readFileSync(f.legacy),before);
    for(const selected of [f.file,'','./relative',f.legacy]){
      config.clientPrivateStoreFile=selected;
      assert.doesNotThrow(()=>exported.readEnvState());assert.equal(exported.readEnvState().keyStorageError,'client_key_storage_unavailable');
      await assert.rejects(exported.applyAndPersist({publicUrl:'https://account.fixture.invalid',issuer:'https://sso.fixture.invalid',redisUrl:'redis://fixture.invalid'}));
      assert.equal(fs.readFileSync(envFile,'utf8'),'ORIGINAL=yes\n');assert.deepEqual(env,{SETUP_ENV_FILE:envFile});assert.deepEqual(mutations,{config:0,redis:0});
    }
    config.clientPrivateStoreFile=f.file;
    await provision(f.file,f.value,f.legacy);
    await applyClientPrivateOperationLocked(f.file,'schedule',f.legacy,()=>Date.now()-400000);
    const armed=fs.readFileSync(f.file);
    const ready=await exported.ensureClientKey();assert.equal(ready.kid,f.value.rings.EdDSA!.current.publicJwk.kid);assert.equal(ready.created,false);
    assert.deepEqual(fs.readFileSync(f.file),armed,'setup validation must not reconcile the due private rotation');armed.fill(0);
    fs.writeFileSync(f.file,'broken');await assert.rejects(exported.ensureClientKey());assert.deepEqual(fs.readFileSync(f.legacy),before);
  }finally{before.fill(0);f.close();}
});

test('caller provisioning is strictly initial in every ring and requires the explicit expected legacy path',async()=>{
  const f=await fixture(),other=await state(),now=Date.now()-400000;
  try{
    for(const value of [
      {...f.value,generation:'1'},
      {...f.value,rings:{...f.value.rings,EdDSA:{...f.value.rings.EdDSA!,rotated_at:new Date().toISOString()}}},
      ...(['EdDSA','ML-DSA-65'] as const).flatMap(alg=>[
        {...f.value,rings:{...f.value.rings,[alg]:{...f.value.rings[alg]!,retired:[{key:other.rings[alg]!.current.publicJwk,retired_at:new Date().toISOString()}]}}},
        {...f.value,rings:{...f.value.rings,[alg]:{...f.value.rings[alg]!,pending:{id:crypto.randomUUID(),key:other.rings[alg]!.current,
          created_at:new Date(now).toISOString(),published_at:new Date(now).toISOString(),activate_after:new Date(now+300000).toISOString()}}}},
      ]),
    ]){await assert.rejects(provision(f.file,value,f.legacy));assert.equal(fs.existsSync(f.file),false);}
    await assert.rejects((provisionClientPrivateStore as any)(f.file,f.value));assert.equal(fs.existsSync(f.file+'.rotation.lock'),false);
    await provision(f.file,f.value,f.legacy);
    await assert.rejects((getPrivateClientPublicJwks as any)(f.file));
  }finally{clearPrivateStore(other);f.close();}
});

test('initial-link recovery requires the same inode in the owned namespace and never unlinks foreign links or symlinks',async()=>{
  const f=await fixture(false);
  try{
    await provision(f.file,f.value,f.legacy);
    const foreign=path.join(f.root,'foreign-link');fs.linkSync(f.file,foreign);
    const symlink=path.join(f.directory,clientKeyTemporaryPrefix(f.file)+crypto.randomUUID()+'.tmp');fs.symlinkSync(f.file,symlink);
    const unrelated=path.join(f.directory,clientKeyTemporaryPrefix(f.file)+crypto.randomUUID()+'.tmp');fs.writeFileSync(unrelated,'foreign-content',{mode:0o600});
    await assert.rejects(provision(f.file,f.value,f.legacy),(e:any)=>e.code==='client_key_provision_conflict');
    assert.equal(fs.statSync(f.file).nlink,2);assert.ok(fs.existsSync(foreign));assert.ok(fs.lstatSync(symlink).isSymbolicLink());assert.equal(fs.readFileSync(unrelated,'utf8'),'foreign-content');
    fs.unlinkSync(foreign);fs.unlinkSync(symlink);
    const owned=path.join(f.directory,clientKeyTemporaryPrefix(f.file)+crypto.randomUUID()+'.tmp');fs.linkSync(f.file,owned);
    const orphan=path.join(f.directory,clientKeyTemporaryPrefix(f.file)+crypto.randomUUID()+'.tmp'),copy=fs.readFileSync(f.file);
    fs.writeFileSync(orphan,copy,{mode:0o600});copy.fill(0);
    await provision(f.file,f.value,f.legacy);assert.equal(fs.statSync(f.file).nlink,1);assert.equal(fs.existsSync(owned),false);assert.equal(fs.readFileSync(unrelated,'utf8'),'foreign-content');
    assert.equal(fs.existsSync(orphan),false,'only the matching owned nlink1 orphan is removed');
  }finally{f.close();}
});

test('private signer selection bypasses a same-kid cache and prepared ML failure closes the whole container',async()=>{
  const f=await fixture(),other=await state(false);
  try{
    const keys=[await importPrivateStoreSigner(f.value.rings.EdDSA!.current,'EdDSA'),await importPrivateStoreSigner(other.rings.EdDSA!.current,'EdDSA')];let selection=0;
    const config={clientId:'account',issuer:'https://sso.fixture.invalid',clientKeyFile:f.legacy,clientPrivateStoreFile:f.file};
    const deps:Record<string,unknown>={'node:crypto':crypto,jose:{SignJWT,jwtVerify,importJWK},'./config.js':{config},'./s2sFetch.js':{},
      './account-trust.js':accountTrust,'./oidc-crypto.js':{createAccountOidcCrypto},'./signature-policy.js':signaturePolicy,
      './sso-public-jwks.js':{},'./client-key-store.js':{selectClientSigningKey:async()=>({kid:'same-kid',key:keys[selection++]})}};
    const text=fs.readFileSync(new URL('../account/server/src/oidc.ts',import.meta.url),'utf8'),compiled=ts.transpileModule(text,{compilerOptions:{module:ts.ModuleKind.CommonJS,target:ts.ScriptTarget.ES2022,esModuleInterop:true}}).outputText;
    const exported:Record<string,any>={};vm.runInNewContext(compiled,{exports:exported,URL,URLSearchParams,Date,Buffer,require(name:string){assert.ok(Object.hasOwn(deps,name),name);return deps[name];}});
    const first=await exported.s2sAssertion('/internal/avatar'),second=await exported.s2sAssertion('/internal/avatar');
    await jwtVerify(first,await importJWK(f.value.rings.EdDSA!.current.publicJwk,'EdDSA'));
    await jwtVerify(second,await importJWK(other.rings.EdDSA!.current.publicJwk,'EdDSA'));
    await assert.rejects(jwtVerify(second,await importJWK(f.value.rings.EdDSA!.current.publicJwk,'EdDSA')));
    await provision(f.file,f.value,f.legacy);
    const subtle=crypto.webcrypto.subtle,original=subtle.importKey;
    try{
      (subtle as any).importKey=function(...args:any[]){if(args[2]?.name==='ML-DSA-65')return Promise.reject(Error('synthetic-provider-unavailable'));return(original as any).apply(this,args);};
      await assert.rejects(selectClientSigningKey(f.legacy,f.file));await assert.rejects(getClientPublicJwks(f.legacy,f.file));
    }finally{subtle.importKey=original;}
    assert.equal((await getClientPublicJwks(f.legacy,f.file)).keys[0].alg,'EdDSA');
  }finally{clearPrivateStore(other);f.close();}
});

test('provisioning preserves dated public overlap without extending expiry and refuses unstable legacy overlap or pending rotation',async()=>{
  const f=await fixture(false),clock=Date.now()-3600000,originalDateNow=Date.now;
  try{
    const staged=applyClientKeyOperationLocked(f.legacy,'schedule',()=>clock);
    const pendingBytes=fs.readFileSync(f.legacy);
    await assert.rejects(provision(f.file,f.value,f.legacy),(error:any)=>error.code==='client_key_legacy_rotation_pending');
    assert.deepEqual(fs.readFileSync(f.legacy),pendingBytes);pendingBytes.fill(0);
    applyClientKeyOperationLocked(f.legacy,'reconcile',()=>Date.parse(staged.rotation!.activate_after!));
    const raw=JSON.parse(fs.readFileSync(f.legacy,'utf8')),oldKid=raw.retired[0].key.kid,retiredAt=raw.retired[0].retired_at;
    const der=crypto.createPrivateKey({key:raw.current,format:'jwk'}).export({format:'der',type:'pkcs8'});
    f.value.rings.EdDSA!.current.privateDer.fill(0);f.value.rings.EdDSA!.current=await privateSlotFromPkcs8(der,'EdDSA',raw.current.kid);der.fill(0);
    f.value.legacyBinding.kid=raw.current.kid;f.value.legacyBinding.thumbprint=await calculateJwkThumbprint(f.value.rings.EdDSA!.current.publicJwk);
    const stableLegacy=fs.readFileSync(f.legacy);
    fs.writeFileSync(f.legacy,JSON.stringify({keys:[raw.current,raw.retired[0].key]}));
    await assert.rejects(provision(f.file,f.value,f.legacy),(error:any)=>error.code==='client_key_legacy_overlap_unstable');assert.equal(fs.existsSync(f.file),false);
    fs.writeFileSync(f.legacy,stableLegacy);
    const future=JSON.parse(stableLegacy.toString());future.retired[0].retired_at=new Date(originalDateNow()+3600000).toISOString();fs.writeFileSync(f.legacy,JSON.stringify(future));
    await assert.rejects(provision(f.file,f.value,f.legacy),(error:any)=>error.code==='client_key_legacy_overlap_unstable');assert.equal(fs.existsSync(f.file),false);
    fs.writeFileSync(f.legacy,stableLegacy);
    await provision(f.file,f.value,f.legacy);assert.equal(f.value.rings.EdDSA!.retired.length,0,'caller state remains untouched');
    const before=fs.readFileSync(f.file),decoded=await decodePrivateStore(before);
    try{assert.equal(decoded.rings.EdDSA!.retired[0].retired_at,retiredAt);assert.equal(decoded.rings.EdDSA!.retired[0].key.kid,oldKid);}finally{clearPrivateStore(decoded);}
    assert.equal((await getClientPublicJwks(f.legacy,f.file)).keys.length,2);
    Date.now=()=>Date.parse(retiredAt)+CLIENT_KEY_RETENTION_MS+1;
    await provision(f.file,f.value,f.legacy);assert.deepEqual(fs.readFileSync(f.file),before,'retry keeps the first canonical bytes even after an overlap key expires');
    assert.equal((await getClientPublicJwks(f.legacy,f.file)).keys.length,1);assert.deepEqual(fs.readFileSync(f.legacy),stableLegacy);
    before.fill(0);stableLegacy.fill(0);
  }finally{Date.now=originalDateNow;f.close();}
});

test('managed private-source declaration seals the actual setup/mTLS gate and reports read-only readiness faults',async()=>{
  const configSource=fs.readFileSync(new URL('../account/server/src/config.ts',import.meta.url),'utf8');
  const configAst=ts.createSourceFile('config.ts',configSource,ts.ScriptTarget.Latest,true);
  const sealed=configAst.statements.find(node=>ts.isFunctionDeclaration(node)&&node.name?.text==='isSetupSealed')!.getText(configAst).replace('export ','');
  const configured=configAst.statements.find(node=>ts.isFunctionDeclaration(node)&&node.name?.text==='isConfigured')!.getText(configAst).replace('export ','');
  const setupSource=fs.readFileSync(new URL('../account/server/src/routes/setup.ts',import.meta.url),'utf8');
  const setupAst=ts.createSourceFile('setup.ts',setupSource,ts.ScriptTarget.Latest,true);
  const setupGate=setupAst.statements.find(node=>ts.isFunctionDeclaration(node)&&node.name?.text==='setupGate')!.getText(setupAst).replace('export ','');
  for(const source of ['', '/missing/store.bin','./invalid']){
    const scope:Record<string,any>={config:{clientPrivateStoreFile:source,clientKeyFile:'/missing/legacy.json',issuer:'',redirectUri:''},fs,path,
      isSetupComplete:()=>scope.isConfigured(),serveUnavailable:()=>{throw Error('must-not-open-first-run');}};
    vm.runInNewContext(ts.transpileModule(sealed+'\n'+configured+'\nglobalThis.isConfigured=isConfigured;\n'+setupGate+'\nglobalThis.gate=setupGate;',
      {compilerOptions:{module:ts.ModuleKind.CommonJS,target:ts.ScriptTarget.ES2022}}).outputText,scope);
    assert.equal(scope.isConfigured(),false);
    for(const target of ['/setup','/setup/config','/setup/mtls/start','/setup/mtls/install','/setup/finish']){
      let next=false;const res={code:200,status(code:number){this.code=code;return this;},type(){return this;},send(){return this;}};
      scope.gate({path:target},res,()=>{next=true;});assert.equal(res.code,404);assert.equal(next,false);
    }
  }
  const f=await fixture(false);
  try{
    const serverText=fs.readFileSync(new URL('../account/server/src/server.ts',import.meta.url),'utf8'),serverAst=ts.createSourceFile('server.ts',serverText,ts.ScriptTarget.Latest,true);
    let handler='';
    const visit=(node:ts.Node)=>{if(ts.isCallExpression(node)&&ts.isPropertyAccessExpression(node.expression)&&node.expression.expression.getText(serverAst)==='app'
      &&node.expression.name.text==='get'&&node.arguments[0]?.getText(serverAst)==="'/healthz'")handler=node.arguments[1].getText(serverAst);ts.forEachChild(node,visit);};visit(serverAst);assert.ok(handler);
    let pings=0;
    const scope:Record<string,any>={pq:null,config:{clientId:'account',clientKeyFile:f.legacy,clientPrivateStoreFile:f.file,issuer:'https://sso.invalid',redirectUri:'https://account.invalid/cb',backchannelProtocol:1},
      isSetupSealed:()=>true,publicClientJwks:()=>getClientPublicJwks(f.legacy,f.file),redis:{ping:async()=>{pings++;}}};
    vm.runInNewContext(ts.transpileModule('globalThis.handler='+handler,{compilerOptions:{target:ts.ScriptTarget.ES2022,module:ts.ModuleKind.CommonJS}}).outputText,scope);
    const response=()=>({code:200,body:{} as any,setHeader(){},status(code:number){this.code=code;return this;},json(body:unknown){this.body=body;return this;}});
    const bad=response();await scope.handler({},bad);assert.equal(bad.code,503);assert.equal(bad.body.error,'key_storage_unavailable');assert.equal(pings,0);
    await provision(f.file,f.value,f.legacy);const before=fs.readFileSync(f.file),good=response();await scope.handler({},good);
    assert.equal(good.code,200);assert.equal(good.body.key_source,'private_store');assert.equal(good.body.key_ready,true);assert.deepEqual(fs.readFileSync(f.file),before);before.fill(0);
  }finally{f.close();}
});

test('separate path, ownership modes, hardlinks and symlinks cannot bypass private storage checks',async()=>{
  const f=await fixture(false);
  try{
    for(const candidate of ['', './relative.bin',f.legacy,path.join(path.dirname(f.legacy),'sub','key.bin'),path.join(f.root,'key.bin')])assert.throws(()=>selectedClientKeyFile(f.legacy,candidate));
    assert.throws(()=>selectedClientKeyFile('/legacy.json','/private-keys/key.bin'));
    await provision(f.file,f.value,f.legacy);
    fs.chmodSync(f.file,0o644);await assert.rejects(getClientPublicJwks(f.legacy,f.file));fs.chmodSync(f.file,0o600);
    fs.chmodSync(f.directory,0o755);await assert.rejects(getClientPublicJwks(f.legacy,f.file));fs.chmodSync(f.directory,0o700);
    const hard=path.join(f.directory,'other');fs.linkSync(f.file,hard);await assert.rejects(getClientPublicJwks(f.legacy,f.file));fs.unlinkSync(hard);
    const moved=path.join(f.directory,'original');fs.renameSync(f.file,moved);fs.symlinkSync(moved,f.file);await assert.rejects(getClientPublicJwks(f.legacy,f.file));
    fs.unlinkSync(f.file);fs.renameSync(moved,f.file);assert.equal((await getClientPublicJwks(f.legacy,f.file)).keys.length,1);
  }finally{f.close();}
});

test('explicit Ed rotation preserves the prepared ML ring and retains existing publish/arm/activate ordering',async()=>{
  const f=await fixture(),now=Date.now(),old=f.value.rings.EdDSA!.current.publicJwk.kid,pq=privateDigest(f.value);
  try{
    await provision(f.file,f.value,f.legacy);
    const staged=await applyClientPrivateOperationLocked(f.file,'schedule',f.legacy,()=>now);assert.equal(staged.kid,old);assert.ok(staged.rotation);
    assert.equal(staged.rotation.activate_after,new Date(now+CLIENT_KEY_PROPAGATION_MS).toISOString());
    assert.equal((await getClientPublicJwks(f.legacy,f.file)).keys.length,2);
    const active=await applyClientPrivateOperationLocked(f.file,'reconcile',f.legacy,()=>now+CLIENT_KEY_PROPAGATION_MS);assert.equal(active.kid,staged.rotation.kid);
    assert.equal((await getPrivateClientPublicJwks(f.file,f.legacy,'EdDSA',()=>now+CLIENT_KEY_PROPAGATION_MS+CLIENT_KEY_RETENTION_MS)).keys.length,1);
    const bytes=fs.readFileSync(f.file),decoded=await decodePrivateStore(bytes);try{assert.equal(privateDigest(decoded),pq);assert.equal(decoded.generation,'3');}finally{clearPrivateStore(decoded);bytes.fill(0);}
    assert.equal(fs.statSync(f.file).mode&0o777,0o600);assert.ok(!fs.readdirSync(f.directory).some(name=>name.endsWith('.tmp')));
  }finally{f.close();}
});

test('interrupted first publication recovers the same pending identity and stale witnesses cannot overwrite state',async()=>{
  const f=await fixture(false),now=Date.now();
  try{
    await provision(f.file,f.value,f.legacy);
    await assert.rejects(applyClientPrivateOperationLocked(f.file,'schedule',f.legacy,()=>now,phase=>{if(phase==='stage')throw Error('synthetic-interruption');}));
    const firstBytes=fs.readFileSync(f.file),first=await decodePrivateStore(firstBytes),pending=first.rings.EdDSA!.pending!;
    const id=pending.id,kid=pending.key.publicJwk.kid;assert.equal(pending.published_at,null);clearPrivateStore(first);firstBytes.fill(0);
    const recovered=await applyClientPrivateOperationLocked(f.file,'reconcile',f.legacy,()=>now+10000);
    assert.equal(recovered.rotation?.id,id);assert.equal(recovered.rotation?.kid,kid);assert.equal(recovered.rotation?.activate_after,new Date(now+10000+CLIENT_KEY_PROPAGATION_MS).toISOString());
    const stale=fs.statSync(f.file),bytes=await encodePrivateStore(f.value);fs.utimesSync(f.file,new Date(),new Date(Date.now()+60000));
    const before=fs.readFileSync(f.file);assert.throws(()=>publishClientKeyBytes(f.file,bytes,stale));assert.deepEqual(fs.readFileSync(f.file),before);
    bytes.fill(0);before.fill(0);assert.ok(!fs.readdirSync(f.directory).some(name=>name.endsWith('.tmp')));
  }finally{f.close();}
});


test('unified PQ admission accepts an Ed-only A5 store and refuses a competing ML ring',async()=>{
 for(const both of [false,true]){
  const f=await fixture(both);
  try{
   await provision(f.file,f.value,f.legacy);
   if(both)await assert.rejects(assertPrivateClientLegacyOnly(f.file,f.legacy),e=>e instanceof Error&&e.message==='client_key_state_invalid');
   else await assertPrivateClientLegacyOnly(f.file,f.legacy);
   fs.chmodSync(f.file,0o644);await assert.rejects(assertPrivateClientLegacyOnly(f.file,f.legacy));
  }finally{f.close();}
 }
});
