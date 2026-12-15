import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import fs from 'node:fs';
import os from 'node:os';
import {fileURLToPath} from 'node:url';
import {spawnSync} from 'node:child_process';
import {createHash,randomUUID,randomBytes} from 'node:crypto';
import {generateKeyPair,exportJWK,calculateJwkThumbprint} from 'jose';
import {material} from './fixtures.js';
import {InitialProvisioner} from '../../src/pqc/provisioning.js';
import {canonicalJson} from '../../src/pqc/canonical.js';
import {verifyTransition} from '../../src/pqc/rootTransition.js';
import {buildRootTransition} from '../../src/scripts/pqc-root-transition.js';

const origin='https://app.invalid',sso='https://issuer.invalid';
const clockBaseline={bootId:'11111111-1111-4111-8111-111111111111',monotonicMs:1000,wallTimeMs:1_800_000_000_000,rtcTimeMs:1_800_000_000_000};
const linux={skip:process.platform!=='linux'||process.getuid?.()!==0};
const hash=(data:string|Buffer)=>createHash('sha256').update(data);
function snapshot(dir:string){
  return fs.readdirSync(dir,{recursive:true,encoding:'utf8'}).sort().flatMap(name=>{
    const p=path.join(dir,name),s=fs.lstatSync(p);
    return s.isFile()?[[name,hash(fs.readFileSync(p)).digest('hex'),s.mode,s.mtimeMs]]:[];
  });
}

async function fixture(t:test.TestContext){
  const dir=fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()),'root-move-'));
  fs.chmodSync(dir,0o700);t.after(()=>fs.rmSync(dir,{force:true,recursive:true}));
  const authority=(await material()).directoryPublic;
  return async(side:'OLD'|'NEW',type:'account'|'hex'|'bundle'|'migrated',id='board',audience=sso)=>{
    const state=path.join(dir,side),file=path.join(dir,side+'.json'),kekFile=path.join(dir,side+'.kek');
    fs.mkdirSync(state,{mode:0o700});
    const key=randomBytes(32);
    const sealing=type==='account'?{mode:'os-protected' as const}:{mode:'aes-256-gcm' as const,key};
    const operator=new InitialProvisioner({directory:state,sealing,sample:()=>clockBaseline});
    try{
      const storeId=randomUUID(),peers=[{issuer:audience,origin:audience}];
      const request={version:1 as const,operationId:randomUUID(),issuer:id,origin,peers,storeId,sealingMode:sealing.mode,clockBaseline,pqOnly:true as const};
      const {anchor,fingerprint}=await operator.prepareInitial(request);
      assert(anchor&&fingerprint);
      const pins={version:1,issuer:id,storeId,ownAnchor:anchor,privateSealing:sealing.mode,bootstrapAssurance:'local-filesystem',
        peers:[{...peers[0],anchor:{issuer:audience,epoch:'1',publicKey:authority}}]};
      fs.writeFileSync(file,canonicalJson(pins),{mode:0o444});
      await operator.publishInitial(request,file,'local-filesystem');
      const env:NodeJS.ProcessEnv={['PQC_'+side+'_STATE_DIRECTORY']:state,['PQC_'+side+'_TRUST_FILE']:file};
      if(type!=='account'){
        const encryptionKey=key.toString('base64url'),csrfKey=randomBytes(32).toString('base64url');
        let data:string;
        if(type==='hex')data=key.toString('hex');
        else if(type==='bundle'){
          const keyId=hash(JSON.stringify(['dreamproxy-pq-install-v2',id,audience,origin,encryptionKey,csrfKey])).digest('base64url');
          data=JSON.stringify({version:2,clientId:id,issuer:audience,publicOrigin:origin,keyId,encryptionKey,csrfKey});
        }else{
          const signingKey=await exportJWK((await generateKeyPair('EdDSA',{extractable:true})).privateKey);
          data=JSON.stringify({version:1,keyId:await calculateJwkThumbprint(signingKey),signingKey,encryptionKey,csrfKey});
        }
        fs.writeFileSync(kekFile,data+'\n',{mode:0o600});
        env['PQC_'+side+'_KEK_FILE']=kekFile;
      }
      return {dir,env,anchor,fingerprint,file,state,kekFile};
    }finally{operator.close();key.fill(0);}
  };
}

test('offline transition rejects unknown fields, inline secrets, paths in requests and invalid origins',async()=>{
  for(const request of [{},{version:1,origin,oldFingerprint:'a'.repeat(64),newFingerprint:'b'.repeat(64),kek:'never'},
    {version:1,origin,oldFingerprint:'a'.repeat(64),newFingerprint:'b'.repeat(64),path:'/example'},
    {version:1,origin:'http://app.invalid',oldFingerprint:'a'.repeat(64),newFingerprint:'b'.repeat(64)}])
    await assert.rejects(buildRootTransition(JSON.stringify(request),{}));
});

test('offline CLI verifies two independent provisioned stores, emits only public proof and never mutates files',linux,async t=>{
  const setup=await fixture(t),a=await setup('OLD','account'),b=await setup('NEW','hex');
  const env={...a.env,...b.env},body={version:1,origin,oldFingerprint:a.fingerprint,newFingerprint:b.fingerprint};
  const before=snapshot(a.dir);
  const command=fileURLToPath(new URL('../../src/scripts/pqc-root-transition.js',import.meta.url));
  const args=fs.existsSync(command)?[command]:['--import','tsx',command.slice(0,-3)+'.ts'];
  const invoke=(input:unknown)=>spawnSync(process.execPath,args,{env,input:JSON.stringify(input),encoding:'utf8'});
  const p=invoke(body);assert.equal(p.status,0);
  const proof=JSON.parse(p.stdout);
  assert.equal(p.stdout,canonicalJson(proof)+'\n');
  assert.deepEqual(Object.keys(proof).sort(),['version','issuer','origin','audience','expectedFingerprint','newFingerprint','issuedAt','expiresAt','oldSignature','newSignature'].sort());
  assert.equal(proof.expiresAt-proof.issuedAt,1800);
  await verifyTransition(proof,a.anchor,b.anchor,origin,sso);
  await assert.rejects(verifyTransition(proof,a.anchor,b.anchor,origin,sso,proof.expiresAt));
  for(const patch of [{origin:'https://other.invalid'},{oldFingerprint:b.fingerprint},{newFingerprint:a.fingerprint},{extra:'marker'}]){
    const denied=invoke({...body,...patch});
    assert.equal(denied.status,1);assert.equal(denied.stdout,'');assert.match(denied.stderr,/Root transition refused/);
    assert.doesNotMatch(denied.stderr,/marker|root-move-|privateDer|encryptionKey/);
  }
  await assert.rejects(buildRootTransition(JSON.stringify(body),{...env,...a.env,PQC_NEW_TRUST_FILE:a.file,PQC_NEW_STATE_DIRECTORY:a.state}));
  await assert.rejects(buildRootTransition(JSON.stringify(body),{...env,PQC_OLD_KEK_FILE:b.kekFile}));
  assert.deepEqual(snapshot(a.dir),before);
  fs.chmodSync(b.kekFile,0o644);
  await assert.rejects(buildRootTransition(JSON.stringify(body),env));
  fs.chmodSync(b.kekFile,0o600);
  fs.writeFileSync(b.kekFile,randomBytes(32).toString('hex'));
  await assert.rejects(buildRootTransition(JSON.stringify(body),env));
});

test('both approved application bundle layouts work, malformed metadata or unknown input fails',linux,async t=>{
  const setup=await fixture(t),a=await setup('OLD','migrated'),b=await setup('NEW','bundle');
  const env={...a.env,...b.env},text=JSON.stringify({version:1,origin,oldFingerprint:a.fingerprint,newFingerprint:b.fingerprint});
  const result=await buildRootTransition(text,env);
  await verifyTransition(result,a.anchor,b.anchor,origin,sso);
  const bundle=JSON.parse(fs.readFileSync(b.kekFile,'utf8'));
  for(const change of [{...bundle,clientId:'other'},{...bundle,version:3},{...bundle,extra:true},{...bundle,csrfKey:bundle.encryptionKey},{encryptionKey:bundle.encryptionKey}]){
    fs.writeFileSync(b.kekFile,JSON.stringify(change));
    await assert.rejects(buildRootTransition(text,env));
  }
});

test('offline proof refuses cross-issuer, mismatched deployment and cross-SSO transitions',linux,async t=>{
  for(const [id,audience] of [['another',sso],['board','https://second.invalid'],['board',sso]]){
    const setup=await fixture(t),a=await setup('OLD','account'),b=await setup('NEW','account',id,audience);
    if(id==='board'&&audience===sso)fs.copyFileSync(path.join(a.state,'provision-complete.json'),path.join(b.state,'provision-complete.json'));
    await assert.rejects(buildRootTransition(JSON.stringify({version:1,origin,oldFingerprint:a.fingerprint,newFingerprint:b.fingerprint}),{...a.env,...b.env}));
  }
});
