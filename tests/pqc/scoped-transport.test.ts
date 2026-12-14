import assert from 'node:assert/strict';
import test from 'node:test';
import fs from 'node:fs';
import vm from 'node:vm';
import ts from 'typescript';
import { MAX_SIGNED_CHALLENGE_BYTES } from '../../src/pqc/schema.js';

// Mock only the certificate reader and socket dispatcher. Exercise the two
// operator allow-lists without opening sockets or involving a live identity.
function fixture(source: string) {
  const input = fs.readFileSync(new URL('../../src/' + source, import.meta.url), 'utf8');
  const compiled = ts.transpileModule(input, {compilerOptions:{module:ts.ModuleKind.CommonJS,target:ts.ScriptTarget.ES2022}}).outputText;
  const calls: string[] = [];
  const guard = (ok: unknown) => { if (!ok) throw Error('transport refused'); };
  const exports: Record<string, (...args:any[])=>any> = {};
  vm.runInNewContext(compiled, {exports,Buffer,Headers,AbortSignal,URL,Date,process:{env:{}},
    require(name:string) {
      if (name==='undici') return {
        Agent: class { async close(){} },
        fetch: async (url:string,init:RequestInit) => {
          calls.push(url);
          assert.equal(init.credentials,'omit');
          assert.ok(init.redirect==='manual'||init.redirect==='error');
          return new Response();
        },
      };
      if (name==='node:crypto') return {
        X509Certificate: class { validFrom='2000-01-01';validTo='2100-01-01';ca=false;checkPrivateKey(){return true;} },
        createPrivateKey:()=>({}),
      };
      if (name.endsWith('/schema.js')) return {MAX_SIGNED_CHALLENGE_BYTES};
      if (name.endsWith('/errors.js')||name==='./attestation.js') return {requirePqc:guard,need:guard};
      return {};
    },
  });
  return {calls,exports};
}
for (const source of ['pqc/operatorTransport.ts','ops/attestationRuntime.ts']) {
  test(source+' admits signed requests only on previously pinned challenge addresses',async t=>{
    const {calls,exports}=fixture(source), origin='https://one.invalid';
    const cert='-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----',key=Buffer.from('synthetic');
    const transport=source.startsWith('pqc/')?exports.lazyOperatorTransport!(async()=>({cert,key,origins:[origin],dispose(){}}))
      :exports.operatorTransport!([origin],cert,key);
    t.after(()=>transport.close());
    const post=(path:string,type:string,body='test',method='POST')=>transport.request(path,{method,headers:{'content-type':type},body});
    const challenge=origin+'/pq-directory/v1/challenge',readiness=origin+'/pq-directory/v1/readiness';
    await post(challenge,'application/jose');
    await post(challenge,'application/json');
    await post(readiness,'application/jose');
    await assert.rejects(post(challenge,'application/jose','x'.repeat(MAX_SIGNED_CHALLENGE_BYTES+1)));
    await assert.rejects(post(challenge,'application/jose','test','GET'));
    await assert.rejects(post(challenge,'application/jwt'));
    await assert.rejects(post(readiness,'application/json'));
    await assert.rejects(post(challenge.replace('one.invalid','elsewhere.invalid'),'application/jose'));
    await assert.rejects(post(challenge.replace('v1','v2'),'application/jose'));
    await assert.rejects(post(challenge+'?x','application/jose'));
    await assert.rejects(post(origin+'/backchannel/access-state/v2','application/jose'));
    assert.deepEqual(calls,[challenge,challenge,readiness]);
  });
}
