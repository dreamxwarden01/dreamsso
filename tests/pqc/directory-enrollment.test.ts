import assert from 'node:assert/strict';
import test from 'node:test';
import { EventEmitter } from 'node:events';
import type { Redis } from 'ioredis';
import type https from 'node:https';
import { material } from './fixtures.js';
import {
  EnrollmentError, parseDirectoryRoot, parseReview, resolvePin, issueReview, readReview, checkReviewBudget,
} from '../../src/directoryEnrollment.js';
import {
  validateDirectoryOrigin, directoryRootUrl, createDirectoryTransport, DirectoryTransportError, fetchDirectoryRoot,
} from '../../src/directoryTransport.js';

const issuer='https://login.example.invalid', hostname='app.example.invalid',origin='https://'+hostname;
const uri=origin+'/pq-directory/v2/jwks',id='synthetic',actor={sid:'local-session',userSub:'admin'};
const review={id,hostname,actor,issuer,
  directory:{mode:'uri',jwks_uri:uri}};
const noIdentity=async()=>null;
const validIdentity=async()=>({cert:'synthetic-client',key:'synthetic-key'});
function storage() {
  const values=new Map<string,string>();
  const api = {
    async get(name:string){return values.get(name)??null;},
    async set(name:string,value:string,ttl:string,seconds:number,condition:string){
      assert.equal(ttl,'EX');assert.equal(seconds,43200);assert.equal(condition,'NX');
      if(values.has(name))return null;values.set(name,value);return 'OK';
    },
    async eval(script:string,n:number,name:string,raw?:string,next?:string){
      assert.equal(n,1);
      if(script.includes('INCR')){
        const count=Number(values.get(name)??0)+1;values.set(name,String(count));return count;
      }
      assert.ok(script.includes('KEEPTTL'));
      if(!next||values.get(name)!==raw)return 0;
      values.set(name,next);return 1;
    },
  };
  return {values,api:api as unknown as Redis};
}
test('directory enrollment accepts only one public ML-DSA-87 anchor bound to the selected client',async()=>{
 const pair=await material(),key=pair.directoryPublic;
 const {kty,alg,pub}=key,expected={issuer:id,epoch:'1',publicKey:key};
 for(const doc of [key,{kty,alg,pub},{keys:[key]},{issuer:id,anchor_epoch:'1',keys:[key]}])
  assert.deepEqual(parseDirectoryRoot(doc,id),expected);
 for(const doc of [null,{},[],{keys:[]},{keys:[key,key]},{keys:[pair.operationalPublic]},pair.operationalPublic,
  {issuer:'other',anchor_epoch:'1',keys:[key]},{issuer:id,anchor_epoch:'2',keys:[key]},
  {keys:[key],unknown:true},{...key,use:'enc'},{...key,pub:pub+'='},{...key,kid:'wrong'}])
  assert.throws(()=>parseDirectoryRoot(doc,id),EnrollmentError);
 for(const field of ['priv','d','p','q','dp','dq','qi','oth','k','seed','privateDer','privateKey']){
  assert.throws(()=>parseDirectoryRoot({...key,[field]:'sensitive-marker'},id),e=>
    e instanceof EnrollmentError&&!JSON.stringify(e).includes('sensitive-marker'));
 }
});
test('directory bootstrap restricts origin, path, TLS scope and credentials before network I/O',async()=>{
 for(const host of [origin,'https://internal.local','https://intranet','https://standalone.example.org'])
   validateDirectoryOrigin(host,issuer);
 for(const denied of [issuer,'http://'+hostname,'https://127.0.0.1',origin+'/path',origin+':443','https://localhost',
  'https://user@'+hostname,'https://[::1]','https://host.localhost'])
  assert.throws(()=>validateDirectoryOrigin(denied,issuer));
 assert.equal(directoryRootUrl(origin,origin+'/.well-known/pq-root.json'),origin+'/.well-known/pq-root.json');
 for(const denied of [undefined,'http://'+hostname+'/k',origin+'//key',origin+'/a/../b',uri+'?',uri+'#v',
  origin+'/a%2fb',origin+'/a\\b','https://elsewhere.example.invalid/k',origin+':443/k'])
  assert.throws(()=>directoryRootUrl(origin,denied));
 let calls=0;
 const transport=createDirectoryTransport(origin,async()=>{calls++;return validIdentity();});
 const good={method:'POST',redirect:'manual' as const,credentials:'omit' as const,headers:{accept:'application/jose','content-type':'application/jose'},body:'SYNTHETIC'};
 for(const patch of [{body:'x'.repeat(17000)},{method:'GET'},{redirect:'follow'},{headers:{...good.headers,Authorization:'not-forwarded'}}])
  await assert.rejects(transport(origin+'/pq-directory/v1/challenge',{...good,...patch}),DirectoryTransportError);
 for(const url of [origin+'/unrelated',uri,'https://external.example.org/pq-directory/v1/challenge'])
  await assert.rejects(transport(url,good),DirectoryTransportError);
 assert.equal(calls,0);
});
test('a terminal DNS result, malformed address or broken enabled mTLS sends no client credentials',async()=>{
 const valid={family:4,address:'1.1.1.1'};
 let calls=0;
 for(const answers of [[],[valid,{family:4,address:'169.254.169.254'}],[valid,{family:6,address:'fe80::123'}],
  [valid,{family:6,address:'::ffff:192.168.0.1'}],[{family:6,address:'1.1.1.1'}],Array(33).fill(valid)]){
  await assert.rejects(fetchDirectoryRoot(origin,uri,async()=>{calls++;return validIdentity();},
    {lookupHost:async()=>answers}),e=>e instanceof DirectoryTransportError && e.issue==='address');
 }
 assert.equal(calls,0);
 await assert.rejects(fetchDirectoryRoot(origin,uri,async()=>{throw Error();},{lookupHost:async()=>[valid]}),
   e=>e instanceof DirectoryTransportError&&e.issue==='mtls');
});
test('transport pins a private or public address on every new socket and rejects unsafe responses',async()=>{
 const answers=[{address:'1.1.1.1',family:4},{address:'10.0.0.5',family:4}];
 let lookups=0,requests=0,status=200,challenge=false,type='application/json',body='{"keys":[]}';
 const request=((url:URL,options:any,respond:any)=>{
  requests++;
  assert.equal(url.origin,origin);assert.equal(options.servername,hostname);assert.equal(options.agent,false);
  assert.equal(options.rejectUnauthorized,true);assert.equal(options.cert,'synthetic-client');
  assert.equal(options.headers.Authorization,undefined);assert.equal(options.headers.Cookie,undefined);
  options.lookup(hostname,{},(err:any,ip:string,family:number)=>{
   assert.ifError(err);assert.equal(ip,answers[(requests-1)%2].address);assert.equal(family,4);
  });
  const req=Object.assign(new EventEmitter(),{destroy(){},end(){
   const res=Object.assign(new EventEmitter(),{headers:{'content-type':type,'cf-mitigated':challenge?'challenge':undefined},
     statusCode:status,complete:true});respond(res);res.emit('data',Buffer.from(body));res.emit('end');
  }});
  return req;
 }) as unknown as typeof https.request;
 const deps={lookupHost:async()=>[answers[(lookups++)%2]],request};
 const get=()=>fetchDirectoryRoot(origin,uri,validIdentity,deps);
 assert.deepEqual(await get(),{keys:[]});assert.deepEqual(await get(),{keys:[]});
 status=302;await assert.rejects(get(),e=>e instanceof DirectoryTransportError&&e.issue==='redirect');
 status=403;challenge=true;await assert.rejects(get(),e=>e instanceof DirectoryTransportError&&e.issue==='challenge');
 status=200;challenge=false;type='text/html';await assert.rejects(get(),DirectoryTransportError);
 type='application/json';body=' '.repeat(16500);await assert.rejects(get(),DirectoryTransportError);
 type='application/jose';body='REPLY';
 const client=createDirectoryTransport(origin,validIdentity,deps);
 for(const path of ['/pq-directory/v1/challenge','/pq-directory/v1/readiness']){
  const response=await client(origin+path,{method:'POST',redirect:'manual',credentials:'omit',headers:{'content-type':'application/jose',accept:'application/jose'},body:'SYNTHETIC'});
  assert.equal(await response.text(),'REPLY');
 }
 assert.equal(lookups,8);assert.equal(requests,8);
});
test('a URL preview saves the exact fetched root once and binds only the actor, client and source',async t=>{
 const {api,values}=storage(),pair=await material();
 const parsed=parseReview(review),pin=await resolvePin(parsed,noIdentity,async()=>({keys:[pair.directoryPublic]}));
 const issued=await issueReview(api,parsed,pin);
 const record=JSON.stringify([...values]);
 for(const text of [actor.sid,issued.ticket,uri])assert.ok(!record.includes(text));
 const request={...review,directory:{...review.directory,ticket:issued.ticket}};
 const confirmed=parseReview(request,true);
 for(const patch of [{id:'other'},{actor:{...actor,sid:'different'}},{actor:{...actor,userSub:'other'}},
  {directory:{...request.directory,jwks_uri:origin+'/modified'}}])
  await assert.rejects(readReview(api,parseReview({...request,...patch},true)),EnrollmentError);
 const first=await readReview(api,confirmed), second=await readReview(api,confirmed);
 assert.deepEqual(first.pin,pin);
 await assert.rejects(first.assertCurrent(),EnrollmentError);
 const results=await Promise.allSettled([first.claim(),second.claim()]);
 assert.equal(results.filter(x=>x.status==='fulfilled').length,1);
 await first.assertCurrent();assert.equal((await readReview(api,confirmed)).used,true);
 t.mock.method(Date,'now',()=>Date.parse('2100-01-01'));
 await assert.rejects(readReview(api,confirmed),EnrollmentError);
 await assert.rejects(first.assertCurrent(),EnrollmentError);
});
test('pasted and fetched roots converge without fetching a pasted source, and repeated reviews are bounded',async()=>{
 const {api}=storage(),key=(await material()).directoryPublic;
 let requests=0;
 const fetch=async()=>{requests++;return {keys:[key]};};
 const direct=await resolvePin(parseReview({...review,directory:{mode:'paste',jwks:key}},true),noIdentity,fetch);
 assert.equal(requests,0);assert.deepEqual(direct,await resolvePin(parseReview(review),noIdentity,fetch));
 assert.equal(requests,1);
 for(let i=0;i<30;i++)await checkReviewBudget(api,actor.userSub);
 await assert.rejects(checkReviewBudget(api,actor.userSub),EnrollmentError);
});

test('actual mutual TLS verifies the registered hostname and sends only the directory client identity',async t=>{
 const {createServer,request}=await import('node:https');
 const {webcrypto,KeyObject}=await import('node:crypto');
 await import('reflect-metadata');
 const x509=await import('@peculiar/x509');
 const algorithm={name:'ECDSA',namedCurve:'P-384',hash:'SHA-384'};
 const make=async(extractable:boolean)=>await webcrypto.subtle.generateKey(algorithm,extractable,['sign','verify']) as CryptoKeyPair;
 const root=await make(false),validity={notBefore:new Date(Date.now()-60000),notAfter:new Date(Date.now()+3600000)};
 const ca=await x509.X509CertificateGenerator.createSelfSigned({...validity,name:'CN=Directory fixture',serialNumber:'01',
   keys:root,signingAlgorithm:algorithm,extensions:[new x509.BasicConstraintsExtension(true,0,true)]},webcrypto as unknown as Crypto);
 async function leaf(server:boolean){
  const pair=await make(true);
  const cert=await x509.X509CertificateGenerator.create({...validity,subject:'CN='+(server?'Server':'Directory sender'),issuer:ca.subject,
    serialNumber:server?'02':'03',publicKey:pair.publicKey,signingKey:root.privateKey,signingAlgorithm:algorithm,extensions:[
      new x509.BasicConstraintsExtension(false,undefined,true),
      new x509.ExtendedKeyUsageExtension([server?x509.ExtendedKeyUsage.serverAuth:x509.ExtendedKeyUsage.clientAuth]),
      ...(server?[new x509.SubjectAlternativeNameExtension([{type:'dns',value:hostname}])]:[]),
    ]},webcrypto as unknown as Crypto);
  return {key:KeyObject.from(pair.privateKey).export({type:'pkcs8',format:'pem'}).toString(),cert:cert.toString('pem')};
 }
 const client=await leaf(false),rootCert=ca.toString('pem');
 let count=0;
 const server=createServer({...await leaf(true),requestCert:true,rejectUnauthorized:false,ca:rootCert},(req,res)=>{
   count++;
   if(count===1){
     assert.equal(req.socket.authorized,true);
     assert.equal(req.socket.getPeerCertificate().subject.CN,'Directory sender');
   }else assert.equal(req.socket.getPeerCertificate().subject,undefined);
   assert.equal(req.headers.cookie,undefined);assert.equal(req.headers.authorization,undefined);
   assert.equal(req.url,'/pq-directory/v2/jwks');
   res.writeHead(200,{'content-type':'application/json'});res.end('{"keys":[]}');
 });
 await new Promise<void>((resolve,reject)=>{server.once('error',reject);server.listen(0,'127.0.0.1',resolve);});
 t.after(()=>{server.closeAllConnections();server.close();});
 const address=server.address();assert.ok(address&&typeof address!=='string');
 // The fixture only replaces socket routing and the trust store. SNI and TLS
 // verification still use the actual requested hostname and both certificates.
 const deps={lookupHost:async()=>[{address:'10.20.0.41',family:4}],
  request:((url:URL,opts:https.RequestOptions,reply:any)=>request(url,{...opts,ca:rootCert,port:address.port,
    lookup:(_hostname,_options,cb)=>cb(null,'127.0.0.1',4)},reply)) as typeof https.request};
 assert.deepEqual(await fetchDirectoryRoot(origin,uri,async()=>client,deps),{keys:[]});
 const wrong='https://other.example.invalid';
 await assert.rejects(fetchDirectoryRoot(wrong,wrong+'/pq-directory/v2/jwks',async()=>client,deps),
   error=>error instanceof DirectoryTransportError && error.issue==='tls');
 for(const [ip,family] of [['192.168.3.2',4],['172.20.1.2',4],['fd80::10',6]] as const){
   const privateDns={...deps,lookupHost:async()=>[{address:ip,family}]};
   assert.deepEqual(await fetchDirectoryRoot(origin,uri,noIdentity,privateDns),{keys:[]});
 }
 await assert.rejects(fetchDirectoryRoot(wrong,wrong+'/pq-directory/v2/jwks',noIdentity,deps),
   error=>error instanceof DirectoryTransportError && error.issue==='tls');
 assert.equal(count,4);
});

test('managed directory transport identifies incomplete responses after receiving headers',async()=>{
 for(const terminal of ['aborted','error','end']){
  const request=((_:URL,_options:any,respond:any)=>Object.assign(new EventEmitter(),{destroy(){},end(){
    const response=Object.assign(new EventEmitter(),{headers:{'content-type':'application/jose'},statusCode:200,complete:false});
    respond(response);
    response.emit('data',Buffer.from('partial'));
    response.emit(terminal,new Error('synthetic reset'));
  }})) as unknown as typeof https.request;
  const client=createDirectoryTransport(origin,validIdentity,{request,lookupHost:async()=>[{address:'10.0.0.5',family:4}]});
  await assert.rejects(client(origin+'/pq-directory/v1/challenge',{method:'POST',redirect:'manual',credentials:'omit',
    headers:{'content-type':'application/jose',accept:'application/jose'},body:'SYNTHETIC'}),
    e=>e instanceof DirectoryTransportError&&e.issue==='body');
 }
});
