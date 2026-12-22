import https from 'node:https';
import { isIP } from 'node:net';
import { lookup } from 'node:dns/promises';
import type { LookupAddress } from 'node:dns';
import ipaddr from 'ipaddr.js';
import { normalizeHostname } from './clientNormalize.js';
import { publicAddress } from './appIconFetch.js';
import type { outboundIdentity } from './mtls.js';
import { MAX_DIRECTORY_TOKEN_BYTES } from './pqc/schema.js';
import { MAX_READINESS_TOKEN_BYTES } from './pqc/readiness.js';

export const ROOT_JWKS_PATH = '/pq-directory/v2/jwks';
const MAX_ROOT_BYTES = 16 * 1024;
const MAX_TIME_MS = 10_000;
type Identity = Awaited<ReturnType<typeof outboundIdentity>>;
type Dependencies = {
  lookupHost?: (name: string) => Promise<LookupAddress[]>;
  request?: typeof https.request;
};
type TransportIssue = 'origin'|'address'|'request'|'mtls'|'tls'|'unavailable'|'timeout'|'format'|'size'|'challenge'|'redirect'|'body';
export class DirectoryTransportError extends Error {
  constructor(readonly issue: TransportIssue, readonly status?: number) { super('Directory transport unavailable.'); }
}
function check(condition: unknown, issue: TransportIssue): asserts condition {
  if (!condition) throw new DirectoryTransportError(issue);
}
function endpoint(origin: string, uri: string, method: 'POST'|'GET'): URL {
  let url: URL;
  try { url = new URL(uri); } catch { throw new DirectoryTransportError('origin'); }
  const host = url.hostname;
  check(url.protocol==='https:' && !url.port && !isIP(host) && !normalizeHostname(host).error &&
    host!=='localhost' && !host.endsWith('.localhost') && host.length<=253 && host.split('.').every(label=>label.length<=63), 'origin');
  check(url.origin === origin && uri === origin + url.pathname && uri.length <= 1000, 'origin');
  // This sender can present the SSO client certificate. Never accept an arbitrary
  // method, embedded credentials, non-canonical path, redirect, or encoded path.
  if (method === 'POST') {
    check(['/pq-directory/v1/challenge','/pq-directory/v1/readiness'].includes(url.pathname), 'request');
  } else {
    check(/^\/[a-zA-Z0-9_.~-]+(?:\/[a-zA-Z0-9_.~-]+)*$/.test(url.pathname), 'origin');
  }
  return url;
}
export function validateDirectoryOrigin(origin:string, issuer:string): void {
  endpoint(origin,origin + ROOT_JWKS_PATH,'GET');
  const base = new URL(issuer);
  check(base.protocol === 'https:' && base.origin !== origin, 'origin');
}

// Only the administrator's directory endpoint permits split-horizon DNS.
// Other URL fetchers, including icons, retain their public-only policy.
function directoryAddress(value:string) {
  const range=ipaddr.parse(value).range();
  return range==='private' || range==='uniqueLocal' || publicAddress(value);
}
export function directoryRootUrl(origin:string, uri:unknown): string {
  check(typeof uri === 'string','origin');
  return endpoint(origin,uri,'GET').href;
}

async function withDeadline<T>(work: Promise<T>, signal: AbortSignal): Promise<T> {
  if(signal.aborted) throw new DirectoryTransportError('timeout');
  let cancel!:()=>void;
  const interrupted = new Promise<never>((_,reject) => {
    cancel = () => reject(new DirectoryTransportError('timeout'));
    signal.addEventListener('abort',cancel,{once:true});
  });
  try { return await Promise.race([work, interrupted]); }
  finally { signal.removeEventListener('abort',cancel); }
}
function safeError(error: unknown) {
  if (error instanceof DirectoryTransportError) return error;
  const code = (error as NodeJS.ErrnoException)?.code ?? '';
  return new DirectoryTransportError(/CERT|TLS|VERIFY|SELF_SIGNED/.test(code) ? 'tls' : 'unavailable');
}

async function fetchPinned(origin:string, uri:string, getIdentity:typeof outboundIdentity,
  post: {body:string; signal?:AbortSignal|null}|null, deps:Dependencies):Promise<string> {
  const method = post ? 'POST' : 'GET', url = endpoint(origin,uri,method);
  const signal = AbortSignal.any([AbortSignal.timeout(MAX_TIME_MS),...(post?.signal?[post.signal]:[])]);
  const limit = post ? MAX_DIRECTORY_TOKEN_BYTES : MAX_ROOT_BYTES;
  const dns = deps.lookupHost ?? (host=>lookup(host,{all:true,verbatim:true}));
  try {
    check(!signal.aborted,'timeout');
    const addresses = await withDeadline(dns(url.hostname),signal);
    check(addresses.length && addresses.length<=32 && addresses.every(row=>
      isIP(row.address)===row.family && [4,6].includes(row.family) && !row.address.includes('%') && directoryAddress(row.address)),'address');
    const address = addresses.find(a=>a.family===4) ?? addresses[0]!;
    const identity = await withDeadline(getIdentity().catch(()=>{throw new DirectoryTransportError('mtls');}),signal);
    check(identity===null || (identity?.key && identity.cert),'mtls');
    check(!signal.aborted,'timeout');
    return await send(url,address,identity,post?.body,limit,signal,deps.request ?? https.request);
  } catch(error) { throw safeError(error); }
}

function send(url:URL,address:LookupAddress,identity:Identity,body:string|undefined,limit:number,signal:AbortSignal,request:typeof https.request) {
  return new Promise<string>((resolve,reject)=>{
    let completed=false;
    const fail=(error:unknown)=>{
      if(completed)return;
      completed=true;
      req.destroy();
      reject(signal.aborted ? new DirectoryTransportError('timeout') : safeError(error));
    };
    const post = body !== undefined;
    const req=request(url,{
      method:post?'POST':'GET',agent:false,signal,maxHeaderSize:16384,...(identity?{cert:identity.cert,key:identity.key}:{}),
      servername:url.hostname,minVersion:'TLSv1.2',rejectUnauthorized:true,family:address.family,
      lookup:(_host,_opts,done)=>done(null,address.address,address.family),
      headers:{Accept:post?'application/jose':'application/json, application/jwk-set+json', 'Accept-Encoding':'identity',
        ...(post?{'Content-Type':'application/jose','Content-Length':Buffer.byteLength(body!)}:{})},
    },res=>{
      const interrupted=()=>fail(new DirectoryTransportError('body'));
      res.once('aborted',interrupted);
      res.once('error',interrupted);
      const status=res.statusCode ?? 0, type=res.headers['content-type']?.split(';')[0]?.trim().toLowerCase();
      if (String(res.headers['cf-mitigated']??'').toLowerCase()==='challenge')return fail(new DirectoryTransportError('challenge',status));
      if (status!==200)return fail(new DirectoryTransportError(status>=300&&status<400?'redirect':'unavailable',status));
      if (res.headers['content-encoding'] && res.headers['content-encoding']!=='identity' ||
          (post?type!=='application/jose':!['application/json','application/jwk-set+json'].includes(type??'')))
        return fail(new DirectoryTransportError('format'));
      const length=Number(res.headers['content-length']);
      if (Number.isFinite(length) && length>limit)return fail(new DirectoryTransportError('size'));
      const chunks: Buffer[]=[]; let size=0;
      res.on('data',(chunk:Buffer)=>{
        if(completed)return;
        size+=chunk.length;
        if(size>limit)return fail(new DirectoryTransportError('size'));
        chunks.push(chunk);
      });
      res.once('end',()=>{
        if(completed)return;
        if(!res.complete || !size || signal.aborted)return interrupted();
        let text:string;
        try {text=new TextDecoder('utf8',{fatal:true}).decode(Buffer.concat(chunks,size));}
        catch {return fail(new DirectoryTransportError('format'));}
        completed=true; resolve(text);
      });
    });
    req.once('error',fail);
    req.end(body);
  });
}

export async function fetchDirectoryRoot(origin:string,uri:string,getIdentity:typeof outboundIdentity,deps:Dependencies={}):Promise<unknown>{
  const text=await fetchPinned(origin,uri,getIdentity,null,deps);
  try {return JSON.parse(text);}catch {throw new DirectoryTransportError('format');}
}
/** The business transport never accepts a caller-supplied header or a URL
 * outside the configured, origin-pinned directory protocol. */
export function createDirectoryTransport(origin:string,getIdentity:typeof outboundIdentity,deps:Dependencies={}){
  return async(url:string,init:RequestInit):Promise<Response>=>{
    const headers=new Headers(init.headers);
    check(init.method==='POST' && init.redirect==='manual' && init.credentials==='omit' &&
      headers.get('content-type')==='application/jose' && headers.get('accept')==='application/jose' &&
      typeof init.body==='string' && init.body.length>0 && Buffer.byteLength(init.body)<=MAX_READINESS_TOKEN_BYTES,'request');
    for(const name of headers.keys())check(['content-type','accept'].includes(name),'request');
    const body=await fetchPinned(origin,url,getIdentity,{body:init.body,signal:init.signal},deps);
    return new Response(body,{status:200,headers:{'content-type':'application/jose','cache-control':'no-store'}});
  };
}
