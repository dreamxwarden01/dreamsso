import https from 'node:https';
import { isIP } from 'node:net';
import { lookup as systemLookup } from 'node:dns/promises';
import type { LookupAddress } from 'node:dns';
import ipaddr from 'ipaddr.js';
import { publicHttpsUrl } from './appDisplay.js';
import { AppIconError } from './appIconErrors.js';
import { normalizeAppIcon } from './appIconImage.js';

export const ICON_NETWORK_DEADLINE_MS=12000;
export const ICON_DOWNLOAD_LIMIT=1024*1024;
export interface IconResponse {status:number;headers:Record<string,string|undefined>;body:Buffer;url:string}
export interface IconFetchDependencies {
  lookup?:(host:string)=>Promise<LookupAddress[]>;
  request?:(url:URL,address:LookupAddress,timeoutMs:number,maxBytes:number,signal?:AbortSignal)=>Promise<IconResponse>;
  normalize?:(input:Buffer,contentType?:string)=>Promise<Buffer>;
  now?:()=>number;
  deadlineMs?:number;
}
export function publicAddress(value:string):boolean {
  try {
    const address=ipaddr.parse(value);
    if(address.range()!=='unicast')return false;
    return address.kind()==='ipv4'||(address as ipaddr.IPv6).match(ipaddr.parse('2000::') as ipaddr.IPv6,3);
  }catch{return false;}
}
function networkError(error:unknown):AppIconError {
  if(error instanceof AppIconError)return error;
  const code=error&&typeof error==='object'&&'code'in error?String(error.code):'';
  if(['CERT_HAS_EXPIRED','DEPTH_ZERO_SELF_SIGNED_CERT','SELF_SIGNED_CERT_IN_CHAIN','UNABLE_TO_VERIFY_LEAF_SIGNATURE','ERR_TLS_CERT_ALTNAME_INVALID','UNABLE_TO_GET_ISSUER_CERT_LOCALLY'].includes(code))return new AppIconError('tls_error');
  return new AppIconError('connection_failed');
}
/** No global agent, proxy, cookies, credentials or S2S certificate. DNS is pinned
 * into this one socket and TLS still verifies the original hostname. */
export function requestPinnedIcon(url:URL,address:LookupAddress,timeoutMs:number,maxBytes:number,signal?:AbortSignal):Promise<IconResponse> {
  return new Promise((resolve,reject)=>{
    let done=false,bytes=0,chunks:Buffer[]=[];let response:import('node:http').IncomingMessage|undefined;
    const finish=(error?:unknown,result?:IconResponse)=>{
      if(done)return;done=true;clearTimeout(timer);signal?.removeEventListener('abort',abort);
      if(error){chunks=[];response?.destroy();request.destroy();reject(networkError(error));}else resolve(result!);
    };
    const abort=()=>finish(new AppIconError('fetch_interrupted'));
    const request=https.request(url,{method:'GET',agent:false,servername:url.hostname,maxHeaderSize:16384,
      headers:{Accept:'image/*,text/html;q=0.5','Accept-Encoding':'identity','User-Agent':'DreamSSO-AppIcon/1'},
      lookup:(_host,options,callback)=>{
        if((options as {all?:boolean}).all)(callback as unknown as (error:null,addresses:LookupAddress[])=>void)(null,[address]);
        else callback(null,address.address,address.family);
      },
    },res=>{
      response=res;
      res.once('aborted',()=>finish(new AppIconError('connection_failed')));
      res.once('error',error=>finish(error));
      const headers:Record<string,string|undefined>={};for(const [key,value] of Object.entries(res.headers))headers[key]=Array.isArray(value)?value.join(','):value;
      if(res.statusCode!==200){res.resume();finish(undefined,{status:res.statusCode||0,headers,body:Buffer.alloc(0),url:url.href});request.destroy();return;}
      const length=Number(headers['content-length']);if(Number.isFinite(length)&&length>maxBytes){finish(new AppIconError('response_too_large'));return;}
      res.on('data',(part:Buffer)=>{if(done)return;bytes+=part.length;if(bytes>maxBytes){finish(new AppIconError('response_too_large'));return;}chunks.push(part);});
      res.once('end',()=>{if(!res.complete){finish(new AppIconError('connection_failed'));return;}finish(undefined,{status:res.statusCode||0,headers,body:Buffer.concat(chunks,bytes),url:url.href});});
    });
    const timer=setTimeout(()=>finish(new AppIconError('timeout')),Math.max(1,timeoutMs));timer.unref();
    request.once('error',error=>finish(error));
    if(signal?.aborted){abort();return;}signal?.addEventListener('abort',abort,{once:true});request.end();
  });
}
async function deadline<T>(work:Promise<T>,milliseconds:number):Promise<T>{
  let timer:NodeJS.Timeout|undefined;
  try{return await Promise.race([work,new Promise<never>((_,reject)=>{timer=setTimeout(()=>reject(new AppIconError('timeout')),Math.max(1,milliseconds));timer.unref();})]);}
  finally{if(timer)clearTimeout(timer);}
}
function responseError(response:IconResponse):AppIconError|null {
  if(response.headers['cf-mitigated']?.trim().toLowerCase()==='challenge')return new AppIconError('cloudflare_challenge',response.status);
  if(response.status===200)return null;
  const code=({401:'http_unauthorized',403:'http_forbidden',404:'http_not_found',429:'http_rate_limited'} as Record<number,string>)[response.status]||'http_error';
  return new AppIconError(code,response.status);
}
export function createIconFetcher(deps:IconFetchDependencies={}) {
  const lookup=deps.lookup||((host:string)=>systemLookup(host,{all:true,verbatim:true}));
  const request=deps.request||requestPinnedIcon,normalize=deps.normalize||normalizeAppIcon,now=deps.now||Date.now;
  const budget=deps.deadlineMs??ICON_NETWORK_DEADLINE_MS;
  if(!Number.isFinite(budget)||budget<=0||budget>ICON_NETWORK_DEADLINE_MS)throw new TypeError('Invalid icon fetch deadline');
  async function fetchUrl(input:string,end:number,signal?:AbortSignal,maxBytes=ICON_DOWNLOAD_LIMIT):Promise<IconResponse> {
    const initial=publicHttpsUrl(input);let url=initial;
    for(let redirect=0;redirect<=3;redirect++){
      if(signal?.aborted)throw new AppIconError('fetch_interrupted');
      if(now()>=end)throw new AppIconError('timeout');
      let addresses:LookupAddress[];
      try{addresses=await deadline(lookup(url.hostname),end-now());}catch(error){if(error instanceof AppIconError)throw error;throw new AppIconError('dns_failed');}
      if(!addresses.length)throw new AppIconError('dns_failed');
      if(addresses.length>32||addresses.some(a=>![4,6].includes(a.family)||isIP(a.address)!==a.family||!publicAddress(a.address)))throw new AppIconError('destination_blocked');
      if(signal?.aborted)throw new AppIconError('fetch_interrupted');
      if(now()>=end)throw new AppIconError('timeout');
      const result=await request(url,addresses[0],Math.max(1,end-now()),maxBytes,signal);
      if(result.headers['cf-mitigated']?.trim().toLowerCase()==='challenge')throw new AppIconError('cloudflare_challenge',result.status);
      if([301,302,303,307,308].includes(result.status)){
        if(redirect===3)throw new AppIconError('redirect_limit');
        let next:URL;try{next=publicHttpsUrl(new URL(result.headers.location||'',url).href);}catch{throw new AppIconError('redirect_blocked');}
        if(!result.headers.location||next.origin!==initial.origin)throw new AppIconError('redirect_blocked');
        url=next;continue;
      }
      const error=responseError(result);if(error)throw error;
      return result;
    }
    throw new AppIconError('redirect_limit');
  }
  return async function fetchIcon(source:string,custom:boolean,signal?:AbortSignal):Promise<Buffer>{
    const initial=publicHttpsUrl(source),end=now()+budget;
    if(custom){const response=await fetchUrl(initial.href,end,signal);return normalize(response.body,response.headers['content-type']);}
    let homeError:unknown;const candidates:string[]=[];
    try{
      const response=await fetchUrl(initial.href,end,signal,256*1024);
      if(/^image\//i.test(response.headers['content-type']||''))return await normalize(response.body,response.headers['content-type']);
      if(/^(?:text\/html|application\/xhtml\+xml)(?:;|$)/i.test(response.headers['content-type']||'')){
        for(const href of iconLinks(response.body.toString('utf8'))){
          try{const candidate=publicHttpsUrl(new URL(href,response.url).href);if(candidate.origin===initial.origin&&!candidates.includes(candidate.href))candidates.push(candidate.href);}catch{/* Ignore invalid document links, never relax the URL boundary. */}
          if(candidates.length===3)break;
        }
      }
    }catch(error){homeError=error;}
    for(const path of ['/favicon.ico','/favicon.svg']){const fallback=new URL(path,initial).href;if(!candidates.includes(fallback))candidates.push(fallback);}
    const failures:unknown[]=[];
    for(const candidate of candidates){
      if(signal?.aborted)throw new AppIconError('fetch_interrupted');
      if(now()>=end){failures.push(new AppIconError('timeout'));break;}
      try{const response=await fetchUrl(candidate,end,signal);return await normalize(response.body,response.headers['content-type']);}catch(error){failures.push(error);}
    }
    if(signal?.aborted)throw new AppIconError('fetch_interrupted');
    // Missing conventional favicon paths means discovery found no icon; there
    // was no configured URL for the administrator to fix. Preserve meaningful
    // challenge, transport and decoding diagnoses over a later fallback404.
    const all=[homeError,...failures].filter(Boolean);
    const challenge=all.find(error=>error instanceof AppIconError&&error.code==='cloudflare_challenge');
    if(challenge)throw challenge;
    const useful=(error:unknown)=>error && !(error instanceof AppIconError&&error.code==='http_not_found');
    const meaningful=failures.find(useful)||(useful(homeError)?homeError:null);
    throw meaningful||new AppIconError('no_icon_found',failures.length?404:undefined);
  };
}
function decodeAttribute(value:string):string{
  return value.replace(/&(?:amp|quot|apos|lt|gt|#\d+|#x[0-9a-f]+);/gi,token=>{
    const named:Record<string,string>={'&amp;':'&','&quot;':'"','&apos;':"'",'&lt;':'<','&gt;':'>'};
    if(named[token.toLowerCase()])return named[token.toLowerCase()];
    const hex=token[2]?.toLowerCase()==='x';const number=parseInt(token.slice(hex?3:2,-1),hex?16:10);
    return number>0&&number<=0x10ffff?String.fromCodePoint(number):'';
  });
}
/** Discovery only: no DOM, scripts or remote resources are executed. Every
 * extracted URL still passes the same HTTPS/origin/DNS boundary above. */
export function iconLinks(html:string):string[]{
  // This parser is discovery, not a browser. Every input character is scanned
  // a bounded number of times; malformed tags cannot trigger regex backtracking.
  const text=Buffer.from(html,'utf8').subarray(0,64*1024).toString('utf8');
  const folded=text.replace(/[A-Z]/g,char=>char.toLowerCase());
  const result:string[]=[];let cursor=0;
  while(cursor<text.length && result.length<8){
    const open=text.indexOf('<',cursor);if(open<0)break;cursor=open+1;
    if(text.startsWith('<!--',open)){const close=text.indexOf('-->',open+4);if(close<0)break;cursor=close+3;continue;}
    const kind=folded.slice(open+1,open+7);
    if(kind.startsWith('script')||kind.startsWith('style')){
      const name=kind.startsWith('script')?'script':'style',close=folded.indexOf('</'+name,open+1);
      if(close<0)break;const end=text.indexOf('>',close);if(end<0)break;cursor=end+1;continue;
    }
    if(folded.slice(open+1,open+5)!=='link'||!/[\s/>]/.test(text[open+5]||''))continue;
    const close=text.indexOf('>',open+5);if(close<0)break;cursor=close+1;
    if(close-open>1024)continue;
    const tag=text.slice(open+5,close),attrs:Record<string,string>={};let i=0;
    while(i<tag.length){
      while(i<tag.length&&/\s/.test(tag[i]))i++;
      if(!/[A-Za-z_:]/.test(tag[i]||'')){i++;continue;}
      const begin=i++;while(i<tag.length&&/[-A-Za-z0-9_:.]/.test(tag[i]))i++;
      const name=tag.slice(begin,i).toLowerCase();while(i<tag.length&&/\s/.test(tag[i]))i++;
      if(tag[i]!=='=')continue;i++;while(i<tag.length&&/\s/.test(tag[i]))i++;
      const quote=tag[i];let value:string;
      if(quote==='"'||quote==="'"){const valueStart=++i,end=tag.indexOf(quote,i);if(end<0)break;value=tag.slice(valueStart,end);i=end+1;}
      else{const valueStart=i;while(i<tag.length&&!/[\s"'=<>`]/.test(tag[i]))i++;value=tag.slice(valueStart,i);if(i===valueStart)i++;}
      attrs[name]=decodeAttribute(value);
    }
    if((attrs.rel||'').toLowerCase().split(/\s+/).some(rel=>rel==='icon'||rel==='apple-touch-icon')&&attrs.href)result.push(attrs.href);
  }
  return result;
}

export const fetchAppIcon=createIconFetcher();
