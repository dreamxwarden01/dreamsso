import test from 'node:test';
import assert from 'node:assert/strict';
import { createIconFetcher,publicAddress,iconLinks,type IconResponse } from '../src/appIconFetch.js';
import { publicHttpsUrl,normalizeAppDisplay } from '../src/appDisplay.js';
import { AppIconError,iconFailure } from '../src/appIconErrors.js';
const answer=[{address:'93.184.216.34',family:4}];
const response=(url:string,status=200,headers:Record<string,string>={'content-type':'image/png'},body=Buffer.from('synthetic')):IconResponse=>({url,status,headers,body});
const normalize=async(data:Buffer)=>data;

test('icon URLs are HTTPS DNS names without credentials, custom ports, fragments or literal-IP spellings',()=>{
 for(const url of ['http://app.example.com/icon','https://user:pass@app.example.com/i','https://app.example.com:444/i','https://app.example.com/i#f','https://127.0.0.1/i','https://2130706433/i','https://0x7f000001/i','https://[::1]/i','https://localhost/i','https://app.local/i','https://app.example.com./i','file:///etc/passwd','https://app.example.com/\\x'])assert.throws(()=>publicHttpsUrl(url));
 assert.equal(publicHttpsUrl('https://cdn.example.com/icon.png?q=value').hostname,'cdn.example.com');
 const fields=normalizeAppDisplay('app.example.com',{launch_uri:'https://evil.example.com/',app_icon_url:'https://cdn.example.com/icon.png',description:'A'.repeat(241)});assert.ok(fields.errors.launch_uri);assert.ok(fields.errors.description);assert.equal(fields.app_icon_url,'https://cdn.example.com/icon.png');
});
test('public destination classification rejects private/mapped/transition/reserved IPv4 and IPv6',()=>{
 for(const ip of ['0.0.0.0','10.1.2.3','100.64.0.1','127.0.0.1','169.254.169.254','172.16.0.1','192.168.1.1','192.0.2.1','198.18.1.1','198.51.100.1','203.0.113.1','224.0.0.1','255.255.255.255','::','::1','::ffff:127.0.0.1','::ffff:8.8.8.8','fc00::1','fe80::1','2001:db8::1','2002:7f00:1::','ff00::1'])assert.equal(publicAddress(ip),false,ip);
 assert.equal(publicAddress('93.184.216.34'),true);assert.equal(publicAddress('2001:4860:4860::8888'),true);
});
test('all DNS answers must be public and the validated address is passed to the socket transport',async()=>{
 let requested=0;
 const blocked=createIconFetcher({lookup:async()=>[...answer,{address:'127.0.0.1',family:4}],request:async()=>{requested++;throw Error();},normalize});
 await assert.rejects(blocked('https://app.example.com/i',true),e=>e instanceof AppIconError&&e.code==='destination_blocked');assert.equal(requested,0);
 const allowed=createIconFetcher({lookup:async()=>answer,request:async(url,address,_timeout,max)=>{assert.deepEqual(address,answer[0]);assert.equal(max,1024*1024);requested++;return response(url.href);},normalize});
 assert.equal((await allowed('https://app.example.com/i',true)).toString(),'synthetic');assert.equal(requested,1);
});
test('redirect hops revalidate DNS and cannot escape the original origin',async()=>{
 let lookups=0,requests=0;
 const rebound=createIconFetcher({lookup:async()=>++lookups===1?answer:[{address:'10.0.0.1',family:4}],request:async url=>{requests++;return response(url.href,302,{location:'/next'});},normalize});
 await assert.rejects(rebound('https://app.example.com/i',true),e=>e instanceof AppIconError&&e.code==='destination_blocked');assert.equal(requests,1);
 const foreign=createIconFetcher({lookup:async()=>answer,request:async url=>response(url.href,302,{location:'https://other.example.com/i'}),normalize});
 await assert.rejects(foreign('https://app.example.com/i',true),e=>e instanceof AppIconError&&e.code==='redirect_blocked');
 const loop=createIconFetcher({lookup:async()=>answer,request:async url=>response(url.href,302,{location:'/again'}),normalize});await assert.rejects(loop('https://app.example.com/i',true),e=>e instanceof AppIconError&&e.code==='redirect_limit');
});
test('a homepage Cloudflare challenge still permits direct favicon fallback',async()=>{
 const paths:string[]=[];
 const fetch=createIconFetcher({lookup:async()=>answer,request:async url=>{paths.push(url.pathname);return url.pathname==='/'?response(url.href,403,{'cf-mitigated':'challenge'}):response(url.href);},normalize});
 assert.equal((await fetch('https://app.example.com/',false)).toString(),'synthetic');assert.deepEqual(paths,['/','/favicon.ico']);
 const denied=createIconFetcher({lookup:async()=>answer,request:async url=>response(url.href,403,{'cf-mitigated':'challenge'}),normalize});
 await assert.rejects(denied('https://app.example.com/private?secret=hidden',true),error=>{const failure=iconFailure(error);assert.equal(failure.code,'cloudflare_challenge');assert.equal(failure.http_status,403);assert.ok(!JSON.stringify(failure).includes('hidden'));return true;});
});
test('bounded HTML discovery resolves same-origin icons and ignores external executable URLs',async()=>{
 assert.deepEqual(iconLinks('<link rel="shortcut icon" href="/icon.png?a=1&amp;b=2"><script>fetch("private")</script>'),['/icon.png?a=1&b=2']);
 const paths:string[]=[];
 const fetch=createIconFetcher({lookup:async()=>answer,request:async url=>{paths.push(url.href);return url.pathname==='/app'?response(url.href,200,{'content-type':'text/html'},Buffer.from('<link rel="icon" href="https://evil.example.com/a"><link rel="icon" href="javascript:alert(1)"><link rel="icon" href="/brand/icon.png">')):response(url.href);},normalize});
 await fetch('https://app.example.com/app',false);assert.deepEqual(paths,['https://app.example.com/app','https://app.example.com/brand/icon.png']);
});
test('DNS timeout and cancellation never fall through to an unvalidated HTTP request',async()=>{
 let requests=0,resolve!:(v:typeof answer)=>void;const dns=new Promise<typeof answer>(r=>resolve=r);
 const fetch=createIconFetcher({lookup:()=>dns,deadlineMs:10,request:async url=>{requests++;return response(url.href);},normalize});
 const pending=fetch('https://app.example.com/i',true);const keep=setTimeout(()=>{},30);await assert.rejects(pending,e=>e instanceof AppIconError&&e.code==='timeout');clearTimeout(keep);resolve(answer);await Promise.resolve();assert.equal(requests,0);
 const controller=new AbortController();controller.abort();await assert.rejects(fetch('https://app.example.com/i',true,controller.signal),e=>e instanceof AppIconError&&e.code==='fetch_interrupted');
});
test('fixed failure vocabulary does not expose arbitrary network error text or source query strings',()=>{
 const unsafe=Object.assign(Error('https://private.example.com/?token=secret'),{code:'UNKNOWN_SECRET'});assert.equal(iconFailure(unsafe).code,'connection_failed');assert.ok(!JSON.stringify(iconFailure(unsafe)).includes('secret'));
 for(const [status,code]of [[401,'http_unauthorized'],[403,'http_forbidden'],[404,'http_not_found'],[429,'http_rate_limited'],[500,'http_error']]as const){assert.match(iconFailure(new AppIconError(code,status)).message,/icon/i);}
});

test('automatic SVG-only sites work even when the homepage is challenged and favicon.ico is absent',async()=>{
 const paths:string[]=[];const fetch=createIconFetcher({lookup:async()=>answer,request:async url=>{paths.push(url.pathname);if(url.pathname==='/')return response(url.href,403,{'cf-mitigated':'challenge'});if(url.pathname==='/favicon.ico')return response(url.href,404,{});return response(url.href,200,{'content-type':'image/svg+xml'},Buffer.from('svg-normalized'));},normalize});
 assert.equal((await fetch('https://app.example.com/',false)).toString(),'svg-normalized');assert.deepEqual(paths,['/','/favicon.ico','/favicon.svg']);
});

test('HTML discovery is capped and handles adversarial repeated prefixes without backtracking stalls',()=>{
 const started=performance.now();
 for(let i=0;i<40;i++)assert.deepEqual(iconLinks('<link '.repeat(50000)),[]);
 assert.ok(performance.now()-started<2000,'bounded linear discovery must not stall on repeated prefixes');
 assert.deepEqual(iconLinks(' '.repeat(64*1024)+'<link rel=icon href=/late.png>'),[]);
 assert.deepEqual(iconLinks('<link '+ 'a'.repeat(2048)+' rel=icon href=/oversize.png><LINK REL="icon" HREF="/valid.png">'),['/valid.png']);
 assert.deepEqual(iconLinks('<!-- <link rel=icon href=/comment.png> --><script>"<link rel=icon href=/script.png>"</script><link rel=icon href=/real.png>'),['/real.png']);
 assert.deepEqual(iconLinks('😀'.repeat(16384)+'<link rel=icon href=/late.png>'),[]);
});

test('automatic all404 discovery reports no_icon_found while preserving challenge and other meaningful failures',async()=>{
 const fixture=(home:IconResponse,ico:IconResponse,svg:IconResponse)=>createIconFetcher({lookup:async()=>answer,request:async url=>({...({'/':home,'/favicon.ico':ico,'/favicon.svg':svg} as Record<string,IconResponse>)[url.pathname],url:url.href}),normalize});
 const missing=response('',404,{}),html=response('',200,{'content-type':'text/html'},Buffer.from('<html></html>'));
 await assert.rejects(fixture(html,missing,missing)('https://app.example.com/',false),e=>e instanceof AppIconError&&e.code==='no_icon_found');
 await assert.rejects(fixture(response('',403,{'cf-mitigated':'challenge'}),missing,missing)('https://app.example.com/',false),e=>e instanceof AppIconError&&e.code==='cloudflare_challenge');
 await assert.rejects(fixture(html,response('',503,{}),missing)('https://app.example.com/',false),e=>e instanceof AppIconError&&e.code==='http_error'&&e.http_status===503);
 const custom=createIconFetcher({lookup:async()=>answer,request:async url=>response(url.href,404,{}),normalize});await assert.rejects(custom('https://app.example.com/custom.png',true),e=>e instanceof AppIconError&&e.code==='http_not_found');
});

test('a same-host private DNS homepage is a valid link without expanding icon access',()=>{
 const fields=normalizeAppDisplay('board.local',{launch_uri:'https://board.local/path',app_icon_url:'https://board.local/icon'});
 assert.equal(fields.launch_uri,'https://board.local/path');
 assert.ok(fields.errors.app_icon_url);
 assert.throws(()=>publicHttpsUrl(fields.launch_uri));
});
