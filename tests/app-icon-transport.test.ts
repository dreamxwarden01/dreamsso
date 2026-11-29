import test from 'node:test';
import assert from 'node:assert/strict';
import https from 'node:https';
import { EventEmitter } from 'node:events';
import { requestPinnedIcon } from '../src/appIconFetch.js';
import { AppIconError } from '../src/appIconErrors.js';

function harness(run:(res:EventEmitter&Record<string,unknown>,callback:Function)=>void){
 const original=https.request;let options:Record<string,unknown>={},destroyed=false,responseDestroyed=false;
 (https as unknown as {request:Function}).request=(_url:URL,next:Record<string,unknown>,callback:Function)=>{
  options=next;const request=new EventEmitter() as EventEmitter&{end:()=>void;destroy:()=>void};
  const response=new EventEmitter() as EventEmitter&Record<string,unknown>;response.statusCode=200;response.headers={'content-type':'image/png'};response.complete=true;response.resume=()=>{};response.destroy=()=>{responseDestroyed=true;};
  request.destroy=()=>{destroyed=true;};request.end=()=>queueMicrotask(()=>run(response,callback));return request;
 };
 return{restore(){https.request=original;},get options(){return options;},get destroyed(){return destroyed;},get responseDestroyed(){return responseDestroyed;}};
}
test('pinned HTTPS transport has no client certificate/cookie/auth and preserves hostname certificate verification',async()=>{
 const h=harness((res,callback)=>{callback(res);res.emit('data',Buffer.from('png'));res.emit('end');});
 try{const result=await requestPinnedIcon(new URL('https://app.example.com/icon'),{address:'93.184.216.34',family:4},1000,1024);assert.equal(result.body.toString(),'png');assert.equal(h.options.agent,false);assert.equal(h.options.servername,'app.example.com');assert.equal(h.options.rejectUnauthorized,undefined);assert.equal(h.options.cert,undefined);assert.equal(h.options.key,undefined);const headers=h.options.headers as Record<string,string>;assert.equal(headers.Authorization,undefined);assert.equal(headers.Cookie,undefined);assert.equal(headers['Accept-Encoding'],'identity');let address:unknown;
 (h.options.lookup as Function)('app.example.com',{all:true},(error:unknown,value:unknown)=>{assert.equal(error,null);address=value});assert.deepEqual(address,[{address:'93.184.216.34',family:4}]);
 }finally{h.restore();}
});
test('non200 response has early aborted/error listeners and can be destroyed without an unhandled stream error',async()=>{
 const h=harness((res,callback)=>{res.statusCode=403;res.headers={'cf-mitigated':'challenge'};callback(res);res.emit('aborted');res.emit('error',Error('synthetic late response error'));});
 try{const result=await requestPinnedIcon(new URL('https://app.example.com/icon'),{address:'93.184.216.34',family:4},1000,1024);assert.equal(result.status,403);assert.equal(result.body.length,0);assert.equal(h.destroyed,true);}finally{h.restore();}
});
test('actual streaming boundary rejects oversized bodies and destroys the transport',async()=>{
 const h=harness((res,callback)=>{callback(res);res.emit('data',Buffer.alloc(129));});
 try{await assert.rejects(requestPinnedIcon(new URL('https://app.example.com/icon'),{address:'93.184.216.34',family:4},1000,128),e=>e instanceof AppIconError&&e.code==='response_too_large');assert.equal(h.destroyed,true);assert.equal(h.responseDestroyed,true);}finally{h.restore();}
});
test('a stalled transport times out and cancellation also destroys its socket',async()=>{
 const h=harness(()=>{}),keep=setTimeout(()=>{},50);
 try{await assert.rejects(requestPinnedIcon(new URL('https://app.example.com/icon'),{address:'93.184.216.34',family:4},10,128),e=>e instanceof AppIconError&&e.code==='timeout');assert.equal(h.destroyed,true);const controller=new AbortController();controller.abort();await assert.rejects(requestPinnedIcon(new URL('https://app.example.com/icon'),{address:'93.184.216.34',family:4},1000,128,controller.signal),e=>e instanceof AppIconError&&e.code==='fetch_interrupted');}finally{clearTimeout(keep);h.restore();}
});
