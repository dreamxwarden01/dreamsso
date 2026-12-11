import fs from 'node:fs';
import path from 'node:path';
import type {IncomingMessage,ServerResponse} from 'node:http';
import type {ServiceProfile} from './serviceProfile.js';
import {canonicalJson} from './canonical.js';

const DEFAULT_FILE='/pq-migration/admission.json';
const UUID=/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/;
export interface MigrationAdmissionRecord {version:1;operationId:string;phase:'drain'|'attest'|'failed'|'released';release?:{operationId:string;receiptDigest:string;complete:true;hasFailure:false}}
const BASE=new Set(['GET /healthz','GET /readyz','POST /pq-directory/v1/challenge','POST /pq-directory/v1/readiness','GET /pq-directory/v1/jwks']);
const DRAIN:Record<ServiceProfile,readonly string[]>={sso:['GET /jwks','POST /backchannel/events','GET /backchannel/access-state','POST /backchannel/access-state/v2'],account:['GET /.well-known/jwks.json','POST /backchannel/events'],videosite:['GET /.well-known/jwks.json','POST /backchannel/events'],dreamproxy:['GET /api/sso/jwks','POST /api/sso/events']};
function need(value:unknown):asserts value {if(!value)throw Error('migration_admission_unavailable');}
export function validateMigrationAdmission(value:unknown,operationId:string):MigrationAdmissionRecord {
 need(value&&typeof value==='object'&&!Array.isArray(value));const row=value as MigrationAdmissionRecord;
 need(UUID.test(operationId)&&row.version===1&&row.operationId===operationId&&['drain','attest','failed','released'].includes(row.phase));
 need(Object.keys(row).sort().join(',')===(row.phase==='released'?'operationId,phase,release,version':'operationId,phase,version'));
 if(row.phase==='released'){
  const r=row.release;need(r&&typeof r==='object'&&Object.keys(r).sort().join(',')==='complete,hasFailure,operationId,receiptDigest');
  need(r.operationId===operationId&&r.complete===true&&r.hasFailure===false&&/^[a-f0-9]{64}$/.test(r.receiptDigest));
 }
 return JSON.parse(canonicalJson(row)) as MigrationAdmissionRecord;
}
export function readMigrationAdmission(file:string,operationId:string):MigrationAdmissionRecord {
 need(path.isAbsolute(file)&&path.normalize(file)===file);const parent=path.dirname(file),dir=fs.lstatSync(parent);
 need(dir.isDirectory()&&!dir.isSymbolicLink()&&dir.uid===0&&!(dir.mode&0o022)&&fs.realpathSync(parent)===parent);
 const fd=fs.openSync(file,fs.constants.O_RDONLY|fs.constants.O_NOFOLLOW|fs.constants.O_NONBLOCK);
 try{
  const before=fs.fstatSync(fd);need(before.isFile()&&before.uid===0&&before.nlink===1&&!(before.mode&0o222)&&before.size>0&&before.size<=8192);
  const raw=Buffer.alloc(before.size+1);let used=0;while(used<raw.length){const size=fs.readSync(fd,raw,used,raw.length-used,null);if(!size)break;used+=size;}
  const after=fs.fstatSync(fd),named=fs.lstatSync(file);
  need(used===before.size&&after.size===before.size&&after.mtimeMs===before.mtimeMs&&after.ctimeMs===before.ctimeMs&&named.ino===before.ino&&named.dev===before.dev);
  const text=new TextDecoder('utf8',{fatal:true}).decode(raw.subarray(0,used)),parsed=JSON.parse(text);need(canonicalJson(parsed)===text);
  return validateMigrationAdmission(parsed,operationId);
 }finally{fs.closeSync(fd);}
}

/** One migration activation barrier. Root owns the mounted record. No timer,
 * HTTP field or app database value can release it. Domain startup is deferred
 * until the accepted record; re-hold/error after release shuts down the process.
 * Already accepted requests are drained by the ordinary application lifecycle.
 */
export function createMigrationAdmission(service:ServiceProfile,options:{env?:NodeJS.ProcessEnv;read?:(file:string,operation:string)=>MigrationAdmissionRecord;pollMs?:number}={}) {
 need(Object.hasOwn(DRAIN,service));const env=options.env??process.env,file=env.PQC_MIGRATION_FILE??DEFAULT_FILE;
 let exists=false;try{fs.lstatSync(file);exists=true;}catch(error){if((error as NodeJS.ErrnoException).code!=='ENOENT')throw Error('migration_admission_unavailable');}
 const enabled=env.PQC_REQUIRED==='1'||exists||env.PQC_MIGRATION_FILE!==undefined||env.PQC_MIGRATION_OPERATION!==undefined;
 const operationId=env.PQC_MIGRATION_OPERATION??'';if(enabled)need(UUID.test(operationId));
 const read=options.read??readMigrationAdmission,pollMs=options.pollMs??250;need(Number.isSafeInteger(pollMs)&&pollMs>=50&&pollMs<=1000);
 let stopped=false,failed=false,started=false,ready=!enabled,starting:Promise<void>|undefined,timer:NodeJS.Timeout|undefined;
 let startWork:(()=>Promise<void>)|undefined,onFault:(()=>void)|undefined,released=false;
 function current(){if(!enabled)return null;return read(file,operationId);}
 function fault(){if(failed)return;failed=true;ready=false;if(timer)clearInterval(timer);timer=undefined;onFault?.();}
 function phase(){try{return current()?.phase??'released';}catch{fault();return 'failed';}}
 function check(){if(stopped||failed)return;const value=phase();if(released&&value!=='released'){fault();return;}
  if(value==='released'&&startWork&&!started){released=true;started=true;ready=false;starting=Promise.resolve().then(async()=>{
   if(stopped||failed)return;
   if(phase()!=='released'){fault();return;}
   await startWork!();
  }).then(()=>{
   if(stopped||failed)return;
   if(phase()!=='released'){fault();return;}ready=true;
  },()=>fault());}
 }
 // A malformed/missing configured record refuses boot before any domain work.
 if(enabled)current();
 return Object.freeze({
  enabled,operationId,
  held(){return enabled&&(!ready||phase()!=='released');},
  status(){const value=phase();return{enabled,operationId:enabled?operationId:null,phase:value,businessReady:ready&&!failed&&!stopped,failed};},
  async startBusiness(work:()=>Promise<void>|void,failedCallback:()=>void){
   need(!startWork&&!stopped);onFault=failedCallback;startWork=async()=>{await work();};ready=false;
   check();if(enabled&&!failed){timer=setInterval(check,pollMs);timer.unref();}
   if(starting)await starting;
  },
  handle(req:IncomingMessage,res:ServerResponse):boolean {
   if(!enabled)return false;const value=phase(),route=(req.method??'')+' '+(req.url??'');
   const startupHealth=(route==='GET /healthz'||route==='GET /readyz')&&value==='released'&&!ready;
   const allow=!stopped&&!failed&&!startupHealth&&value!=='failed'&&(value==='released'&&ready||BASE.has(route)||value==='drain'&&DRAIN[service].includes(route)||value==='attest'&&service==='sso'&&route==='POST /backchannel/access-state/v2');
   if(allow)return false;res.statusCode=503;res.setHeader('Cache-Control','no-store');res.setHeader('Retry-After','5');res.setHeader('Content-Type','application/json');res.end('{"error":"migration_hold"}');return true;
  },
  stop(){stopped=true;ready=false;if(timer)clearInterval(timer);timer=undefined;},
  async settle(){await starting;},
 });
}
