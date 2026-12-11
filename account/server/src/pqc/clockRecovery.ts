import fs from 'node:fs';
import path from 'node:path';
import {canonicalJson,canonicalDigest} from './canonical.js';
import {sampleLinuxClock,validateClockFloor,type ClockSample,type ClockFloor} from './linuxClock.js';
import {loadRuntimeTrustConfig,validateRuntimeTrustConfig,type RuntimeTrustConfig} from './runtimeConfig.js';
import {compareAndSwapStateFile,readStateFile,stateDirectory,StateFileError} from './stateFile.js';
import {requirePqc,PqcValidationError} from './errors.js';
import {counter,digest,members,MAX_COUNTER} from './schema.js';
import {validateTrustFloor} from './policy.js';
import {runtimeStatePaths} from './runtime.js';
import type {StateBinding,DurableRecord} from './durableState.js';

export interface ClockRecoveryInput {
 operationId:string;trustFile:string;stateDirectory:string;expectedGeneration:string;expectedDigest:string;
 /** External operator admission, never inferred from an HTTP request. */
 businessQuiesced:true;operatorTimeConfirmed:true;reason:'ntp-step'|'operator-clock-repair';
}
export interface ClockRecoveryPorts {
 /** Trusted fixture ports. Production uses the root-owned pin loader and shared durable IO. */
 loadPins?:(file:string)=>RuntimeTrustConfig;
 read?:(file:string)=>{bytes:Buffer;digest:string}|null;
 compareAndSwap?:(file:string,expected:string|null,bytes:Buffer)=>Promise<void>;
 sample?:()=>ClockSample;
}
interface Guard {name:string;digest:string}
interface Intent {version:1;operationId:string;issuer:string;storeId:string;requestDigest:string;pinDigest:string;
 sourceGeneration:string;sourceDigest:string;reason:ClockRecoveryInput['reason'];next:ClockFloor;guards:Guard[]}
const uuid=(value:unknown):value is string=>typeof value==='string'&&/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(value);
const same=(a:unknown,b:unknown)=>canonicalJson(a)===canonicalJson(b);
const normalized=(value:unknown):value is string=>typeof value==='string'&&path.isAbsolute(value)&&path.normalize(value)===value;
function inputValue(value:unknown):ClockRecoveryInput {
 members(value,['operationId','trustFile','stateDirectory','expectedGeneration','expectedDigest','businessQuiesced','operatorTimeConfirmed','reason'],'clock_recovery_input_invalid');
 requirePqc(uuid(value.operationId)&&normalized(value.trustFile)&&normalized(value.stateDirectory)
  &&value.businessQuiesced===true&&value.operatorTimeConfirmed===true
  &&['ntp-step','operator-clock-repair'].includes(String(value.reason)),'clock_recovery_operator_required');
 const generation=counter(value.expectedGeneration,true);requirePqc(BigInt(generation)<MAX_COUNTER,'clock_recovery_counter_exhausted');
 return{operationId:value.operationId,trustFile:value.trustFile,stateDirectory:value.stateDirectory,expectedGeneration:generation,
  expectedDigest:digest(value.expectedDigest),businessQuiesced:true,operatorTimeConfirmed:true,reason:value.reason as ClockRecoveryInput['reason']};
}
function readOptional(file:string){
 stateDirectory(file);
 try{fs.lstatSync(file);}catch(error){if((error as NodeJS.ErrnoException).code==='ENOENT')return null;throw error;}
 return readStateFile(file);
}
function sampleValue(value:unknown):ClockSample {
 members(value,['bootId','monotonicMs','wallTimeMs','rtcTimeMs'],'clock_recovery_time_unconfirmed');
 const sample=value as unknown as ClockSample;
 validateClockFloor({version:1,bootId:sample.bootId,monotonicMs:sample.monotonicMs,wallTimeMs:sample.wallTimeMs,lowerBoundMs:sample.wallTimeMs});
 requirePqc(Number.isSafeInteger(sample.rtcTimeMs)&&sample.rtcTimeMs>=0&&Math.abs(sample.wallTimeMs-sample.rtcTimeMs)<=1000,'clock_recovery_time_unconfirmed');
 return{bootId:sample.bootId,monotonicMs:sample.monotonicMs,wallTimeMs:sample.wallTimeMs,rtcTimeMs:sample.rtcTimeMs};
}
function parseJson(bytes:Buffer,code:string):{text:string;value:unknown}{
 try{requirePqc(bytes.length>0&&bytes.length<=64*1024,code);const text=new TextDecoder('utf8',{fatal:true}).decode(bytes);return{text,value:JSON.parse(text)};}
 catch{throw new PqcValidationError(code);}
}
function readBound<T>(file:string,binding:StateBinding,validate:(value:unknown)=>T,read:NonNullable<ClockRecoveryPorts['read']>):DurableRecord<T>{
 const record=read(file);requirePqc(record,'clock_recovery_state_missing');
 try{const {text,value}=parseJson(record.bytes,'clock_recovery_state_invalid');
  members(value,['version','issuer','storeId','kind','generation','value'],'clock_recovery_state_invalid');
  requirePqc(value.version===1&&value.issuer===binding.issuer&&value.storeId===binding.storeId&&value.kind===binding.kind,'clock_recovery_state_invalid');
  const generation=counter(value.generation,true),state=validate(value.value);
  requirePqc(canonicalJson({version:1,...binding,generation,value:state})===text,'clock_recovery_state_invalid');
  return{generation,value:state,digest:digest(record.digest)};
 }finally{record.bytes.fill(0);}
}
function environment(trustFile:string,directory:string,ports:ClockRecoveryPorts){
 requirePqc(normalized(trustFile)&&normalized(directory),'clock_recovery_input_invalid');
 const loadPins=ports.loadPins??loadRuntimeTrustConfig,config=validateRuntimeTrustConfig(loadPins(trustFile));
 const read=ports.read??readOptional,write=ports.compareAndSwap??compareAndSwapStateFile,sample=ports.sample??sampleLinuxClock;
 const paths=runtimeStatePaths(directory,config.issuer),binding:StateBinding={issuer:config.issuer,storeId:config.storeId,kind:'clock-floor'};
 const readClock=()=>readBound(paths.clock,binding,validateClockFloor,read);
 const pinDigest=canonicalDigest(config);
 const guards=():Guard[]=>[
  {file:paths.publisher,issuer:config.issuer,epoch:config.ownAnchor.epoch,kind:'publisher-floor' as const},
  ...config.peers.map(peer=>({file:paths.receiver(peer.issuer),issuer:peer.issuer,epoch:peer.anchor.epoch,kind:'receiver-floor' as const})),
 ].map(scope=>{const value=readBound(scope.file,{issuer:scope.issuer,storeId:config.storeId,kind:scope.kind},validateTrustFloor,read);
  requirePqc(value.value.issuer===scope.issuer&&value.value.anchorEpoch===scope.epoch,'clock_recovery_guard_binding');
  return{name:path.basename(scope.file),digest:value.digest};}).sort((a,b)=>a.name<b.name?-1:a.name>b.name?1:0);
 const check=(expected:Guard[])=>{
  requirePqc(canonicalDigest(validateRuntimeTrustConfig(loadPins(trustFile)))===pinDigest,'clock_recovery_pins_changed');
  requirePqc(same(guards(),expected),'clock_recovery_guard_changed');
 };
 return{config,read,write,sample,paths,binding,readClock,pinDigest,guards,check};
}
function intentValue(value:unknown,input:ClockRecoveryInput,pinDigest:string,config:RuntimeTrustConfig,guards:Guard[]):Intent {
 members(value,['version','operationId','issuer','storeId','requestDigest','pinDigest','sourceGeneration','sourceDigest','reason','next','guards'],'clock_recovery_intent_invalid');
 requirePqc(value.version===1&&value.operationId===input.operationId&&value.issuer===config.issuer&&value.storeId===config.storeId
  &&value.requestDigest===canonicalDigest(input)&&value.pinDigest===pinDigest&&value.reason===input.reason
  &&value.sourceGeneration===input.expectedGeneration&&value.sourceDigest===input.expectedDigest&&same(value.guards,guards),'clock_recovery_conflict');
 const next=validateClockFloor(value.next);requirePqc(next.lowerBoundMs===next.wallTimeMs,'clock_recovery_intent_invalid');
 return{version:1,operationId:input.operationId,issuer:config.issuer,storeId:config.storeId,requestDigest:canonicalDigest(input),pinDigest,
  sourceGeneration:input.expectedGeneration,sourceDigest:input.expectedDigest,reason:input.reason,next,guards};
}
/** Read-only operator projection; no key/OS-clock/authority changes. */
export function inspectClockRecovery(trustFile:string,stateDirectory:string,ports:ClockRecoveryPorts={}){
 const scope=environment(trustFile,stateDirectory,ports),clock=scope.readClock(),guards=scope.guards();scope.check(guards);
 return{issuer:scope.config.issuer,storeId:scope.config.storeId,generation:clock.generation,digest:clock.digest,
  clock:{...clock.value},guardCount:guards.length,pinDigest:scope.pinDigest};
}
/** Explicit, quiesced clock-floor-only correction. The caller must establish
 * time synchronization and external maintenance admission before this command.
 * A post-CAS guard error is an unknown outcome; it never rolls clocks/floors back.
 * Reported storage I/O faults require a separate operator investigation, not this reset.
 */
export async function resetClockFloor(raw:ClockRecoveryInput,ports:ClockRecoveryPorts={}){
 const input=inputValue(raw),scope=environment(input.trustFile,input.stateDirectory,ports),before=scope.readClock(),guards=scope.guards();
 const receiptFile=path.join(input.stateDirectory,'clock-reset-'+input.operationId+'.json');
 let intent:Intent;const existing=scope.read(receiptFile);
 if(existing){try{const {text,value:parsed}=parseJson(existing.bytes,'clock_recovery_intent_invalid');
   requirePqc(canonicalJson(parsed)===text,'clock_recovery_intent_invalid');intent=intentValue(parsed,input,scope.pinDigest,scope.config,guards);
  }finally{existing.bytes.fill(0);}}
 else{
  requirePqc(before.generation===input.expectedGeneration&&before.digest===input.expectedDigest,'clock_recovery_conflict');
  const observed=sampleValue(scope.sample()),next=validateClockFloor({version:1,bootId:observed.bootId,monotonicMs:observed.monotonicMs,wallTimeMs:observed.wallTimeMs,lowerBoundMs:observed.wallTimeMs});
  intent={version:1,operationId:input.operationId,issuer:scope.config.issuer,storeId:scope.config.storeId,requestDigest:canonicalDigest(input),pinDigest:scope.pinDigest,
   sourceGeneration:before.generation,sourceDigest:before.digest,reason:input.reason,next,guards};
  scope.check(guards);const bytes=Buffer.from(canonicalJson(intent));try{await scope.write(receiptFile,null,bytes);}finally{bytes.fill(0);}
 }
 const target=intent.next,nextGeneration=String(BigInt(input.expectedGeneration)+1n);
 const matches=(value:DurableRecord<ClockFloor>)=>value.generation===nextGeneration&&same(value.value,target);
 let current=scope.readClock(),confirmed=matches(current);
 if(!confirmed){
  requirePqc(current.generation===input.expectedGeneration&&current.digest===input.expectedDigest,'clock_recovery_conflict');
  const observed=sampleValue(scope.sample()),elapsed=observed.monotonicMs-target.monotonicMs;
  requirePqc(observed.bootId===target.bootId&&elapsed>=0&&elapsed<=60_000
   &&Math.abs((observed.wallTimeMs-target.wallTimeMs)-elapsed)<=1000,'clock_recovery_time_unconfirmed');
  scope.check(guards);
  const bytes=Buffer.from(canonicalJson({version:1,...scope.binding,generation:nextGeneration,value:target}));
  try{await scope.write(scope.paths.clock,input.expectedDigest,bytes);}
  catch(error){if(!(error instanceof StateFileError)||error.code!=='state_conflict')throw error;
   current=scope.readClock();requirePqc(matches(current),'clock_recovery_conflict');confirmed=true;
  }finally{bytes.fill(0);}
 }
 const after=scope.readClock();requirePqc(matches(after),'clock_recovery_unconfirmed');scope.check(guards);
 return{operationId:input.operationId,generation:after.generation,bootId:target.bootId,outcome:confirmed?'confirmed' as const:'committed' as const,status:'clock_floor_reset' as const};
}
