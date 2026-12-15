import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import ts from 'typescript';
import {createActivationScheduler} from '../../src/pqc/activationScheduler.js';
import {ActiveTasks} from '../../src/lifecycle.js';

test('the pump skips blocked destinations and preserves an activation wake during another drain',async t=>{
  t.mock.timers.enable({apis:['setTimeout','setInterval']});
  const pending=new Set(['offline']);
  const queued=new Set(['offline','ready']);
  const attempts:string[]=[];
  const pages:string[][]=[];
  let finish!:()=>void;
  const inflight=new Promise<void>(resolve=>{finish=resolve;});
  class Store{
    async destinations(limit:number,excluded:string[]){
      pages.push(excluded);
      return [...queued].filter(id=>!excluded.includes(id)).slice(0,limit);
    }
  }
  const deps:Record<string,unknown>={
    'node:crypto':{}, jose:{}, './lifecycle.js':{ActiveTasks},'./db.js':{},'./redis.js':{},
    './applicationTrust.js':{},'./signaturePolicy.js':{},'./s2sFetch.js':{},'./config.js':{},
    './clientKeys.js':{},'./backchannel/protocolPolicy.js':{},'./backchannel/protocolV2.js':{},
    './events/outboxStore.js':{ PostgresOutboxStore:Store,createLegacyImporter:()=>async()=>{},
      async drainDestination(gate:{awaitingActivation:(s:string)=>boolean},id:string){
        assert.equal(gate.awaitingActivation(id),false);
        attempts.push(id);queued.delete(id);
        if(id==='ready')await inflight;
      }},
  };
  const source=fs.readFileSync(new URL('../../src/events.ts',import.meta.url),'utf8');
  const code=ts.transpileModule(source,{compilerOptions:{module:ts.ModuleKind.CommonJS,target:ts.ScriptTarget.ES2022}}).outputText;
  const pump:Record<string,any>={};
  vm.runInNewContext(code,{exports:pump,setTimeout,clearTimeout,setInterval,clearInterval,
    require:(name:string)=>{assert.ok(Object.hasOwn(deps,name));return deps[name];}});
  const scheduler=createActivationScheduler({
    peerIds:()=>[...pending],awaitingActivation:id=>pending.has(id),
    operatorRequired:()=>false,async activatePending(){throw Error('unexpected automatic probe');},
  },pump.wakeActivatedEvents);
  t.after(()=>{pump.stopEventPump();scheduler.quiesce();});
  scheduler.request('offline');
  pump.startEventPump(scheduler);
  const step=async()=>{t.mock.timers.tick(1);await new Promise<void>(resolve=>setImmediate(resolve));};
  await step();
  assert.deepEqual(attempts,['ready']);
  assert.deepEqual(pages[0],['offline']);
  pending.delete('offline');scheduler.activated('offline');
  await step();assert.deepEqual(attempts,['ready']);
  finish();await step();await step();
  assert.deepEqual(attempts,['ready','offline']);
  assert.deepEqual(pages.at(-1),[]);
  pump.stopEventPump();await pump.settleEventPump();
  const count=pages.length;
  scheduler.activated('offline');
  t.mock.timers.tick(65_000);
  assert.equal(pages.length,count);
});
