import test from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import pg from 'pg';
import { createAppIconStore,invalidateIconFetch,AppIconOperationError } from '../src/appIconStore.js';
import { AppIconError } from '../src/appIconErrors.js';
import { authorizedApps } from '../src/appDirectory.js';
const connectionString=process.env.DREAMSSO_ROLE_SYNC_TEST_DATABASE_URL;
const deferred=()=>{let resolve!:(value?:unknown)=>void;const promise=new Promise(r=>resolve=r);return{promise,resolve}};
const until=async(fn:()=>boolean)=>{for(let i=0;i<300;i++){if(fn())return;await new Promise(r=>setTimeout(r,5));}throw Error('fixture condition not reached');};
test('manual icon generations, bounded workers and current-authority app directory',{skip:!connectionString},async t=>{
 const url=new URL(connectionString!);assert.equal(url.hostname,'127.0.0.1');assert.equal(url.pathname,'/dreamsso_role_sync_test');
 const schema='app_icons_'+randomUUID().replaceAll('-',''),admin=new pg.Pool({connectionString,max:2}),db=new pg.Pool({connectionString,max:10,options:`-c search_path=${schema},public`,application_name:schema});
 const actor=randomUUID(),subject=randomUUID(),other=randomUUID(),bytes1=Buffer.from('normalized-one'),bytes2=Buffer.from('normalized-two');
 const migration=await readFile(new URL('../db/migrations/008-app-directory-icons.sql',import.meta.url),'utf8');
 const stores:ReturnType<typeof createAppIconStore>[]=[];
 const make=(fetcher:Parameters<typeof createAppIconStore>[1],database:()=>pg.Pool=()=>db)=>{const store=createAppIconStore(database,fetcher);stores.push(store);return store};
 const client=async(id:string,disabled=false,launch=true)=>db.query(`INSERT INTO oauth_clients(client_id,name,redirect_uris,launch_uri,app_icon_url,disabled_at,is_system)
 VALUES($1,$2,ARRAY[$3],$4,$5,CASE WHEN $6 THEN now() ELSE NULL END,$7)`,[id,'Configured '+id,`https://${id}.example.com/callback`,launch?`https://${id}.example.com/`:null,`https://${id}.example.com/icon.png`,disabled,id==='account']);
 const reset=async()=>{for(const store of stores){store.stop();await store.settle();}await db.query('DELETE FROM app_icon_operations');await db.query('DELETE FROM oauth_clients');await db.query('DELETE FROM app_icon_assets');await db.query('DELETE FROM user_org_roles');};
 const row=async(id:string)=>(await db.query('SELECT * FROM oauth_clients WHERE client_id=$1',[id])).rows[0];
 try{
  await admin.query('CREATE EXTENSION IF NOT EXISTS citext WITH SCHEMA public');await admin.query('CREATE EXTENSION IF NOT EXISTS pgcrypto WITH SCHEMA public');await admin.query(`CREATE SCHEMA ${schema}`);
  await db.query((await readFile(new URL('../db/schema.sql',import.meta.url),'utf8')).replace(/^CREATE EXTENSION[^\n]*$/gm,''));
  await db.query("INSERT INTO identities(sub,username,display_name) VALUES($1,'actor','Actor'),($2,'member','Member'),($3,'other','Other')",[actor,subject,other]);
  await t.test('upgrade dismisses welcome only for existing users and rerun does not reset preferences',async()=>{
   await db.query('ALTER TABLE identities DROP COLUMN apps_welcome_dismissed');await db.query(migration);assert.ok((await db.query('SELECT apps_welcome_dismissed FROM identities')).rows.every(x=>x.apps_welcome_dismissed));
   const newcomer=randomUUID();await db.query("INSERT INTO identities(sub,username,display_name) VALUES($1,'newcomer','New')",[newcomer]);assert.equal((await db.query('SELECT apps_welcome_dismissed FROM identities WHERE sub=$1',[newcomer])).rows[0].apps_welcome_dismissed,false);await db.query(migration);assert.equal((await db.query('SELECT apps_welcome_dismissed FROM identities WHERE sub=$1',[newcomer])).rows[0].apps_welcome_dismissed,false);
  });
  await t.test('directory uses current NULL-denial precedence, catalogless semantics and excludes self/disabled/unpublished',async()=>{
   await reset();for(const id of ['account','unmanaged','managed','disabled','hidden'])await client(id,id==='disabled',id!=='hidden');
   await db.query("INSERT INTO org_roles(slug,label,level) VALUES('fixture','Fixture',20)");await db.query("INSERT INTO user_org_roles(user_sub,org_role_slug) VALUES($1,'fixture')",[subject]);
   await db.query("INSERT INTO app_roles(client_id,role_id,name,level) VALUES('managed',1,'First',1),('managed',2,'Second',2)");await db.query("INSERT INTO app_role_catalogs(client_id,default_role_id) VALUES('managed',2)");
   assert.deepEqual((await authorizedApps(db,subject,'account')).map(x=>x.client_id),['managed','unmanaged']);
   await db.query("INSERT INTO org_role_app_defaults(role_slug,client_id,app_role_id) VALUES('fixture','managed',NULL)");assert.deepEqual((await authorizedApps(db,subject,'account')).map(x=>x.client_id),['unmanaged']);
   await db.query("INSERT INTO user_app_role_overrides(user_sub,client_id,app_role_id) VALUES($1,'managed',1)",[subject]);assert.ok((await authorizedApps(db,subject,'account')).some(x=>x.client_id==='managed'));
   await db.query("UPDATE user_app_role_overrides SET app_role_id=NULL WHERE user_sub=$1",[subject]);assert.deepEqual((await authorizedApps(db,subject,'account')).map(x=>x.client_id),['unmanaged']);
   await db.query("UPDATE user_app_role_overrides SET app_role_id=999 WHERE user_sub=$1",[subject]);assert.deepEqual((await authorizedApps(db,subject,'account')).map(x=>x.client_id),['unmanaged']);
   await db.query("UPDATE identities SET status='disabled' WHERE sub=$1",[subject]);assert.deepEqual(await authorizedApps(db,subject,'account'),[]);await db.query("UPDATE identities SET status='active' WHERE sub=$1",[subject]);
   await db.query("UPDATE oauth_clients SET launch_uri='https://foreign.example.com/' WHERE client_id='unmanaged'");assert.deepEqual(await authorizedApps(db,subject,'account'),[]);
  });
  await t.test('success stores a shared immutable asset; failures preserve last good bytes and detailed fixed status',async()=>{
   await reset();await client('alpha');let calls=0,fail=false;const store=make(async()=>{calls++;if(fail)throw new AppIconError('cloudflare_challenge',403);return bytes1;});
   const first=randomUUID();await store.refresh('single',actor,first,'alpha');await store.settle();const good=await row('alpha');assert.match(good.icon_asset,/^[a-f0-9]{64}\.webp$/);assert.equal(good.icon_status,'ready');assert.deepEqual((await db.query('SELECT content FROM app_icon_assets WHERE asset_key=$1',[good.icon_asset])).rows[0].content,bytes1);
   await store.refresh('single',actor,first,'alpha');await store.settle();assert.equal(calls,1);
   fail=true;const failed=randomUUID();await store.refresh('single',actor,failed,'alpha');await store.settle();const kept=await row('alpha');assert.equal(kept.icon_asset,good.icon_asset);assert.equal(kept.icon_status,'failed');assert.equal(kept.icon_error.code,'cloudflare_challenge');assert.equal(kept.icon_error.http_status,403);assert.equal((await store.operation(failed)).status,'complete');
  });
  await t.test('remove fences a blocked refresh; replaying remove cannot clear a later explicit refresh',async()=>{
   await reset();await client('alpha');const entered=deferred(),release=deferred();let blocked=true;const store=make(async()=>{if(blocked){entered.resolve();await release.promise;}return bytes1;});
   const refresh=randomUUID();await store.refresh('single',actor,refresh,'alpha');await entered.promise;const removal=randomUUID();await store.remove(actor,removal,'alpha');release.resolve();await store.settle();assert.equal((await row('alpha')).icon_asset,null);assert.equal((await store.operation(refresh)).results[0].status,'superseded');assert.equal((await row('alpha')).app_icon_url,'https://alpha.example.com/icon.png');
   blocked=false;await store.refresh('single',actor,randomUUID(),'alpha');await store.settle();const restored=(await row('alpha')).icon_asset;await store.remove(actor,removal,'alpha');assert.equal((await row('alpha')).icon_asset,restored);
  });
  await t.test('source edits invalidate older fetch results without clearing the last good image',async()=>{
   await reset();await client('alpha');let gate:ReturnType<typeof deferred>|null=null;const entered=deferred();const store=make(async()=>{if(gate){entered.resolve();await gate.promise;return bytes2;}return bytes1;});await store.refresh('single',actor,randomUUID(),'alpha');await store.settle();const old=(await row('alpha')).icon_asset;gate=deferred();await store.refresh('single',actor,randomUUID(),'alpha');await entered.promise;
   const c=await db.connect();try{await c.query('BEGIN');await c.query("SELECT client_id FROM oauth_clients WHERE client_id='alpha' FOR UPDATE");await c.query("UPDATE oauth_clients SET app_icon_url='https://cdn.example.com/new.png' WHERE client_id='alpha'");await invalidateIconFetch(c,'alpha');await c.query('COMMIT');}finally{c.release();}
   gate.resolve();await store.settle();assert.equal((await row('alpha')).icon_asset,old);assert.equal((await row('alpha')).icon_status,'ready');
  });
  await t.test('a removal waiting behind successful final commit wins afterwards without resurrection',async()=>{
   await reset();await client('alpha');const entered=deferred(),release=deferred();let blocked=false;
   const wrapped=new Proxy(db,{get(target,key){if(key==='connect')return async()=>{const real=await target.connect();return new Proxy(real,{get(client,key){if(key==='query')return async(...args:unknown[])=>{const result=await(client.query as Function).apply(client,args);if(!blocked&&String(args[0]).startsWith('INSERT INTO app_icon_assets')){blocked=true;entered.resolve();await release.promise;}return result};const value=Reflect.get(client,key);return typeof value==='function'?value.bind(client):value;}})};const value=Reflect.get(target,key);return typeof value==='function'?value.bind(target):value;}}) as pg.Pool;
   const store=make(async()=>bytes1,()=>wrapped);await store.refresh('single',actor,randomUUID(),'alpha');await entered.promise;let removed=false;const removing=store.remove(actor,randomUUID(),'alpha').then(()=>removed=true);await new Promise(r=>setTimeout(r,30));assert.equal(removed,false);release.resolve();await removing;await store.settle();assert.equal((await row('alpha')).icon_asset,null);assert.equal((await row('alpha')).icon_status,'idle');
  });
  await t.test('icon finalization keeps FK-only writers unblocked while holding the client row',async()=>{
   await reset();await client('alpha');await db.query('CREATE TABLE icon_fk_probe(id uuid PRIMARY KEY,client_id text REFERENCES oauth_clients(client_id) ON DELETE CASCADE)');const entered=deferred(),release=deferred();let blocked=false;
   const wrapped=new Proxy(db,{get(target,key){if(key==='connect')return async()=>{const real=await target.connect();return new Proxy(real,{get(client,key){if(key==='query')return async(...args:unknown[])=>{const result=await(client.query as Function).apply(client,args);if(!blocked&&String(args[0]).startsWith('INSERT INTO app_icon_assets')){blocked=true;entered.resolve();await release.promise;}return result};const value=Reflect.get(client,key);return typeof value==='function'?value.bind(client):value;}})};const value=Reflect.get(target,key);return typeof value==='function'?value.bind(target):value;}}) as pg.Pool;
   const store=make(async()=>bytes1,()=>wrapped);await store.refresh('single',actor,randomUUID(),'alpha');await entered.promise;
   try{await Promise.race([db.query("INSERT INTO icon_fk_probe(id,client_id) VALUES($1,'alpha')",[randomUUID()]),new Promise((_,reject)=>{const timer=setTimeout(()=>reject(Error('FK writer blocked by icon row lock')),300);timer.unref()})]);}finally{release.resolve();await store.settle();}
   assert.equal((await db.query('SELECT count(*)::int n FROM icon_fk_probe')).rows[0].n,1);assert.equal((await row('alpha')).icon_status,'ready');
  });
  await t.test('icon actions bound client lock waiting and roll back the operation receipt on timeout',async()=>{
   await reset();await client('alpha');const lock=await db.connect();await lock.query('BEGIN');await lock.query("SELECT client_id FROM oauth_clients WHERE client_id='alpha' FOR UPDATE");const store=make(async()=>bytes1),id=randomUUID(),started=Date.now();
   try{await assert.rejects(store.remove(actor,id,'alpha'),e=>(e as {code?:string}).code==='55P03');assert.ok(Date.now()-started<4500);assert.equal((await db.query('SELECT count(*)::int n FROM app_icon_operations WHERE request_id=$1',[id])).rows[0].n,0);}finally{await lock.query('ROLLBACK');lock.release();}
   await store.remove(actor,id,'alpha');assert.equal((await row('alpha')).icon_status,'idle');
  });
  await t.test('lost acceptance COMMIT is reconciled by the same operation ID without a second generation',async()=>{
   await reset();await client('alpha');let inject=true,calls=0;
   const wrapped=new Proxy(db,{get(target,key){if(key==='connect')return async()=>{const real=await target.connect();let acceptance=false;return new Proxy(real,{get(client,key){if(key==='query')return async(...args:unknown[])=>{const sql=String(args[0]);if(sql.startsWith('INSERT INTO app_icon_operations'))acceptance=true;const result=await(client.query as Function).apply(client,args);if(sql==='COMMIT'&&acceptance&&inject){inject=false;throw Error('synthetic_lost_commit')};return result};const value=Reflect.get(client,key);return typeof value==='function'?value.bind(client):value;}})};const value=Reflect.get(target,key);return typeof value==='function'?value.bind(target):value;}}) as pg.Pool;
   const store=make(async()=>{calls++;return bytes1;},()=>wrapped),id=randomUUID();await assert.rejects(store.refresh('single',actor,id,'alpha'),/synthetic_lost_commit/);const generation=(await row('alpha')).icon_generation;await store.refresh('single',actor,id,'alpha');await store.settle();assert.equal((await row('alpha')).icon_generation,generation);assert.equal((await store.operation(id)).status,'complete');assert.equal(calls,1);
  });
  await t.test('lost final COMMIT settles from its durable job result without refetch or duplicate assets',async()=>{
   await reset();await client('alpha');let inject=true,calls=0;
   const wrapped=new Proxy(db,{get(target,key){if(key==='connect')return async()=>{const real=await target.connect();let finishing=false;return new Proxy(real,{get(client,key){if(key==='query')return async(...args:unknown[])=>{const sql=String(args[0]);if(sql.startsWith('INSERT INTO app_icon_assets'))finishing=true;const result=await(client.query as Function).apply(client,args);if(sql==='COMMIT'&&finishing&&inject){inject=false;throw Error('synthetic_lost_finish_commit')};return result};const value=Reflect.get(client,key);return typeof value==='function'?value.bind(client):value;}})};const value=Reflect.get(target,key);return typeof value==='function'?value.bind(target):value;}}) as pg.Pool;
   const store=make(async()=>{calls++;return bytes1;},()=>wrapped),id=randomUUID();await store.refresh('single',actor,id,'alpha');await store.settle();assert.equal((await store.operation(id)).results[0].status,'ready');assert.equal((await row('alpha')).icon_status,'ready');assert.equal(calls,1);assert.equal((await db.query('SELECT count(*)::int n FROM app_icon_assets')).rows[0].n,1);
  });
  await t.test('bulk work is bounded to three, includes Account/disabled, and results survive response loss',async()=>{
   await reset();await client('account');await client('disabled',true);for(let n=0;n<7;n++)await client('app'+n);let current=0,peak=0,calls=0;const gate=deferred();const store=make(async()=>{calls++;current++;peak=Math.max(peak,current);await gate.promise;current--;return bytes1;});const id=randomUUID();await store.refresh('all',actor,id);await until(()=>current===3);assert.equal(calls,3);await store.refresh('all',actor,id);assert.equal(current,3);gate.resolve();await store.settle();assert.equal(peak,3);assert.equal(calls,9);const op=await store.operation(id);assert.equal(op.status,'complete');assert.equal(op.results.length,9);assert.ok(op.results.some(x=>x.client_id==='account'));assert.ok(op.results.some(x=>x.client_id==='disabled'));assert.ok(op.results.every(x=>x.status==='ready'));
   await assert.rejects(store.refresh('single',actor,id,'app0'),e=>e instanceof AppIconOperationError&&e.code==='operation_conflict');await assert.rejects(store.refresh('all',other,id),e=>e instanceof AppIconOperationError&&e.code==='operation_conflict');
  });
  await t.test('one worker failure does not detach other workers or create an extra pool',async()=>{
   await reset();for(let n=0;n<5;n++)await client('app'+n);let first=true,current=0,peak=0;const gate=deferred();const wrapped=new Proxy(db,{get(target,key){if(key==='query')return(...args:unknown[])=>{if(first&&String(args[0]).startsWith("UPDATE app_icon_jobs j SET state='running'")){first=false;return Promise.reject(Error('synthetic_claim_failure'));}return(target.query as Function).apply(target,args)};const value=Reflect.get(target,key);return typeof value==='function'?value.bind(target):value;}}) as pg.Pool;
   const store=make(async()=>{current++;peak=Math.max(peak,current);await gate.promise;current--;return bytes1;},()=>wrapped);await store.refresh('all',actor,randomUUID());await until(()=>current===2);await client('urgent');await store.refresh('single',actor,randomUUID(),'urgent');await new Promise(r=>setTimeout(r,30));assert.equal(current,2);let settled=false;const waiting=store.settle().then(()=>settled=true);await new Promise(r=>setTimeout(r,20));assert.equal(settled,false);gate.resolve();await waiting;assert.ok(peak<=3);
  });
  await t.test('pre-pump reconciliation failure settles once without a tight retry loop or automatic fetch',async()=>{
   await reset();await client('alpha');let failures=true,reconciles=0,fetches=0;
   const wrapped=new Proxy(db,{get(target,key){if(key==='connect')return async()=>{const real=await target.connect();return new Proxy(real,{get(client,key){if(key==='query')return async(...args:unknown[])=>{if(String(args[0]).includes('SELECT j.operation_id,j.client_id,j.generation FROM app_icon_jobs j')&&(args[1] as unknown[])?.[0]===null){reconciles++;if(failures)throw Error('synthetic_pre_pump_DB_failure');}return(client.query as Function).apply(client,args)};const value=Reflect.get(client,key);return typeof value==='function'?value.bind(client):value;}})};const value=Reflect.get(target,key);return typeof value==='function'?value.bind(target):value;}}) as pg.Pool;
   const store=make(async()=>{fetches++;return bytes1;},()=>wrapped),id=randomUUID();await store.refresh('single',actor,id,'alpha');await store.settle();await new Promise(r=>setTimeout(r,50));assert.equal(reconciles,1);assert.equal(fetches,0);
   failures=false;assert.equal((await store.operation(id)).status,'pending');await new Promise(r=>setTimeout(r,20));assert.equal(reconciles,1);assert.equal(fetches,0);await db.query("UPDATE app_icon_operations SET created_at=now()-interval '2 minutes' WHERE request_id=$1",[id]);assert.equal((await store.operation(id)).results[0].error?.code,'fetch_interrupted');assert.equal(fetches,0);
  });
  await t.test('queued work abandoned by DB claim failure becomes interrupted metadata without automatic refetch',async()=>{
   await reset();await client('alpha');let fail=true,calls=0;const wrapped=new Proxy(db,{get(target,key){if(key==='query')return(...args:unknown[])=>{if(fail&&String(args[0]).startsWith("UPDATE app_icon_jobs j SET state='running'"))return Promise.reject(Error('synthetic_DB_down'));return(target.query as Function).apply(target,args)};const value=Reflect.get(target,key);return typeof value==='function'?value.bind(target):value;}}) as pg.Pool;
   const store=make(async()=>{calls++;return bytes1;},()=>wrapped),id=randomUUID();await store.refresh('single',actor,id,'alpha');await store.settle();fail=false;await db.query("UPDATE app_icon_operations SET created_at=now()-interval '2 minutes' WHERE request_id=$1",[id]);const op=await store.operation(id);assert.equal(op.status,'complete');assert.equal(op.results[0].error?.code,'fetch_interrupted');assert.equal((await row('alpha')).icon_status,'failed');assert.equal(calls,0);
  });
  await t.test('a later unrelated manual refresh retires an orphaned queue instead of unexpectedly fetching it',async()=>{
   await reset();await client('alpha');await client('beta');let fail=true;const fetched:string[]=[];
   const wrapped=new Proxy(db,{get(target,key){if(key==='query')return(...args:unknown[])=>{if(fail&&String(args[0]).startsWith("UPDATE app_icon_jobs j SET state='running'"))return Promise.reject(Error('synthetic_claim_down'));return(target.query as Function).apply(target,args)};const value=Reflect.get(target,key);return typeof value==='function'?value.bind(target):value;}}) as pg.Pool;
   const store=make(async(source:string)=>{fetched.push(source);return bytes1;},()=>wrapped),old=randomUUID();await store.refresh('single',actor,old,'alpha');await store.settle();await db.query("UPDATE app_icon_operations SET created_at=now()-interval '2 minutes' WHERE request_id=$1",[old]);fail=false;await store.refresh('single',actor,randomUUID(),'beta');await store.settle();assert.deepEqual(fetched,['https://beta.example.com/icon.png']);assert.equal((await store.operation(old)).results[0].error?.code,'fetch_interrupted');
  });
  await t.test('restart settles unfinished metadata without fetching and preserves successful assets',async()=>{
   await reset();await client('alpha');const good=make(async()=>bytes1);await good.refresh('single',actor,randomUUID(),'alpha');await good.settle();const asset=(await row('alpha')).icon_asset;const stopped=make(async()=>{throw Error('must not fetch')});stopped.stop();const id=randomUUID();await stopped.refresh('single',actor,id,'alpha');let calls=0;const resumed=make(async()=>{calls++;return bytes2;});await resumed.initialize();assert.equal((await resumed.operation(id)).results[0].error?.code,'fetch_interrupted');assert.equal((await row('alpha')).icon_asset,asset);assert.equal(calls,0);
  });
 }finally{
  for(const store of stores){store.stop();await store.settle();}
  await db.end();await admin.query(`DROP SCHEMA IF EXISTS ${schema} CASCADE`);await admin.end();
 }
});
