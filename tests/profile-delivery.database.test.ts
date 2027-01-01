import assert from 'node:assert/strict';
import {randomUUID} from 'node:crypto';
import {readFile} from 'node:fs/promises';
import test from 'node:test';
import pg from 'pg';
import {deliverDestination,insertEvents,PostgresOutboxStore} from '../src/events/outboxStore.js';

test('scoped profile deliveries follow committed edits, replay protection and history without altering access', async t=>{
  const url=new URL(process.env.DREAMSSO_ROLE_SYNC_TEST_DATABASE_URL!);
  const redis=new URL(process.env.DREAMSSO_AUTH_TEST_REDIS_URL!);
  assert.equal(url.hostname,'127.0.0.1');assert.equal(url.pathname,'/dreamsso_role_sync_test');
  assert.equal(redis.hostname,'127.0.0.1');assert.equal(redis.pathname,'/15');
  const schema='profile_delivery_'+randomUUID().replaceAll('-','');
  const admin=new pg.Pool({connectionString:url.href,max:1});
  await admin.query('CREATE EXTENSION IF NOT EXISTS citext WITH SCHEMA public');
  await admin.query('CREATE EXTENSION IF NOT EXISTS pgcrypto WITH SCHEMA public');
  await admin.query(`CREATE SCHEMA ${schema}`);
  url.searchParams.set('options',`-c search_path=${schema},public`);
  Object.assign(process.env,{DATABASE_URL:url.href,REDIS_URL:redis.href,ACCOUNT_CLIENT_ID:'account',DOTENV_CONFIG_PATH:'/dev/null'});
  const {pool}=await import('../src/db.js');
  const {redis:cache}=await import('../src/redis.js');
  const {editProfile}=await import('../src/profileWrites.js');
  const {recordRpLogin}=await import('../src/rbac/profileChanges.js');
  const {withRoleTransaction}=await import('../src/rbac/roleChanges.js');
  const {changeUsername}=await import('../src/emailChange.js');
  const {recoverClientDelivery,setClientEnabled,reconcileProfileScopes}=await import('../src/events/clientDelivery.js');
  const store=new PostgresOutboxStore(pool);
  const sub=randomUUID(),actor=randomUUID();
  const add=async(client:string,scopes:string[])=>{
    await pool.query("INSERT INTO oauth_clients(client_id,name,events_uri,redirect_uris) VALUES($1,$1,'https://app.example.test/events','{}')",[client]);
    if(scopes.length)await recordRpLogin(pool,sub,client,scopes);
  };
  const pending=async(client:string)=>(await pool.query("SELECT id,kind,payload,sequence::text FROM event_outbox WHERE status='pending' AND target_client_id=$1 ORDER BY sequence",[client])).rows;
  const update=(name:string)=>editProfile(sub,c=>c.query('UPDATE identities SET display_name=$2 WHERE sub=$1',[sub,name]));
  try{
    await pool.query((await readFile(new URL('../db/schema.sql',import.meta.url),'utf8')).replace(/^CREATE EXTENSION[^\n]*$/gm,''));
    await pool.query("INSERT INTO identities(sub,username,display_name,email,email_verified) VALUES($1,NULL,'One','one@example.test',true),($2,'staff','Staff',NULL,false)",[sub,actor]);
    await add('previous',['profile','email']);await add('no-history',[]);await add('name-only',['profile']);await add('address-only',['email']);
    await t.test('one successful first assignment emits exactly one scoped snapshot per relevant former RP',async()=>{
      await changeUsername(sub,null,'alpha');
      const rows=await pending('previous');
      assert.equal(rows.length,1);
      assert.deepEqual(rows[0].payload,{sub,profile_revision:'1',profile:{name:'One',picture:null,preferred_username:'alpha',email:'one@example.test',email_verified:true}});
      assert.equal((await pending('name-only')).length,1);
      for(const client of ['no-history','address-only'])assert.equal((await pending(client)).length,0);
      await update('One');assert.equal((await pending('previous')).length,1);
      assert.equal((await pool.query('SELECT 1 FROM user_app_role_overrides')).rowCount,0);
      assert.equal((await pool.query('SELECT 1 FROM sessions')).rowCount,0);
    });
    await t.test('a failed delivery intent rolls back the profile and other destinations',async()=>{
      await pool.query(`CREATE FUNCTION abort_delivery() RETURNS trigger LANGUAGE plpgsql AS $$
       BEGIN IF NEW.target_client_id='previous' THEN RAISE EXCEPTION 'synthetic unavailable'; END IF; RETURN NEW; END $$;
       CREATE TRIGGER simulate_failure BEFORE INSERT ON event_outbox FOR EACH ROW EXECUTE FUNCTION abort_delivery()`);
      await assert.rejects(update('Rollback'), /synthetic unavailable/);
      await pool.query('DROP TRIGGER simulate_failure ON event_outbox');
      assert.deepEqual((await pool.query('SELECT display_name,profile_revision::text FROM identities WHERE sub=$1',[sub])).rows[0],{display_name:'One',profile_revision:'1'});
      assert.equal((await pending('name-only')).length,1);
    });
    await t.test('scope shrink after signing blocks the send and refreshes the same FIFO slot under a new ID',async()=>{
      const before=(await pending('previous'))[0];
      await insertEvents(pool,'previous',[{type:'logout',payload:{sub,sid:randomUUID()}}]);
      let sends=0;
      const delivered=await deliverDestination({store,sign:async()=>{
        await pool.query("UPDATE oauth_clients SET allowed_scopes='{openid,profile}' WHERE client_id='previous'");
        return 'synthetic';
      },send:async()=>{sends++;return 200;}},'previous');
      assert.equal(delivered,false);assert.equal(sends,0);
      const claim=await store.claim('previous');assert.ok(claim);
      assert.deepEqual(claim.events.map(e=>e.type),['account.identity_change','logout']);
      const next=(await pending('previous'))[0];
      assert.equal(next.sequence,before.sequence);assert.notEqual(next.id,before.id);
      assert.deepEqual(next.payload.profile,{name:'One',picture:null,preferred_username:'alpha'});
      assert.deepEqual((await pool.query('SELECT payload FROM event_outbox WHERE id=$1',[before.id])).rows[0].payload,before.payload);
      assert.ok(await store.renew(claim));assert.ok(await store.settle(claim,claim.events.map(e=>e.id),{kind:'delivered'}));
    });
    await t.test('withdrawn recipients cannot receive stale profile data; a logout is still delivered',async()=>{
      await pool.query("DELETE FROM rp_login_history WHERE client_id='name-only'");
      await insertEvents(pool,'name-only',[{type:'logout',payload:{sub,sid:randomUUID()}}]);
      const claim=await store.claim('name-only');assert.ok(claim);
      assert.deepEqual(claim.events.map(e=>e.type),['logout']);
      assert.ok(await store.settle(claim,claim.events.map(e=>e.id),{kind:'delivered'}));
    });
    await t.test('recovery reprojects current fields for one historical RP only',async()=>{
      await update('Updated');
      await pool.query("UPDATE event_outbox SET status='dead',last_error_code='delivery_failed' WHERE status='pending'");
      await pool.query("UPDATE identities SET display_name='Latest' WHERE sub=$1",[sub]);
      await withRoleTransaction(c=>recoverClientDelivery(c,'previous',actor,randomUUID()),pool);
      const [next]=(await pending('previous')).filter(r=>r.kind==='account.identity_change');
      assert.deepEqual(next.payload,{sub,profile_revision:'3',profile:{name:'Latest',picture:null,preferred_username:'alpha'}});
      assert.equal((await pending('no-history')).length,0);
    });
    await t.test('paused RP catches up on a former member without issuing an access grant',async()=>{
      const tx=<T>(fn:(db:pg.PoolClient)=>Promise<T>)=>withRoleTransaction(fn,pool);
      await add('paused',['email','profile']);
      await tx(c=>setClientEnabled(c,'paused',false));
      await update('During pause');
      assert.deepEqual(await pending('paused'),[]);
      await tx(c=>setClientEnabled(c,'paused',true));
      const rows=await pending('paused');
      assert.ok(!rows.some(r=>r.kind==='account.roles_change'));
      assert.equal(rows.filter(r=>r.kind==='account.identity_change').length,1);
      assert.equal(rows.find(r=>r.kind==='account.identity_change').payload.profile.name,'During pause');
      await tx(async c=>{
        await c.query("UPDATE oauth_clients SET allowed_scopes='{openid,email}' WHERE client_id='paused'");
        await reconcileProfileScopes(c,'paused');
      });
      const after=(await pending('paused')).filter(r=>r.kind==='account.identity_change');
      assert.equal(after.length,1);
      assert.deepEqual(after[0].payload.profile,{email:'one@example.test',email_verified:true});
    });
  }finally{
    await cache.quit();await pool.end();await admin.query(`DROP SCHEMA ${schema} CASCADE`);await admin.end();
  }
});
