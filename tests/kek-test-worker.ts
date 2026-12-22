// This module is compiled only into the isolated rehearsal packet.
import fs from 'node:fs';
import { setTimeout as delay } from 'node:timers/promises';
import assert from 'node:assert/strict';
import pg from 'pg';
import { spawnSync } from 'node:child_process';
import { deploymentLease } from '../src/ops/kekAdmission.js';
import { guardKekStartup, operationId, registrationHeld } from '../src/ops/kekAdmission.js';
import { verifySchema } from '../src/db/migrations.js';
import { runKekCommand } from '../src/ops/kekCommand.js';
import { ManagedPeers } from '../src/pqc/managedPeers.js';
import { loadRuntimeTrustConfig } from '../src/pqc/runtimeConfig.js';
import { inspectKekFiles } from '../src/ops/kekFiles.js';

const [mode, op, arg, at] = process.argv.slice(2);
const issuer = 'https://login.synthetic.invalid';
const paths = { file:'/bundle/trust/pins.json', stateDirectory:'/bundle/state' };
const control = '/bundle/control';
const config = { host:'/run/pg', database:'sso_kek_inventory', user:'dreamsso_runtime' };
const databaseUrl = 'postgresql://dreamsso_runtime@localhost/sso_kek_inventory?host=/run/pg';
const cmd = (action:string,id:string) => [action,'/bundle','/run/pg','/work/vault',issuer,id];
async function test() {
  assert.ok(fs.existsSync('/work/.synthetic-lab') && operationId(op));
  if (mode==='deployment') {
    // Model the updater holding SH even after its migration has committed.
    const folder='/work/updater', lock='/work/deployment.lock';
    fs.mkdirSync(folder, {mode:0o755});
    fs.writeFileSync(lock,'',{mode:0o644});
    assert.throws(()=>deploymentLease(lock,folder));
    fs.writeFileSync(folder+'/HOLD','admission-closed\n',{mode:0o644});
    const shared=fs.openSync(lock,'r');
    const flock = (fd:number) => spawnSync('/usr/bin/flock',['--shared','--nonblock','3'],
      {stdio:['ignore','ignore','ignore',fd]}).status;
    assert.equal(flock(shared),0);
    assert.throws(()=>deploymentLease(lock,folder));
    fs.closeSync(shared);
    const exclusive=deploymentLease(lock,folder);
    const other=fs.openSync(lock,'r');
    try { assert.equal(flock(other),1); } finally {fs.closeSync(exclusive);}
    assert.equal(flock(other),0);
    fs.closeSync(other);
    fs.writeFileSync(folder+'/CLOSED','admission-closed\n',{mode:0o644});
    assert.throws(()=>deploymentLease(lock,folder));
    return;
  }
  if (mode==='pin-migration') {
    // This barrier belongs only to the synthetic online SQL file.
    const client=new pg.Client(config);
    await client.connect();
    try {
      await client.query('SELECT pg_advisory_lock(981273451::bigint)');
      fs.writeFileSync('/work/waiting','');
      for (let i=0;i<600;i++) {
        if (fs.existsSync('/work/continue')) return;
        await delay(50);
      }
      throw Error('barrier_failed');
    } finally { await client.end(); }
  }
  if (mode==='hold-rotation') {
    let entered=false;
    await assert.rejects(runKekCommand(cmd('rotate',op), async point => {
      if (point!=='intent') return;
      fs.writeFileSync('/work/rotating','');
      for (let i=0;i<600;i++) {
        if (fs.existsSync('/work/finish-rotation')) {
          entered=true;
          throw Error('fixture_intent_durable');
        }
        await delay(50);
      }
    }), /fixture_intent_durable/);
    assert.ok(entered);
    return;
  }
  if (mode === 'interrupt') {
    await runKekCommand(cmd(arg!,op), point => {
      if (at===point) process.kill(process.pid,'SIGKILL');
    });
    throw Error('fault_point_not_reached');
  }
  const key = Buffer.from(fs.readFileSync('/work/vault/'+op+'.hex','ascii'),'hex');
  const env = mode==='unconfigured' || mode==='legacy' ? {} : { DREAMSSO_KEK_CONTROL:mode==='old-baseline'?'/work/old-control':control };
  process.env.DREAMSSO_DB_MODE='split';
  Object.assign(process.env,env);
  try {
    const release = await guardKekStartup({issuer,paths,databaseUrl,key,env});
    try {
      const pool=new pg.Pool(config);
      try { await verifySchema(pool); } finally {await pool.end();}
      delete process.env.DREAMSSO_KEK_CONTROL;
      if (mode==='legacy') {
        await assert.rejects(runKekCommand(cmd('enroll',op)));
      }
      if (mode==='overlap') {
        assert.ok(registrationHeld());
        await assert.rejects(runKekCommand(cmd('rotate',arg!)));
        assert.equal(fs.existsSync(control+'/intent.json'),false);
      }
      if (mode==='write') {
        // Model a new credential, revocation and queued notification after
        // the irreversible release decision, without starting any sender.
        const registry=new ManagedPeers(paths.stateDirectory,loadRuntimeTrustConfig(paths.file),key);
        try { await registry.retire('active','fixture'); } finally { await registry.close(); }
        const db=new pg.Client(config);
        await db.connect();
        try {
          const {config: fixtureConfig}=await import('../src/config.js');
          fixtureConfig.keyEncryptionKey=key.toString('hex');
          const { sealSecret }=await import('../src/secretbox.js');
          const {rows:[user]}=await db.query("INSERT INTO identities(sub,username,display_name) VALUES(gen_random_uuid(),'newuser','Fixture') RETURNING sub");
          await db.query('INSERT INTO email_otps(user_sub,code_enc) VALUES($1,$2)',[user.sub,sealSecret('492657')]);
          await db.query("UPDATE oauth_clients SET disabled_at=now() WHERE client_id='active'");
          await db.query("INSERT INTO event_outbox(kind,target_client_id,payload) VALUES('backchannel_logout','account','{}')");
        } finally { await db.end(); }
      }
      if (mode==='preserved') {
        const inventory=await inspectKekFiles(paths,issuer,key);
        assert.deepEqual(inventory.blockers,[]);
        assert.equal(inventory.counts.pqRetiredPeers,2);
        const db=new pg.Client(config);
        await db.connect();
        try {
          const {config: fixtureConfig}=await import('../src/config.js');
          fixtureConfig.keyEncryptionKey=key.toString('hex');
          const { openSecret }=await import('../src/secretbox.js');
          const {rows:[row]}=await db.query("SELECT code_enc FROM email_otps JOIN identities ON identities.sub=user_sub WHERE username='newuser'");
          assert.equal(openSecret(row.code_enc),'492657');
          assert.equal((await db.query("SELECT 1 FROM oauth_clients WHERE client_id='active' AND disabled_at IS NOT NULL")).rowCount,1);
          assert.equal((await db.query("SELECT 1 FROM event_outbox WHERE status='pending'")).rowCount,2);
        } finally {await db.end();}
      }
    } finally {await release();}
  } finally {key.fill(0);}
}
try {await test(); console.log('admitted');} catch { console.log('denied'); process.exitCode=1; }
