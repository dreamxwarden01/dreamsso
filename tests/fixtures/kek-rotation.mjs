import fs from 'node:fs';
import { setTimeout as delay } from 'node:timers/promises';
import assert from 'node:assert/strict';
import { randomBytes, randomUUID } from 'node:crypto';

export async function rotate({lab,docker,key,code,cluster,waitForDatabase,sql,nodeWorker,node,
  issuer,database,tables,stage}) {
  stage('synthetic generation setup');
  const socket=await cluster(lab,true), volume=await lab.volume('bundle');
  const provision = file => lab.exec('pg',['psql','-XAtq','-v','ON_ERROR_STOP=1','-v',
    'target_database='+database,'-U','postgres','-d',database,'-f','-'],fs.readFileSync('db/ops/'+file+'.sql'));
  await sql(lab,'CREATE EXTENSION citext; CREATE EXTENSION pgcrypto;');
  await provision('bootstrap-roles');
  const control=await lab.volume('independent-control');
  await lab.start('migrator',['--read-only','--cap-drop=ALL','--security-opt','no-new-privileges',
    '--tmpfs','/work:rw,size=128m,mode=0700','-w','/work','-v',socket+':/run/pg:ro',
    '-v',control+':/control:ro',node,'sleep','infinity']);
  await lab.exec('migrator',['tar','--no-same-owner','-xf','-'],code);
  const migrate = async (mode, expected) => {
    const result=await docker(['exec',lab.prefix+'migrator','node','tests/kek-migration-worker.js',mode],undefined,[0,1]);
    const report=result.stdout.toString().trim();
    assert.equal(result.stderr.length,0);
    if(expected==='blocked') assert.equal(report,'blocked');
    else if(expected==='initial') assert.ok(report.startsWith('ready '));
    else assert.equal(report,'ready '+expected);
    assert.equal(result.code,expected==='blocked'?1:0);
  };
  await migrate('bootstrap','initial');
  await migrate('without-control',0);
  await nodeWorker(lab,'tool',socket,volume,code,key,false,control);
  const run=(...args)=>lab.exec('tool',args);
  await run('touch','.synthetic-lab');
  await run('node','tests/kek-rehearsal-seed.js');
  await run('chmod','0700','/bundle/control');
  await run('mkdir','-m','0700','/work/vault');
  const vault='/work/vault/';
  const store=async (bytes=randomBytes(32).toString('hex'))=>{
    const id=randomUUID();
    await lab.exec('tool',['sh','-ec','umask 077; cat > "$1"','write-key',vault+id+'.hex'],bytes);
    return id;
  };
  const sameKeyNewOperation=async id=>{
    const alias=randomUUID();
    await run('cp',vault+id+'.hex',vault+alias+'.hex');
    return alias;
  };
  const worker=async(args,expected)=>{
    const result=await docker(['exec',lab.prefix+'tool','node',...args],undefined,[0,1,137]);
    if (result.code!==expected) console.error('Unexpected exit:',args[1],result.code,'wanted',expected);
    assert.equal(result.stderr.length,0);
    assert.equal(result.code,expected);
    return result.stdout.toString().trim();
  };
  const gate=async(id,open,mode='startup',...rest)=>{
    const output=await worker(['tests/kek-test-worker.js',mode,id,...rest],open?0:1);
    assert.equal(output,open?'admitted':'denied');
  };
  const command=async(action,id,phase,epoch)=>{
    const output=await worker(['src/scripts/kek-maintenance.js',action,'/bundle','/run/pg','/work/vault',issuer,id],
      phase==='stopped'?1:0);
    const report=JSON.parse(output);
    assert.equal(report.phase,phase);
    if (epoch) assert.equal(report.epoch,String(epoch));
    return report;
  };
  const interrupt=async(action,id,point)=>{
    await worker(['tests/kek-test-worker.js','interrupt',id,action,point],137);
    // Abrupt shutdown of the isolated PostgreSQL PID 1. Keep WAL and PGDATA
    // in this run's Docker volume. No control process survives between calls.
    await docker(['kill','--signal=KILL',lab.prefix+'pg']);
    await docker(['start',lab.prefix+'pg']);
    await waitForDatabase(lab);
  };

  const A=await store(key), B=await store();
  stage('whole deployment lease');
  await gate(A,true,'deployment');
  console.log('Whole-deployment shared lock, maintenance HOLD handoff and CLOSED refusal passed.');
  stage('first enrollment');
  await gate(A,true,'legacy');
  stage('provision dedicated KEK identities');
  await provision('bootstrap-kek');
  await provision('bootstrap-kek');
  await gate(A,false);
  await migrate('without-control','blocked');
  await migrate('controlled','blocked');
  console.log('Separate migration and maintenance roles provisioned. Empty ledger refused.');
  await interrupt('enroll',A,'intent');
  await command('abort',A,'aborted',0);
  await interrupt('enroll',A,'before_commit');
  await gate(A,false);
  await interrupt('recover',A,'committed');
  await gate(A,false);
  await interrupt('recover',A,'selected');
  await command('recover',A,'sealed',1);
  await migrate('controlled','blocked');
  await gate(A,false);
  await command('release',A,'open',1);
  await gate(A,true);
  await migrate('controlled',0);
  await migrate('without-control','blocked');
  await provision('bootstrap-roles');
  await provision('bootstrap-kek');
  await migrate('controlled',0);
  await run('mv','/bundle/control/released.json','/bundle/control/held-release');
  await gate(A,false);
  await command('release',A,'stopped');
  await migrate('controlled','blocked');
  await run('mv','/bundle/control/held-release','/bundle/control/released.json');
  await gate(A,false,'unconfigured');
  // Neither the migrator nor a service may authorize itself to write a
  // generation. The maintenance login has only the specific column grants.
  const privileges=await sql(lab,`SELECT NOT has_any_column_privilege('dreamsso_migrator','public.sso_kek_epochs','INSERT,UPDATE')
    AND NOT has_any_column_privilege('dreamsso_runtime','public.sso_kek_epochs','INSERT,UPDATE')
    AND NOT has_schema_privilege('dreamsso_kek_maintainer','public','CREATE')
    AND NOT has_table_privilege('dreamsso_kek_maintainer','public.identities','SELECT')
    AND NOT has_column_privilege('dreamsso_kek_maintainer','public.email_otps','attempts','UPDATE')
    AND has_column_privilege('dreamsso_kek_maintainer','public.email_otps','code_enc','UPDATE')
    AND NOT has_any_column_privilege('dreamsso_kek_reader','public.settings','UPDATE')`);
  assert.equal(privileges.toString().trim(),'t');
  const audit=await worker(['src/scripts/kek-inventory.js','/bundle','/run/pg',vault+A+'.hex',issuer],0);
  assert.equal(JSON.parse(audit).status,'checked');
  await sql(lab,"CREATE SCHEMA fixture; CREATE TABLE fixture.evidence AS SELECT release_tag FROM sso_kek_epochs; UPDATE sso_kek_epochs SET release_tag=repeat('0',64)");
  await migrate('controlled','blocked');
  await gate(A,false);
  await sql(lab,'UPDATE sso_kek_epochs SET release_tag=(SELECT release_tag FROM fixture.evidence)');
  await gate(A,true);
  stage('live migration holds both deployment locks');
  const waitMarker = path => run('sh','-ec',
    'for i in $(seq 1 200); do test ! -e "$1" || exit 0; sleep 0.05; done; exit 1','wait',path);
  const holdMigration=worker(['tests/kek-test-worker.js','pin-migration',A],0);
  await waitMarker('/work/waiting');
  const online='-- dreamsso: online\nSELECT pg_advisory_xact_lock(981273451::bigint);\n'+
    'CREATE TABLE public.integration_marker (id int PRIMARY KEY);\n';
  await lab.exec('migrator',['sh','-ec','cat > db/migrations/960-deployment-test.sql'],online);
  const migration=migrate('controlled',1);
  try {
    let waiting=false;
    for (let i=0;i<100&&!waiting;i++) {
      const blocked=await sql(lab,'SELECT count(*) FROM pg_locks WHERE locktype=\'advisory\' AND objid=981273451 AND NOT granted;');
      waiting=blocked.toString().trim()==='1';
      if (!waiting) await delay(50);
    }
    assert.ok(waiting);
    await command('drain',B,'stopped');
    assert.equal((await run('sh','-ec','test ! -e /bundle/control/drain; echo ok')).toString().trim(),'ok');
  } finally {
    await run('touch','/work/continue');
    await Promise.all([holdMigration,migration]);
  }
  await migrate('controlled',0);
  assert.equal((await sql(lab,"SELECT count(*) FROM schema_migrations WHERE filename='960-deployment-test.sql'")).toString().trim(),'1');
  stage('rotation holds maintenance lock and persistent intent');
  await command('drain',B,'drained');
  const holding=worker(['tests/kek-test-worker.js','hold-rotation',B],0);
  await waitMarker('/work/rotating');
  try {
    assert.equal((await sql(lab,"SELECT count(*) FROM pg_locks WHERE locktype='advisory' AND objid=491702326 AND mode='ExclusiveLock' AND granted")).toString().trim(),'1');
    await migrate('controlled','blocked');
    await migrate('without-control','blocked');
  } finally {
    await run('touch','/work/finish-rotation');
    await holding;
  }
  await migrate('controlled','blocked');
  await command('abort',B,'aborted',1);
  await migrate('controlled',0);
  console.log('Concurrent online DDL and maintenance excluded each other. Durable intent blocked retry.');
  const oldDatabase=await lab.exec('pg',['pg_dump','-Fc','-U','postgres',database]);
  const oldState=await run('tar','-C','/bundle','-cf','-','state','trust');
  const oldControl=await run('tar','-C','/bundle/control','-cf','-','active.json','released.json');
  await gate(B,false);
  await command('enroll',B,'stopped');
  await run('mv','/bundle/control/active.json','/bundle/control/withheld');
  await gate(A,false);
  await run('mv','/bundle/control/withheld','/bundle/control/active.json');
  stage('writer isolation and receipt drain');
  await command('rotate',B,'stopped');
  await command('drain',B,'drained',1);
  await gate(A,true,'overlap',B);
  await migrate('controlled','blocked');
  await sql(lab,"UPDATE registration_completions SET completed_at=now(), retry_until=now()+interval '10 minutes'");
  await command('rotate',B,'stopped');
  await sql(lab,"UPDATE registration_completions SET completed_at=now()-interval '20 minutes', retry_until=now()-interval '10 minutes'");
  await command('cancel-drain',B,'open',1);
  await command('drain',B,'drained',1);
  stage('pre-commit abort');
  await interrupt('rotate',B,'rewrapped');
  await migrate('controlled','blocked');
  await gate(A,false);
  await run('mv',vault+B+'.hex','/work/held-candidate');
  await interrupt('abort',B,'abort_ready');
  await command('abort',B,'aborted',1);
  await run('mv','/work/held-candidate',vault+B+'.hex');
  await gate(A,true);
  console.log('Enrollment, service exclusion, receipt drain and pre-commit abort passed.');

  stage('sealed rollback');
  const sealed=await store();
  await command('drain',sealed,'drained');
  assert.equal((await command('rotate',sealed,'sealed',2)).changed,11);
  await gate(A,false);
  await gate(sealed,false);
  await command('verify',sealed,'sealed',2);
  await command('rollback',B,'stopped');
  const C=await store(key);
  await interrupt('rollback',C,'before_commit');
  await command('abort',C,'sealed',2);
  await gate(sealed,false);
  await interrupt('rollback',C,'committed');
  await gate(C,false);
  await interrupt('recover',C,'archived');
  await interrupt('recover',C,'installed');
  await command('recover',C,'sealed',3);
  await command('release',C,'open',3);
  await gate(C,true);
  await gate(sealed,false);
  console.log('Sealed rollback passed at a new epoch.');

  stage('fresh business state');
  await command('drain',B,'drained');
  await command('rotate',B,'sealed',4);
  await command('release',B,'open',4);
  await gate(B,true,'write');
  const E=await store(key);
  await command('rollback',E,'stopped');
  await command('drain',E,'drained');
  assert.equal((await command('rotate',E,'sealed',5)).changed,12);
  await command('release',E,'open',5);
  await gate(B,false);
  await gate(E,true,'preserved');
  console.log('Post-release reverse rewrap preserved new credential, revocation, user and outbox.');

  let previous=E, epoch=5;
  const releasePoints = ['before_release','approval_renamed','approved','release_pending','released'];
  for (const point of ['intent_renamed','intent','files','rewrapped','before_commit','commit_sent','committed',
      'archive_renamed','archived','state_renamed','installed','selection_renamed','selected','verified',
      'drain_cleared',...releasePoints]) {
    stage('recovery at '+point);
    const next=await store();
    await command('drain',next,'drained');
    const releasing=releasePoints.includes(point);
    if (releasing) await command('rotate',next,'sealed',epoch+1);
    await interrupt(releasing?'release':'rotate',next,point);
    await gate(previous,false);
    await gate(next,point==='released');
    // Keep the key correct: refusal must be caused by the wrong operation.
    await command('recover',await sameKeyNewOperation(next),'stopped');
    ++epoch;
    const expected=point==='released'?'open':['approval_renamed','approved','release_pending'].includes(point)?'approved':'sealed';
    // Crossing epoch 9 -> 10 must still use the numeric high-water mark.
    await command('recover',next,expected,epoch);
    await command('recover',next,expected,epoch);
    if (expected==='approved') {
      await command('rollback',await sameKeyNewOperation(previous),'stopped');
      await command('recover',next,'approved',epoch);
    }
    await command('release',next,'open',epoch);
    await gate(next,true,'preserved');
    await gate(previous,false);
    previous=next;
    console.log('Recovered:',point);
  }
  stage('stale operation and announcement checks');
  await command('recover',A,'stopped');
  await command('verify',previous,'open',epoch);
  await migrate('controlled',0);
  const {stdout}=await docker(['exec',lab.prefix+'pg','psql','-XAtq','-U','postgres','-d','sso_kek_inventory',
    '-c','SELECT count(*)::text FROM public.sso_kek_epochs']);
  assert.equal(Number(stdout),epoch);
  stage('external control volume against stale restore');
  // Independently restore the original DB and files. Their old key is valid.
  // The control volume must still enforce the latest release.
  const oldSocket=await cluster(lab,false,'old-pg'), oldVolume=await lab.volume('old-bundle');
  // Restore the independent cluster identities before the SQL archive. No
  // credentials are copied. Ownership and object ACLs come from pg_dump.
  await lab.exec('old-pg',['psql','-XAtq','-v','ON_ERROR_STOP=1','-U','postgres','-d',database],
    `CREATE ROLE dreamsso_runtime LOGIN NOINHERIT;
     CREATE ROLE dreamsso_owner NOLOGIN NOINHERIT;
     CREATE ROLE dreamsso_migrator LOGIN NOINHERIT;
     GRANT dreamsso_owner TO dreamsso_migrator WITH INHERIT FALSE, SET TRUE;
     CREATE ROLE dreamsso_kek_maintainer LOGIN NOINHERIT;
     CREATE ROLE dreamsso_kek_reader LOGIN NOINHERIT;
     REVOKE TEMPORARY ON DATABASE sso_kek_inventory FROM PUBLIC;`);
  stage('restore generation and permissions');
  await lab.exec('old-pg',['pg_restore','-U','postgres','--single-transaction','-d',database],oldDatabase);
  await nodeWorker(lab,'restore-old',oldSocket,oldVolume,code,key,false,control);
  const old=(...args)=>lab.exec('restore-old',args);
  await lab.exec('restore-old',['tar','--no-same-owner','-C','/bundle','-xpf','-'],oldState);
  await old('touch','.synthetic-lab');
  await old('mkdir','-m','0700','/work/vault');
  await old('cp','test-key',vault+A+'.hex');
  await old('mkdir','-m','0700','/work/old-control');
  await lab.exec('restore-old',['tar','--no-same-owner','-C','/work/old-control','-xpf','-'],oldControl);
  stage('independent release record positive control');
  // Positive control: a complete and coherent but stale set alone cannot detect its own age.
  assert.equal((await old('node','tests/kek-test-worker.js','old-baseline',A)).toString().trim(),'admitted');
  const stale=await docker(['exec',lab.prefix+'restore-old','node','tests/kek-test-worker.js','startup',A],undefined,[1]);
  assert.equal(stale.stdout.toString().trim(),'denied');
  await gate(previous,true,'preserved');
  console.log('Stale data and key with independent current control volume rejected.');
  console.log('All generation changes, interruptions and repeated recovery checks passed.');
}
