// No endpoints, archives or application credentials accepted. Two independent,
// networkless labs. Only generated fixtures and a small code packet enter them.
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { setTimeout as wait } from 'node:timers/promises';
import { redisSnapshot } from './fixtures/kek-redis.mjs';

const context = process.env.DREAMSSO_TEST_DOCKER_CONTEXT || 'orbstack';
const node = 'node:26.15.0-bookworm-slim@sha256:4a5807762790d6e489c993634938788d597859e636be4c5219f4f3690119ba2f';
const postgres = 'postgres@sha256:742f40ea20b9ff2ff31db5458d127452988a2164df9e17441e191f3b72252193';
const issuer = 'https://login.synthetic.invalid';
const database = 'sso_kek_inventory';
const tables = ['signing_keys','totp_credentials','email_otps','email_change_operations',
  'invitation_mail_jobs','settings','registration_completions'];
const digest = bytes => createHash('sha256').update(bytes).digest('hex');
let phase = 'prepare', interrupted = false;
for (const sig of ['SIGINT', 'SIGTERM']) process.once(sig, () => { interrupted = true; });

// Never include process output or arguments in exceptions. SQL, dumps, key
// material and even synthetic marker values must stay out of the logs.
async function capture(binary, args, input, allowed = [0]) {
  const p = spawn(binary, args, {env:{...process.env,COPYFILE_DISABLE:'1'}, stdio:['pipe','pipe','pipe']});
  const stdout = [], stderr = [];
  let size = 0;
  for (const [stream, parts] of [[p.stdout, stdout],[p.stderr, stderr]]) {
    stream.on('data', chunk => {
      size += chunk.length;
      if (size > 64 * 1024 * 1024) p.kill();
      else parts.push(chunk);
    });
  }
  p.stdin.on('error', () => {});
  p.stdin.end(input);
  const code = await new Promise((resolve, reject) => {
    p.once('error', reject);
    p.once('close', resolve);
  });
  if (!allowed.includes(code)) {
    const error = Buffer.concat(stderr).toString();
    const category = ['Unexpected KEK','quiesced','Expected','Unexpected DreamSSO','Complete the split-v1','must be owner','permission denied','Cannot change ownership', 'Operation not permitted', 'Permission denied',
      'Read-only file system','No such file or directory','Cannot find module','Cannot find package',
      'No space left on device','fixture_seed_failed','invalid_rehearsal_config','invalid_rehearsal_environment',
      'fixture_not_empty','ERR_MODULE_NOT_FOUND','already exists','invalid input syntax','does not exist',
      'redis_rehearsal_failed','role','syntax error','violates','unrecognized option','EACCES','TypeError',
      'assertion','timed out','not running','no matching manifest','mount denied'].find(tag => error.includes(tag));
    if (!args.some(arg => arg.includes('pg_isready')))
      console.error('Isolated command failed:', category ?? 'unclassified', code);
    throw Error('subprocess_failed');
  }
  return {stdout: Buffer.concat(stdout), stderr: Buffer.concat(stderr), code};
}
const docker = (args, input, allowed) => capture('docker', ['--context',context,...args], input, allowed);

async function packet(rotation = false) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'sso-kek-code-'));
  try {
    await capture(process.execPath, ['node_modules/typescript/bin/tsc','--target','ES2022','--module','NodeNext',
      '--rootDir','.','--outDir',root,'--noCheck','src/scripts/kek-inventory.ts','tests/kek-rehearsal-seed.ts',
      ...(rotation ? ['src/scripts/kek-maintenance.ts','src/pqc/stateFileWorker.ts','tests/kek-test-worker.ts','tests/kek-migration-worker.ts'] : [])]);
    if (rotation) fs.cpSync('db',path.join(root,'db'),{recursive:true});
    fs.writeFileSync(path.join(root,'package.json'),'{"type":"module"}');
    const {packages} = JSON.parse(fs.readFileSync('package-lock.json','utf8'));
    const included = new Set();
    function add(name) {
      if (included.has(name)) return;
      const dir = 'node_modules/' + name;
      assert.ok(packages[dir] && fs.lstatSync(dir).isDirectory());
      included.add(name);
      fs.cpSync(dir,path.join(root,dir), {recursive:true,filter:f => !fs.lstatSync(f).isSymbolicLink()});
      for (const dep of Object.keys(packages[dir].dependencies ?? {})) {
        if (!fs.existsSync(dir+'/node_modules/'+dep)) add(dep);
      }
    }
    for (const name of ['pg','jose','dotenv','@peculiar/x509','reflect-metadata','otplib','uuidv7','undici']) add(name);
    return (await capture('tar',['-cf','-','-C',root,'.'])).stdout;
  } finally {
    fs.rmSync(root,{recursive:true,force:true});
  }
}

async function isolated(run) {
  const prefix = 'sso-kek-' + randomUUID() + '-';
  const containers = [], volumes = [];
  const lab = {
    async start(name, args) {
      if (interrupted) throw Error('interrupted');
      const id = prefix+name;
      await docker(['create','--pull=never','--name',id,'--network','none','--restart','no',
        '--ulimit','core=0','--log-driver','none','--memory','768m','--cpus','2',...args]);
      containers.push(id);
      await docker(['start',id]);
      const mode = await docker(['inspect','--format','{{.HostConfig.NetworkMode}}', id]);
      assert.equal(mode.stdout.toString().trim(), 'none');
    },
    async exec(name, args, input) {
      if (interrupted) throw Error('interrupted');
      return (await docker(['exec','-i',prefix+name,...args], input)).stdout;
    },
    async volume(name) {
      const id = prefix + name;
      await docker(['volume','create',id]);
      volumes.push(id);
      return id;
    },
    prefix,
  };
  try { return await run(lab); }
  finally {
    let failed = false;
    for (const id of containers.reverse()) {
      try { await docker(['rm','--force','--volumes',id]); } catch { failed = true; }
    }
    for (const id of volumes.reverse()) {
      try { await docker(['volume','rm',id]); } catch { failed = true; }
    }
    if (failed) throw Error('cleanup_failed');
  }
}

async function cluster(lab, durable = false, name = 'pg') {
  const socket = await lab.volume(name+'-socket');
  await lab.start(name,['--platform','linux/amd64',...(durable ? ['-v',(await lab.volume('postgres-data'))+':/var/lib/postgresql/data'] : ['--tmpfs','/var/lib/postgresql/data:rw,size=512m']),'-v',socket+':/var/run/postgresql',
    '-e','POSTGRES_HOST_AUTH_METHOD=trust','-e','POSTGRES_DB='+database,postgres,
    '-c','listen_addresses=','-c','log_min_error_statement=panic']);
  await waitForDatabase(lab,name);
  return socket;
}

async function waitForDatabase(lab,name='pg') {
  for (let i=0; i<120; i++) {
    try {
      // Ignore the image's temporary init server.
      await lab.exec(name,['sh','-ec','test "$(cat /proc/1/comm)" = postgres && pg_isready -U postgres -d '+database]);
      return;
    } catch { if (interrupted) break; await wait(250); }
  }
  throw Error('db_start_failed');
}

const sql = (lab, input) => lab.exec('pg',['psql','-XAtq','-v','ON_ERROR_STOP=1','-U','postgres','-d',database], input);
const reader = (lab) => sql(lab, 'CREATE ROLE dreamsso_kek_reader LOGIN NOINHERIT; REVOKE TEMPORARY ON DATABASE '+
  database+' FROM PUBLIC; GRANT SELECT ON '+tables.join(',')+' TO dreamsso_kek_reader;');
const databaseFingerprint = async lab => digest(await sql(lab,
  'BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY; SET LOCAL timezone TO \'UTC\';\n'+
  [...tables,'identities','oauth_clients','invitation_codes','event_outbox','event_destinations'].map(t =>
    "SELECT '"+t+"', to_jsonb(t)::text FROM public."+t+" t ORDER BY 2;").join('\n')+'\nROLLBACK;'));
const files = lab => lab.exec('check',['tar','--sort=name','--format=gnu','--numeric-owner','--mtime=@0','-C','/bundle','-cf','-','.']);

async function nodeWorker(lab,name,socket,volume,code,key,readOnly,control) {
  await lab.start(name,['--read-only','--cap-drop=ALL','--security-opt','no-new-privileges',
    '--tmpfs','/work:rw,size=128m,mode=0700','-w','/work','-e','DOTENV_CONFIG_PATH=/dev/null',
    '-v',socket+':/run/pg:ro','-v',volume+':/bundle'+(readOnly?':ro':''),
    ...(control?['-v',control+':/bundle/control'+(readOnly?':ro':'')]:[]),node,'sleep','infinity']);
  await lab.exec(name,['tar','--no-same-owner','-xf','-'],code);
  await lab.exec(name,['sh','-ec','umask 077; cat > test-key'],key);
}

async function inspect(lab, expected = 'checked', reason, file = 'test-key') {
  const code = {checked:0, blocked:2, incomplete:1}[expected];
  const result = await docker(['exec',lab.prefix+'check','node','src/scripts/kek-inventory.js',
    '/bundle','/run/pg','/work/'+file,issuer],undefined,[0,1,2]);
  assert.equal(result.stderr.length,0);
  const text = result.stdout.toString();
  assert.ok(!text.includes('synthetic-never-print-13579') && !text.includes(issuer) && !text.includes('/bundle'));
  const report = JSON.parse(text);
  assert.equal(report.scope,'offline-sso-kek');
  if (result.code !== code) {
    const tags = report.blockers.filter(b => /^(db|pq|inventory)_[a-z_]+$/.test(b));
    console.error('Unexpected inventory result:', tags.length, 'fixed categories');
  }
  assert.equal(result.code,code);
  assert.equal(report.status,expected);
  if (reason && file === 'test-key') assert.deepEqual(report.blockers,[reason]);
  else if (reason) assert.ok(report.blockers.includes(reason));
  return report;
}

function validateReport(report) {
  const expected = {
    ciphertexts:11, invalid_ciphertexts:0, signing_current:1, signing_retired:1,
    totp_credentials:2, totp_pending:1, email_otps:1, email_change_operations:2, email_change_tokens:1,
    invitation_mail_jobs:2, invitation_payloads:1, settings_sealed:4, registration_retry_expired:1,
    registration_retry_active:0, pqActiveKeys:1, pqDirectoryKeys:1, pqProvisionedRoots:1, pqRotationFiles:1,
    pqManagedPeers:4, pqActivatedPeers:1, pqRetiredPeers:1, pqSuspendedPeers:1, pqRootWitnesses:1, pqReceiverFloors:1, pqArchivedFloors:1,
    pqUnknownFiles:0, pqStateFiles:16, pqLockFiles:16, pqPendingActivation:1, pqOperationalKeys:1,
  };
  for (const [name, value] of Object.entries(expected)) {
    if (report.counts[name] !== value) throw Error('count_' + name);
  }
  assert.deepEqual(report.blockers,[]);
}

function verifyBundle(manifest, archive) {
  if (archive.id !== manifest.id || manifest.version !== 1) throw Error('point_mismatch');
  for (const name of ['database','files','redis']) {
    if (!Buffer.isBuffer(archive[name]) || !archive[name].length || digest(archive[name]) !== manifest[name])
      throw Error('artifact_mismatch');
  }
}

async function rehearsal(key) {
  assert.equal(process.argv.length, 2);
  const endpoint = (await docker(['context','inspect',context,'--format','{{.Endpoints.docker.Host}}'])).stdout;
  assert.ok(endpoint.toString().startsWith('unix://'));
  const code = await packet();
  const {manifest,archive} = await isolated(async lab => {
    phase = 'source cluster';
    const socket = await cluster(lab), volume = await lab.volume('bundle');
    phase = 'source schema';
    await sql(lab,fs.readFileSync('db/schema.sql'));
    await reader(lab);
    phase = 'source files';
    await nodeWorker(lab,'writer',socket,volume,code,key,false);
    phase = 'seed script';
    await lab.exec('writer',['touch','.synthetic-lab']);
    await lab.exec('writer',['node','tests/kek-rehearsal-seed.js']);
    phase = 'stop writer';
    await docker(['stop','-t','1',lab.prefix+'writer']);
    phase = 'source isolation';
    await nodeWorker(lab,'check',socket,volume,code,key,true);
    phase = 'source redis';
    const redis = await redisSnapshot(lab);
    phase = 'source inventory';
    const before = await databaseFingerprint(lab);
    phase = 'source PQ archive';
    const source = await files(lab);
    phase = 'source CLI';
    const report = await inspect(lab);
    validateReport(report);
    assert.equal(await databaseFingerprint(lab),before);
    assert.equal(digest(await files(lab)),digest(source));
    phase = 'source backup';
    const dump = await lab.exec('pg',['pg_dump','-Fc','--no-owner','--no-privileges','-U','postgres',database]);
    const id = randomUUID();
    return {
      manifest:{id,version:1,database:digest(dump),files:digest(source),redis:digest(redis.archive),
        evidence:redis.evidence,logical:before,report},
      archive:{id,database:dump,files:source,redis:redis.archive},
    };
  });
  console.log('Source checks passed. Source containers and volumes removed.');
  phase = 'archive checks';
  verifyBundle(manifest,archive);
  assert.throws(()=>verifyBundle(manifest,{...archive,id:randomUUID()}),/point_mismatch/);
  for (const name of ['database','files','redis']) {
    assert.throws(()=>verifyBundle(manifest,{...archive,[name]:undefined}),/artifact_mismatch/);
    assert.throws(()=>verifyBundle(manifest,{...archive,[name]:archive[name].subarray(1)}),/artifact_mismatch/);
  }
  await isolated(async lab => {
    phase = 'fresh destination';
    const socket = await cluster(lab), volume = await lab.volume('bundle');
    // Only the reader gets a key and SQL socket. The archive unpacker has neither.
    await lab.start('restore',['--read-only','--cap-drop=ALL','--security-opt','no-new-privileges',
      '-v',volume+':/bundle',node,'sleep','infinity']);
    phase = 'restore PQ snapshot';
    await lab.exec('restore',['tar','--no-same-owner','-C','/bundle','-xpf','-'],archive.files);
    phase = 'restore database';
    await lab.exec('pg',['pg_restore','-U','postgres','--single-transaction','--no-owner','--no-privileges',
      '-d',database],archive.database);
    await reader(lab);
    phase = 'restore redis';
    const redis = await redisSnapshot(lab,archive.redis);
    assert.deepEqual(redis.evidence,manifest.evidence);
    phase = 'destination inventory';
    await nodeWorker(lab,'check',socket,volume,code,key,true);
    const report = await inspect(lab);
    validateReport(report);
    assert.deepEqual(report,manifest.report);
    assert.equal(await databaseFingerprint(lab),manifest.logical);
    assert.equal(digest(await files(lab)),manifest.files);
    console.log('Restore verified: matching SQL content, PQ files, counts, Redis markers and expiry times.');

    phase = 'wrong key';
    await lab.exec('check',['sh','-ec','umask 077; cat > wrong-key'],randomBytes(32).toString('hex'));
    const wrong = await inspect(lab,'incomplete','pq_publisher_invalid','wrong-key');
    assert.equal(wrong.counts.invalid_ciphertexts,11);
    assert.equal(await databaseFingerprint(lab),manifest.logical);
    assert.equal(digest(await files(lab)),manifest.files);
    // Keep originals in a test-only schema inaccessible to the reader. Undo
    // each mutation and check a healthy report before testing the next one.
    const clean = async () => assert.deepEqual(await inspect(lab), manifest.report);
    await sql(lab, `CREATE SCHEMA lab;
      CREATE TABLE lab.timing AS SELECT completed_at, retry_until FROM registration_completions;
      CREATE TABLE lab.otp AS SELECT code_enc FROM email_otps;`);
    await clean();
    phase = 'pending registration';
    await sql(lab,"UPDATE registration_completions SET completed_at=now(), retry_until=now()+interval '10 minutes';");
    await inspect(lab,'blocked','db_registration_retry_active');
    await sql(lab,'UPDATE registration_completions SET (completed_at,retry_until)=(SELECT * FROM lab.timing);');
    await clean();
    phase = 'damaged row';
    await sql(lab,"UPDATE email_otps SET code_enc=substring(code_enc from 2);");
    const damaged = await inspect(lab,'incomplete','db_otp_invalid');
    assert.equal(damaged.counts.invalid_ciphertexts,1);
    await sql(lab,'UPDATE email_otps SET code_enc=(SELECT code_enc FROM lab.otp);');
    await clean();
    phase = 'missing lock';
    await lab.exec('restore',['mv','/bundle/state/purpose.bin.lock','/bundle/held-lock']);
    await inspect(lab,'incomplete','pq_lock_missing');
    await lab.exec('restore',['mv','/bundle/held-lock','/bundle/state/purpose.bin.lock']);
    await clean();
    phase = 'missing trust state';
    await lab.exec('restore',['mv','/bundle/state/publisher-floor.json','/bundle/held-floor']);
    await inspect(lab,'incomplete','pq_publisher_invalid');
    await lab.exec('restore',['mv','/bundle/held-floor','/bundle/state/publisher-floor.json']);
    await clean();
    phase = 'overprivileged role';
    await sql(lab,'GRANT UPDATE ON public.settings TO dreamsso_kek_reader;');
    await inspect(lab,'incomplete','db_reader_required');
    await sql(lab,'REVOKE UPDATE ON public.settings FROM dreamsso_kek_reader;');
    await clean();
    assert.equal(await databaseFingerprint(lab),manifest.logical);
    assert.equal(digest(await files(lab)),manifest.files);
  });
  console.log('Negative checks passed. Destination containers and volumes removed.');
}

const key = Buffer.from(randomBytes(32).toString('hex'));
try {
  if (process.argv.length === 3 && process.argv[2] === '--rotate') {
    phase = 'rotation';
    const endpoint = await docker(['context','inspect',context,'--format','{{.Endpoints.docker.Host}}']);
    assert.ok(endpoint.stdout.toString().startsWith('unix://'));
    const { rotate } = await import('./fixtures/kek-rotation.mjs');
    const code = await packet(true);
    await isolated(lab => rotate({ lab, docker, key, code, cluster, waitForDatabase, sql, nodeWorker, node,
      database, issuer, tables, stage: name => {phase = name;} }));
    console.log('Rotation lab containers and volumes removed.');
  } else await rehearsal(key);
} catch (error) {
  // Fixed diagnostic categories only. No child logs, arguments or data.
  const code = /^(cleanup_failed|count_[A-Za-z_]+)$/.test(error.message) ? error.message : 'failed';
  console.error('KEK rehearsal',phase,code);
  process.exitCode = 1;
} finally {
  key.fill(0);
}
