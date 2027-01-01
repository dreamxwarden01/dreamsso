import { randomBytes, randomUUID } from 'node:crypto';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { mkdtemp, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
const exec = promisify(execFile), context = process.env.DREAMSSO_TEST_DOCKER_CONTEXT || 'orbstack';
const name = 'dreamsso-role-test-' + randomUUID(), directory = await mkdtemp(join(tmpdir(), 'dreamsso-role-db-'));
const redisName = 'dreamsso-auth-redis-' + randomUUID();
const password = randomBytes(24).toString('hex'), created = [];
const docker = (...args) => exec('docker', ['--context', context, ...args]);
try {
  const environmentFile = join(directory, 'postgres.env');
  await writeFile(environmentFile, `POSTGRES_DB=dreamsso_role_sync_test\nPOSTGRES_USER=dreamsso_role_sync_test\nPOSTGRES_PASSWORD=${password}\n`, { mode: 0o600 });
  console.info('Starting an isolated PostgreSQL test container.');
  await docker('run', '--detach', '--name', name, '--label', 'dreamsso.scope=role-sync-local-test', '--env-file', environmentFile,
    '--cpus', '1', '--memory', '768m', '--publish', '127.0.0.1::5432', '--tmpfs', '/var/lib/postgresql:rw,size=512m', 'postgres:18');created.push(name);
  await docker('run', '--detach', '--name', redisName, '--label', 'dreamsso.scope=auth-local-test',
    '--cpus', '0.5', '--memory', '128m', '--publish', '127.0.0.1::6379', '--tmpfs', '/data:rw,size=32m', 'redis:7-alpine',
    'redis-server', '--save', '', '--appendonly', 'no', '--maxmemory', '32mb', '--maxmemory-policy', 'noeviction');created.push(redisName);
  let ready = false;
  for (let attempt = 0; attempt < 80; attempt++) {
    try {
      await docker('exec', name, 'pg_isready', '-h', '127.0.0.1', '-U', 'dreamsso_role_sync_test', '-d', 'dreamsso_role_sync_test');
      await docker('exec', redisName, 'redis-cli', 'ping');ready = true;break;
    }
    catch { await new Promise(resolve => setTimeout(resolve, 250)); }
  }
  if (!ready) throw new Error('Test database did not become ready.');
  const { stdout } = await docker('port', name, '5432/tcp'), match = /^127\.0\.0\.1:(\d+)\s*$/.exec(stdout);
  if (!match) throw new Error('Unexpected test database network binding.');
  const { stdout: redisPort } = await docker('port', redisName, '6379/tcp'), redisMatch = /^127\.0\.0\.1:(\d+)\s*$/.exec(redisPort);
  if (!redisMatch) throw new Error('Unexpected test Redis network binding.');
  const redisUrl = `redis://127.0.0.1:${redisMatch[1]}/15`;
  const env = { ...process.env, DOTENV_CONFIG_PATH: '/dev/null',
    DREAMSSO_ROLE_SYNC_TEST_DATABASE_URL: `postgresql://dreamsso_role_sync_test:${password}@127.0.0.1:${match[1]}/dreamsso_role_sync_test`,
    DREAMSSO_AUTH_TEST_REDIS_URL: redisUrl, TEST_REDIS_URL: redisUrl };
  const result = await exec(process.execPath, ['--import', 'tsx', '--test', '--test-concurrency=1', 'tests/roles-sync.database.test.ts', 'tests/event-outbox.database.test.ts', 'tests/role-administration.database.test.ts', 'tests/role-authority.database.test.ts', 'tests/role-migration.database.test.ts', 'tests/org-proof.database.test.ts', 'tests/registration-role-lock.database.test.ts', 'tests/signing-key-rotation.database.test.ts', 'tests/code-redemption.database.test.ts', 'tests/account-security-redis.test.ts', 'tests/auth-client-assertion.redis.test.ts', 'tests/session-revocation.database.test.ts', 'tests/login-flow.database.test.ts', 'tests/email-otp-quota.database.test.ts', 'tests/mail-reservation-compensation.database.test.ts', 'tests/mail-send-limit.redis.test.ts', 'tests/auth-attempts.redis.test.ts', 'tests/login-transaction.redis.test.ts', 'tests/reset-flow-generation.database.test.ts', 'tests/reset-rate-attempts.database.test.ts', 'tests/setup-login-flow.database.test.ts', 'tests/email-otp-lifecycle.database.test.ts', 'tests/account-status.database.test.ts', 'tests/auth-bearer-liveness.database.test.ts','tests/client-delivery.database.test.ts', 'tests/invitations.database.test.ts', 'tests/registration-invitations.database.test.ts', 'tests/passkey-labels.database.test.ts', 'tests/profile-changes.database.test.ts', 'tests/profile-delivery.database.test.ts', 'tests/invitation-email-ownership.database.test.ts', 'tests/email-change-operations.database.test.ts','tests/registration-handoff.redis.test.ts','tests/registration-welcome.database.test.ts','tests/user-provisioning.database.test.ts','tests/attestation.database.test.ts'], { env, maxBuffer:8*1024*1024 });
  process.stdout.write(result.stdout);process.stderr.write(result.stderr);
} catch (error) {
  // The subprocess environment contains an ephemeral password; do not dump the error object.
  console.error('Isolated database tests failed.');if (error.stdout) process.stdout.write(error.stdout);
  if (error.stderr) process.stderr.write(error.stderr);process.exitCode = 1;
} finally {
  for (const container of created.reverse()) {
    try { await docker('rm', '--force', container);console.info('Test container removed.'); }
    catch { console.error('Test container cleanup failed: ' + container);process.exitCode = 1; }
  }
  await rm(directory, { recursive: true, force: true });
}
