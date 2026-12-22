import { createHash } from 'node:crypto';

const image = 'redis@sha256:6ab0b6e7381779332f97b8ca76193e45b0756f38d4c0dcda72dbb3c32061ab99';
const terminal = 'acct:ssorevoked:00000000-0000-4000-8000-000000000001';
const subject = '00000000-0000-4000-8000-000000000002';
const nonce = createHash('sha256').update(JSON.stringify(['synthetic-client', 'fixture-jti'])).digest('hex');
const replay = 'client-assertion:used:' + nonce;
// Give slower test hosts time to build an independent restore target. This
// sentinel lifetime does not alter the actual assertion verification window.
const fixtureLifetimeMs = 15 * 60_000;

function check(ok) {
  if (!ok) throw new Error('redis_rehearsal_failed');
}

/** Only the in-memory RDB produced by the synthetic lab belongs here. */
export async function redisSnapshot(lab, archive) {
  const restoring = archive !== undefined;
  if (restoring) check(Buffer.isBuffer(archive) && archive.length > 9 && archive.length < 1024 * 1024);
  await lab.start('redis', ['--platform','linux/amd64',
    '--read-only', '--cap-drop=ALL', '--security-opt=no-new-privileges',
    '--user', '10001:10001', '--tmpfs', '/data:rw,noexec,nosuid,nodev,size=16m,mode=0700,uid=10001,gid=10001',
    image, 'sh', '-ec', `
      until test -f /data/ready; do sleep 1; done
      exec redis-server --bind 127.0.0.1 --protected-mode yes --appendonly no --save '' \
        --dir /data --dbfilename dump.rdb --maxmemory-policy noeviction --loglevel warning
    `,
  ]);
  if (restoring) await lab.exec('redis', ['sh', '-ec', 'umask 077; cat > /data/dump.rdb'], archive);
  await lab.exec('redis', ['sh', '-ec', `
    touch /data/ready
    n=0
    until [ "$(redis-cli --raw PING 2>/dev/null)" = PONG ]; do
      n=$((n+1)); test "$n" -lt 30; sleep 1
    done
  `]);
  const call = async (...args) => (await lab.exec('redis', ['redis-cli', '--raw', ...args]))
    .toString('utf8').replace(/\n$/, '');
  const [seconds, micros] = (await call('TIME')).split('\n').map(Number);
  const now = seconds * 1000 + Math.floor(micros / 1000);
  check(Number.isSafeInteger(now));
  if (!restoring) {
    check(await call('DBSIZE') === '0');
    check(await call('SET', terminal, subject, 'NX') === 'OK');
    check(await call('SET', replay, '1', 'NX', 'PXAT', String(now + fixtureLifetimeMs)) === 'OK');
    check(await call('SAVE') === 'OK');
  }
  check(await call('DBSIZE') === '2');
  const bytes = await lab.exec('redis', ['cat', '/data/dump.rdb']);
  check(bytes.length > 9 && bytes.length < 1024 * 1024 && bytes.indexOf('REDIS') === 0);
  if (restoring) check(bytes.equals(archive));

  // Drop the bootstrap privileges before reading either sentinel. RDB files
  // carry data and expiry times, so apply the same ACL separately on restore.
  check(await call('ACL', 'SETUSER', 'default', 'reset', 'on', 'nopass', '+get', '+strlen',
    '+pexpiretime', '%R~' + terminal, '%R~' + replay) === 'OK');
  check(await call('GET', terminal) === subject && await call('GET', replay) === '1');
  check(await call('STRLEN', terminal) === String(subject.length) && await call('STRLEN', replay) === '1');
  check(await call('PEXPIRETIME', terminal) === '-1');
  const expiresAtMs = Number(await call('PEXPIRETIME', replay));
  check(Number.isSafeInteger(expiresAtMs) && expiresAtMs > now && expiresAtMs <= now + fixtureLifetimeMs);
  if (!restoring) check(expiresAtMs === now + fixtureLifetimeMs);
  return { archive: bytes, evidence: { bytes: bytes.length, keys: 2, terminalPersistent: true, expiresAtMs } };
}
