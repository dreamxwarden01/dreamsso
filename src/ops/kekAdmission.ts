import { createHmac, timingSafeEqual } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import pg from 'pg';
import { spawnSync } from 'node:child_process';
import { canonicalDigest, canonicalJson } from '../pqc/canonical.js';
import { PqcValidationError } from '../pqc/errors.js';
import { readOperatorFile } from '../pqc/operatorApplication.js';
import { loadRuntimeTrustConfig } from '../pqc/runtimeConfig.js';
import { clearPrivateStore, decodePrivateStore } from '../pqc/privateStore.js';
import { registerWriterLease, killStateWriters, readStateFile } from '../pqc/stateFile.js';
import { verifyKekArchive } from './kekFiles.js';

export const KEK_LOCK = 491_702_326;
// A drain can coexist with writers, but never with a schema job.
export const KEK_DRAIN_LOCK = KEK_LOCK + 1;
export type Paths = { file: string; stateDirectory: string };
export type Generation = {
  version: 1; epoch: string; operation: string; identity: string;
  predecessor: string | null; database: string; files: string; tag: string;
};
export type RecordState = { ticket: Generation; released: boolean; releaseTag: string|null };
export const operationId = (id: unknown): id is string =>
  typeof id === 'string' && /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(id);

export function requireGate(condition: unknown): asserts condition {
  if (!condition) throw Error('kek_admission_closed');
}

export function directory(dir: string): string {
  requireGate(path.isAbsolute(dir) && dir !== '/' && fs.realpathSync(dir) === dir);
  const info = fs.lstatSync(dir);
  requireGate(info.isDirectory() && (info.uid === 0 || info.uid === process.getuid?.()) && !(info.mode & 0o022));
  return dir;
}

// The descriptor pins a Linux open-file-description lock for the whole
// command, including the cross-store interval after the SQL commit.
export function controlLease(root:string, shared:boolean): number {
  requireGate(process.platform === 'linux');
  const fd = fs.openSync(directory(root),fs.constants.O_RDONLY|fs.constants.O_DIRECTORY|fs.constants.O_NOFOLLOW);
  return lockFd(fd,shared);
}

function lockFd(fd:number,shared:boolean) {
  try {
    const lease = spawnSync('/usr/bin/flock',[shared?'--shared':'--exclusive','--nonblock','3'],{
      stdio:['ignore','ignore','ignore',fd], env:{ NODE_V8_COVERAGE:undefined },
    });
    requireGate(lease.status===0);
    return fd;
  } catch (error) { fs.closeSync(fd); throw error; }
}

// The update supervisor owns a shared flock through health verification,
// including the interval AFTER its migration transaction commits. The host
// must publish HOLD while exclusive, then hand off the lease to this command.
// Both mounts are read-only. No maintenance command creates or clears HOLD.
export function deploymentLease(lock:string, flags:string): number {
  const fd=fs.openSync(lock,fs.constants.O_RDONLY|fs.constants.O_NOFOLLOW|fs.constants.O_NONBLOCK);
  const leased=lockFd(fd,false);
  try {
    const st=fs.fstatSync(fd);
    requireGate(st.isFile() && st.uid===0 && st.nlink===1 && (st.mode & 0o777)===0o644
      && fs.realpathSync(lock)===lock && st.ino===fs.lstatSync(lock).ino && st.dev===fs.lstatSync(lock).dev);
    requireGate(fs.lstatSync(directory(flags)).uid===0 && !present(path.join(flags,'CLOSED')));
    const marker=path.join(flags,'HOLD');
    const info=fs.lstatSync(marker);
    requireGate(info.uid===0 && info.isFile() && info.nlink===1 && (info.mode&0o777)===0o644
      && info.size===Buffer.byteLength('admission-closed\n') && fs.readFileSync(marker,'utf8')==='admission-closed\n');
    return leased;
  } catch (error) { fs.closeSync(leased); throw error; }
}

export function present(file: string) {
  return fs.lstatSync(file, { throwIfNoEntry:false }) !== undefined;
}

export function stored(file: string): unknown {
  const bytes = readOperatorFile(file, 16 * 1024);
  try {
    const value = JSON.parse(bytes.toString('utf8'));
    requireGate(Buffer.from(canonicalJson(value)).equals(bytes));
    return value;
  } finally { bytes.fill(0); }
}

// Bind a generation to a stable issuer, store and root. The roster, receiver
// floors and operational ring may legitimately advance after release.
export function identityOf(paths: Paths, issuer: string) {
  const pins = loadRuntimeTrustConfig(paths.file);
  requireGate(pins.issuer === issuer && pins.privateSealing === 'aes-256-gcm');
  return canonicalDigest({ issuer, storeId:pins.storeId, anchor:pins.ownAnchor });
}

export function authenticate(key: Buffer, domain: 'generation'|'intent'|'release', value: object): string {
  requireGate(key.length === 32 && key.some(b => b !== 0));
  return createHmac('sha256',key).update('dreamsso/kek/'+domain+'/v1\0').update(canonicalJson(value)).digest('hex');
}

export function verifyTicket(ticket: Generation, identity: string, key: Buffer) {
  const {tag,...contents} = ticket;
  requireGate(ticket.version === 1 && ticket.identity === identity && operationId(ticket.operation)
    && /^[1-9][0-9]{0,17}$/.test(ticket.epoch)
    && (ticket.epoch === '1' ? ticket.predecessor === null : operationId(ticket.predecessor))
    && [ticket.database,ticket.files,tag].every(s => typeof s === 'string' && /^[0-9a-f]{64}$/.test(s))
    && timingSafeEqual(Buffer.from(tag,'hex'),Buffer.from(authenticate(key,'generation',contents),'hex')));
}

export async function currentGeneration(db: pg.Client | pg.PoolClient, forEnrollment = false): Promise<RecordState | null> {
  const { rows: [meta] } = await db.query("SELECT to_regclass('public.sso_kek_epochs') IS NOT NULL AS enrolled");
  if (!meta.enrolled) {
    requireGate(!forEnrollment);
    return null;
  }
  // Qualify the bigint input column. Sorting the projected text puts 9 after 10.
  const {rows:[row]} = await db.query('SELECT e.epoch::text, e.operation::text, e.ticket, e.released, e.release_tag FROM public.sso_kek_epochs e ORDER BY e.epoch DESC LIMIT 1');
  if (!row && forEnrollment) return null;
  requireGate(row && row.epoch === row.ticket.epoch && row.operation === row.ticket.operation && typeof row.released === 'boolean'
    && (row.released ? typeof row.release_tag === 'string' && /^[a-f0-9]{64}$/.test(row.release_tag) : row.release_tag === null));
  return { ticket: row.ticket, released: row.released, releaseTag:row.release_tag };
}

let activeControl: string | undefined;
export function registrationHeld(): boolean {
  const dir = activeControl ?? process.env.DREAMSSO_KEK_CONTROL;
  if (dir === undefined) return false;
  try {
    directory(dir);
    return present(path.join(dir,'drain')) || present(path.join(dir,'intent.json'))
      || !present(path.join(dir,'active.json'));
  } catch { return true; }
}

export function releaseReceipt(key:Buffer, ticket:Generation) {
  return {operation:ticket.operation,epoch:ticket.epoch,tag:authenticate(key,'release',ticket)};
}

export function confirmRelease(dir:string,key:Buffer,ticket:Generation) {
  const proof=stored(path.join(dir,'released.json'));
  requireGate(canonicalJson(proof)===canonicalJson(releaseReceipt(key,ticket)));
}

export async function verifySelection(control: string, paths: Paths, issuer: string, key: Buffer, ticket: Generation) {
  const active = stored(path.join(directory(control),'active.json'));
  requireGate(canonicalJson(active) === canonicalJson(ticket));
  verifyTicket(ticket, identityOf(paths,issuer), key);
  const pins = loadRuntimeTrustConfig(paths.file);
  const state = paths.stateDirectory;
  if (ticket.epoch === '1') {
    requireGate(!present(path.join(state,'provision-archive.json')) && present(path.join(state,'provision-prepared.bin')));
  } else verifyKekArchive(state,key,paths.file,ticket.operation,ticket.epoch);
  const record = readStateFile(path.join(state,'purpose.bin'));
  try {
    const decoded = await decodePrivateStore(record.bytes, {issuer, storeId:pins.storeId,sealing:{mode:'aes-256-gcm',key}});
    try { requireGate(decoded.slots.some(s => s.role === 'directory' && s.publicJwk.kid === pins.ownAnchor.publicKey.kid)); }
    finally { clearPrivateStore(decoded); }
  } finally { record.bytes.fill(0); }
}

// Hold the shared session lock until the last writer has drained. A broken
// connection invalidates the lease, so a managed process must terminate.
export async function guardKekStartup(input: {
  databaseUrl:string; issuer:string; key:Buffer; paths:Paths|null; env:NodeJS.ProcessEnv;
  operatorTrustDiagnostic?: (issue: { code: string }) => string;
}): Promise<() => Promise<void>> {
  const control = input.env.DREAMSSO_KEK_CONTROL;
  requireGate(input.databaseUrl && (control === undefined || control.length));
  const db = new pg.Client({connectionString:input.databaseUrl, connectionTimeoutMillis:5000, query_timeout:5000, keepAlive:true, keepAliveInitialDelayMillis:5000});
  const fd = control===undefined ? null : controlLease(control,true);
  let holding = false, lost = false, checkingSelection = false;
  const disconnected = () => {
    lost = true;
    if (holding) { killStateWriters(); process.exit(1); }
  };
  db.on('error',disconnected);
  db.once('end',disconnected);
  try {
    await db.connect();
    await db.query("SET idle_session_timeout = 0");
    const { rows:[row] } = await db.query('SELECT pg_try_advisory_lock_shared($1::bigint) AS locked',[KEK_LOCK]);
    requireGate(row?.locked);
    const current = await currentGeneration(db);
    if (current) {
      requireGate(control && input.paths && current.released && !present(path.join(directory(control),'intent.json')));
      checkingSelection = true;
      await verifySelection(control,input.paths,input.issuer,input.key,current.ticket);
      checkingSelection = false;
      confirmRelease(control,input.key,current.ticket);
      requireGate(current.releaseTag===releaseReceipt(input.key,current.ticket).tag);
    } else requireGate(control === undefined);
    requireGate(!lost);
    const dropWriterLease = fd===null ? undefined : registerWriterLease(fd);
    activeControl = control;
    holding = true;
    // Detect a dead lease before relying on a transparently reconnected pool.
    // Maintenance additionally requires the service to be externally stopped.
    const beat = setInterval(() => {
      void db.query('SELECT 1').catch(disconnected);
    }, 10_000);
    beat.unref();
    return async () => {
      if (!holding) return;
      holding = false;
      clearInterval(beat);
      activeControl = undefined;
      try { await db.end(); } finally { dropWriterLease?.(); if (fd!==null) fs.closeSync(fd); }
    };
  } catch (error) {
    // Only the local CLI supplies its diagnostic allowlist. Never relay the
    // original exception or consult the trust file a second time on failure.
    if (checkingSelection && input.operatorTrustDiagnostic && error instanceof PqcValidationError
        && typeof error.code==='string' && error.code.startsWith('trust_')
        && input.operatorTrustDiagnostic({code:error.code}) === error.code)
      throw new PqcValidationError(error.code);
    throw Error('kek_admission_closed');
  } finally {
    if (!holding) {
      await db.end().catch(() => {});
      if (fd!==null) fs.closeSync(fd);
    }
  }
}
