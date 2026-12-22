import fs from 'node:fs';
import path from 'node:path';
import { createHash, randomUUID, timingSafeEqual } from 'node:crypto';
import type pg from 'pg';
import { canonicalJson } from '../pqc/canonical.js';
import { readOperatorFile } from '../pqc/operatorApplication.js';
import { readStateFile } from '../pqc/stateFile.js';
import {
  authenticate, confirmRelease, releaseReceipt, currentGeneration, directory, identityOf, KEK_LOCK, KEK_DRAIN_LOCK, operationId, present,
  requireGate as check, stored, verifySelection, verifyTicket, type Generation,
} from './kekAdmission.js';
import { inspectKekFiles, kekFileWitnesses } from './kekFiles.js';
import { rewrapFiles } from './kekRewrapFiles.js';
import { assertKekDatabase, lockedDatabaseDigest, rewrapDatabase } from './kekRewrapDatabase.js';

export type Checkpoint = 'intent'|'files'|'rewrapped'|'before_commit'|'committed'|'archived'|'installed'|
  'selected'|'verified'|'before_release'|'approved'|'release_pending'|'released'|'drain_cleared'|'abort_ready'|
  'intent_renamed'|'archive_renamed'|'state_renamed'|'selection_renamed'|'approval_renamed'|'commit_sent';
type Change = 'enroll'|'rotate'|'rollback';
type Intent = {
  version:1; action:Change; operation:string; epoch:string; identity:string; predecessor:string|null;
  files:string; database:string; sourceTag:string; tag:string;
};
type Input = {
  action:Change|'recover'|'abort'|'drain'|'cancel-drain'|'release'|'verify';
  operation:string; issuer:string; root:string; vault:string;
};
type Result = {phase:'drained'|'open'|'sealed'|'aborted'|'approved'; epoch:string; changed?:number};
type Hook = (at:Checkpoint) => void | Promise<void>;

function syncDirectory(dir:string) {
  const fd = fs.openSync(dir,fs.constants.O_RDONLY|fs.constants.O_DIRECTORY|fs.constants.O_NOFOLLOW);
  try { fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
}
async function move(from:string, to:string, renamed?:()=>void|Promise<void>) {
  check(!present(to));
  fs.renameSync(from,to);
  await renamed?.();
  syncDirectory(path.dirname(to));
}
async function publish(file:string, value:object, renamed?:()=>void|Promise<void>) {
  const dir=path.dirname(file), temp=path.join(dir,'.writing-'+randomUUID());
  const fd=fs.openSync(temp,'wx',0o600);
  try {
    fs.writeFileSync(fd,canonicalJson(value));
    fs.fsyncSync(fd);
  } finally { fs.closeSync(fd); }
  fs.renameSync(temp,file);
  await renamed?.();
  syncDirectory(dir);
}
function remove(file:string) {
  fs.unlinkSync(file);
  syncDirectory(path.dirname(file));
}

// A fresh stage is always used after an interrupted transaction. Never
// delete or repair an uncertain directory while trying to make progress.
function image(state:string):string {
  const hash=createHash('sha256');
  for (const name of [...kekFileWitnesses(state).keys()].sort()) {
    const file=path.join(state,name);
    const digest=name.endsWith('.lock') ? 'lock' : readStateFile(file).digest;
    hash.update(JSON.stringify([name,digest])+'\n');
  }
  return hash.digest('hex');
}

function material(vault:string,id:string):Buffer {
  check(operationId(id));
  const file=path.join(vault,id+'.hex');
  check([0o400,0o600].includes(fs.lstatSync(file).mode & 0o777));
  const raw=readOperatorFile(file,65);
  try {
    const value=raw.toString('latin1');
    check(/^[a-fA-F0-9]{64}\n?$/.test(value));
    const key=Buffer.from(value.slice(0,64),'hex');
    check(key.some(b=>b!==0));
    return key;
  } finally { raw.fill(0); }
}

function verifyIntent(intent:Intent,key:Buffer,operation:string,identity:string) {
  const {tag,...body}=intent;
  check(body.version===1 && body.operation===operation && body.identity===identity
    && ['enroll','rotate','rollback'].includes(body.action)
    && authenticate(key,'intent',body)===tag);
}

// One dedicated, non-pooled session for this entire command. The holder
// must also exclude uncooperative writers and old images outside the app.
export async function maintainKek(db:pg.PoolClient,input:Input, checkpoint:Hook=()=>{}):Promise<Result> {
  const {operation,issuer,action}=input;
  const root=directory(input.root),vault=directory(input.vault);
  check(operationId(operation) && !root.startsWith(vault+'/') && !vault.startsWith(root+'/') && root!==vault);
  const control=directory(path.join(root,'control'));
  const receipt=path.join(control,'released.json');
  const active=path.join(control,'active.json'), hold=path.join(control,'intent.json'),drain=path.join(control,'drain');
  const paths={file:path.join(root,'trust','pins.json'),stateDirectory:path.join(root,'state')};
  const state=paths.stateDirectory;
  const identity=identityOf(paths,issuer);
  const stage=path.join(root,'stage-'+operation), history=path.join(root,'history-'+operation);
  // A bind mount cannot be renamed even when it has the same device ID.
  const mounts=fs.readFileSync('/proc/self/mountinfo','utf8').split('\n').map(row =>
    (row.split(' ')[4]??'').replace(/\\([0-7]{3})/g,(_,n:string)=>String.fromCharCode(parseInt(n,8))));
  for (const dir of [state,stage,history]) {
    check(!mounts.some(name=>name===dir || name.startsWith(dir+'/')));
    if (present(dir)) {
      const st=fs.lstatSync(directory(dir));
      check(st.uid===process.getuid?.() && st.dev===fs.lstatSync(root).dev && (st.mode&0o777)===0o700);
    }
  }
  check(fs.lstatSync(control).uid===process.getuid?.() && (fs.lstatSync(control).mode&0o777)===0o700);
  const secrets=new Map<string,Buffer>();
  const key=(id:string) => {
    if (!secrets.has(id)) secrets.set(id,material(vault,id));
    return secrets.get(id)!;
  };
  function clearDrain(id:string) {
    if (present(drain)) {
      check((stored(drain) as {operation:string}).operation===id);
      remove(drain);
    }
  }
  async function validateState(folder:string, target:Buffer, epoch:string, id:string) {
    const audit=await inspectKekFiles({...paths,stateDirectory:folder},issuer,target,
      epoch==='1'?null:{epoch,operation:id});
    check(audit.blockers.length===0);
  }

  const { rows:[lock] }=await db.query(action==='drain' || action==='cancel-drain'
    ? 'SELECT pg_try_advisory_lock_shared($1::bigint) AS ok'
    : 'SELECT pg_try_advisory_lock($1::bigint) AS ok',[KEK_LOCK]);
  check(lock.ok);
  try {
    const opening=await currentGeneration(db,true);
    if (opening?.released)
      check(opening.releaseTag===releaseReceipt(key(opening.ticket.operation),opening.ticket).tag);
    if (action==='drain' || action==='cancel-drain') {
      check(opening?.released && !present(hold));
      const {ticket}=opening;
      await verifySelection(control,paths,issuer,key(ticket.operation),ticket);
      confirmRelease(control,key(ticket.operation),ticket);
      // Serialize control-file writes even though service sessions remain live.
      const {rows:[claim]}=await db.query('SELECT pg_try_advisory_lock($1::bigint) AS ok',[KEK_DRAIN_LOCK]);
      check(claim.ok);
      if (action==='drain') {
        check(!(await db.query('SELECT 1 FROM public.sso_kek_epochs WHERE operation=$1',[operation])).rowCount);
        const requested={operation,predecessor:ticket.operation};
        if (present(drain)) check(canonicalJson(stored(drain))===canonicalJson(requested));
        else await publish(drain,requested);
        return {phase:'drained',epoch:ticket.epoch};
      }
      clearDrain(operation);
      return {phase:'open',epoch:ticket.epoch};
    }

    const {rows:[sessions]}=await db.query(`SELECT NOT EXISTS (SELECT 1 FROM pg_stat_activity
      WHERE datname=current_database() AND pid<>pg_backend_pid()
        AND (backend_type='client backend' OR backend_type IS NULL)) AS quiet`);
    check(sessions.quiet);
    await db.query('BEGIN ISOLATION LEVEL SERIALIZABLE READ WRITE');
    await db.query('SET LOCAL synchronous_commit = on');
    const database=await lockedDatabaseDigest(db);
    const current=await currentGeneration(db,true), prior=current?.ticket;
    check(canonicalJson(opening)===canonicalJson(current));
    let approved=false;
    if (prior) {
      verifyTicket(prior,identity,key(prior.operation));
      if (current?.released) confirmRelease(control,key(prior.operation),prior);
      else if (present(receipt)) {
        const witness=stored(receipt) as {epoch:string};
        check(/^[1-9][0-9]{0,17}$/.test(witness.epoch) && BigInt(witness.epoch)<=BigInt(prior.epoch));
        if (witness.epoch===prior.epoch) {
          confirmRelease(control,key(prior.operation),prior);
          approved=true;
        }
      }
    } else check(!present(active) && !present(receipt) && !present(drain));

    // A committed ticket is authoritative even if the process never received
    // the COMMIT response. Only finish publication of those exact bytes.
    const finish=async (ticket:Generation, intent:Intent) => {
      const target=key(operation);
      verifyIntent(intent,target,operation,identity);
      check(ticket.operation===operation && ticket.epoch===intent.epoch && ticket.predecessor===intent.predecessor);
      verifyTicket(ticket,identity,target);
      const installed=present(active) ? stored(active) as Generation : null;
      if (ticket.predecessor) {
        check(installed && [ticket.predecessor,operation].includes(installed.operation));
        if (!present(history)) {
          check(installed.operation===ticket.predecessor && image(state)===intent.files && image(stage)===ticket.files);
          await move(state,history,()=>checkpoint('archive_renamed'));
          await checkpoint('archived');
        }
        check(image(history)===intent.files);
        syncDirectory(root);
        if (!present(state)) {
          check(installed.operation===ticket.predecessor && image(stage)===ticket.files);
          await move(stage,state,()=>checkpoint('state_renamed'));
          await checkpoint('installed');
        }
      }
      check(!present(stage) && image(state)===ticket.files && identityOf(paths,issuer)===identity);
      // A previous process may have stopped between rename and fsync.
      // Re-establish the barrier even when recovery found the desired name.
      syncDirectory(root);
      await validateState(state,target,ticket.epoch,operation);
      if (installed?.operation===operation) check(canonicalJson(installed)===canonicalJson(ticket));
      else await publish(active,ticket,()=>checkpoint('selection_renamed'));
      syncDirectory(control);
      await checkpoint('selected');
      await verifySelection(control,paths,issuer,target,ticket);
      await checkpoint('verified');
      // Normal starts remain blocked by the committed sealed row.
      if (intent.action==='rotate') clearDrain(operation);
      await checkpoint('drain_cleared');
      remove(hold);
    };

    if (prior?.operation===operation) {
      const live=key(operation);
      if (present(hold)) {
        check(action==='recover' && !current!.released && database===prior.database);
        await assertKekDatabase(db,live);
        await finish(prior,stored(hold) as Intent);
      } else {
        check(action==='verify' || action==='release' || action==='recover');
        await verifySelection(control,paths,issuer,live,prior);
        await validateState(state,live,prior.epoch,operation);
        await assertKekDatabase(db,live);
        if (!current!.released) check(database===prior.database && image(state)===prior.files);
      }
      if (action==='release' && !current!.released) {
        // Record the point of no return before admitting any writer.
        await checkpoint('before_release');
        // The independent release receipt is a one-way fence. An ambiguous
        // transaction after this point may only be completed, never undone.
        if (!approved) await publish(receipt,releaseReceipt(live,prior),()=>checkpoint('approval_renamed'));
        syncDirectory(control);
        await checkpoint('approved');
        const updated=await db.query('UPDATE public.sso_kek_epochs SET released=true,release_tag=$2 WHERE operation=$1 AND NOT released',
          [operation,releaseReceipt(live,prior).tag]);
        check(updated.rowCount===1);
        await checkpoint('release_pending');
        check((await db.query('COMMIT')).command==='COMMIT');
        await checkpoint('released');
        return {phase:'open',epoch:prior.epoch};
      }
      await db.query('ROLLBACK');
      return {phase:current!.released?'open':approved?'approved':'sealed',epoch:prior.epoch};
    }

    check(!approved);
    const pending=present(hold)?stored(hold) as Intent:null;
    if (action==='abort') {
      // Authenticate the source copy independently. A missing candidate
      // key must never strand an uncommitted operation.
      check(pending && pending.operation===operation && pending.identity===identity
        && pending.predecessor===(prior?.operation??null) && !present(history));
      const {tag: _tag,sourceTag,...body}=pending;
      const source=key(prior?.operation??operation);
      check(sourceTag===authenticate(source,'intent',body));
      if (prior) {
        check(!(await db.query('SELECT 1 FROM public.sso_kek_epochs WHERE operation=$1',[operation])).rowCount);
        await verifySelection(control,paths,issuer,source,prior);
        if (!current?.released) check(image(state)===prior.files && database===prior.database);
      }
      await validateState(state,source,prior?.epoch??'1',prior?.operation??operation);
      await assertKekDatabase(db,source);
      if (present(stage)) await move(stage,path.join(root,'incomplete-'+randomUUID()));
      clearDrain(operation);
      await checkpoint('abort_ready');
      remove(hold);
      return {phase:prior && !current?.released?'sealed':'aborted',epoch:prior?.epoch??'0'};
    }
    check(action==='recover' ? pending!==null : !pending);
    const change=pending?.action ?? action;
    check(change==='enroll' || change==='rotate' || change==='rollback');
    check(change==='enroll' ? !current : !!current && current.released===(change==='rotate'));
    const epoch=String(BigInt(prior?.epoch??'0')+1n);
    const target=key(operation);
    if (pending) verifyIntent(pending,target,operation,identity);
    if (prior) {
      check(!(await db.query('SELECT 1 FROM public.sso_kek_epochs WHERE operation=$1',[operation])).rowCount);
      const source=key(prior.operation);
      check(!timingSafeEqual(source,target));
      await verifySelection(control,paths,issuer,source,prior);
      if (change==='rotate') {
        const request=stored(drain) as {operation:string;predecessor:string};
        check(request.operation===operation && request.predecessor===prior.operation);
      } else {
        // A sealed target can only return to the immediately preceding key.
        check(prior.predecessor && image(state)===prior.files && database===prior.database);
        const {rows:[previous]}=await db.query('SELECT ticket FROM public.sso_kek_epochs WHERE operation=$1',[prior.predecessor]);
        check(previous?.ticket.operation===prior.predecessor);
        verifyTicket(previous.ticket,identity,target);
      }
      await validateState(state,source,prior.epoch,prior.operation);
    } else await validateState(state,target,epoch,operation);
    await assertKekDatabase(db,prior ? key(prior.operation) : target);
    const before=image(state);
    const body={version:1 as const,action:change,operation,epoch,identity,predecessor:prior?.operation??null,files:before,database};
    const signed={...body,sourceTag:authenticate(prior?key(prior.operation):target,'intent',body)};
    const intent:Intent={...signed,tag:authenticate(target,'intent',signed)};
    check(!present(history) && (pending || !present(stage)));
    if (pending) check(canonicalJson(pending)===canonicalJson(intent));
    else await publish(hold,intent,()=>checkpoint('intent_renamed'));
    syncDirectory(control);
    await checkpoint('intent');
    if (present(stage)) {
      check(pending && directory(stage)===stage);
      await move(stage,path.join(root,'incomplete-'+randomUUID()));
    }
    check(!present(history));
    let changed=0;
    if (prior) {
      fs.mkdirSync(stage,{mode:0o700});
      await rewrapFiles(state,stage,issuer,key(prior.operation),target,operation,epoch,paths.file);
      syncDirectory(stage);
      syncDirectory(root);
      await checkpoint('files');
      changed=await rewrapDatabase(db,key(prior.operation),target);
      await checkpoint('rewrapped');
    }
    const next={version:1 as const,epoch,operation,identity,predecessor:prior?.operation??null,
      files:image(prior?stage:state),database:await lockedDatabaseDigest(db)};
    const ticket:Generation={...next,tag:authenticate(target,'generation',next)};
    check(image(state)===before && identityOf(paths,issuer)===identity);
    await db.query('INSERT INTO public.sso_kek_epochs(epoch,operation,ticket) VALUES($1,$2,$3)',[epoch,operation,ticket]);
    await checkpoint('before_commit');
    const reply=db.query('COMMIT');
    await checkpoint('commit_sent');
    check((await reply).command==='COMMIT');
    await checkpoint('committed');
    await finish(ticket,intent);
    return {phase:'sealed',epoch,changed};
  } finally {
    for (const bytes of secrets.values()) bytes.fill(0);
    // Release the session lock only by closing this dedicated connection.
    await db.query('ROLLBACK').catch(()=>{});
  }
}
