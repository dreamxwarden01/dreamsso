import { operatorPool } from './kekConnection.js';
import fs from 'node:fs';
import path from 'node:path';
import { controlLease, deploymentLease, directory, requireGate } from './kekAdmission.js';
import { maintainKek, type Checkpoint } from './kekMaintenance.js';

const actions = ['enroll','drain','cancel-drain','rotate','rollback','recover','abort','verify','release'] as const;

// No application, bootstrap, or schema-owner credentials in this process.
export async function runKekCommand(args:string[], checkpoint?:(stage:Checkpoint)=>void|Promise<void>) {
  const [verb,root,socket,vault,issuer,operation,...rest] = args;
  const action = actions.find(name => name===verb);
  requireGate(process.platform==='linux' && action && root && socket && vault && issuer && operation && !rest.length);
  const pool = operatorPool('maintenance',socket);
  let host:number|undefined, fd:number|undefined;
  pool.on('error',()=>{});
  try {
    if (socket==='--connection-file') host=deploymentLease('/run/maintenance/update.lock','/run/maintenance/admission');
    fd=controlLease(path.join(directory(root),'control'),action==='drain'||action==='cancel-drain');
    const db = await pool.connect();
    const failed = () => process.exit(1);
    db.on('error',failed);
    db.once('end',failed);
    try {
      const { rows:[access] } = await db.query(`
        SELECT current_user='dreamsso_kek_maintainer' AND current_user=session_user
          AND NOT rolinherit AND NOT EXISTS (SELECT FROM pg_auth_members WHERE member=pg_roles.oid)
          AND NOT has_schema_privilege('public','CREATE')
          AND NOT has_database_privilege(current_database(),'CREATE,TEMP')
          AND (SELECT count(*)=1 AND bool_and(profile='split-v1') FROM public.dreamsso_role_profile)
          AND NOT has_table_privilege('public.sso_kek_epochs','INSERT,UPDATE,DELETE,TRUNCATE,TRIGGER,REFERENCES,MAINTAIN')
          AND NOT (rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls)
          AND current_setting('fsync')='on' AND current_setting('full_page_writes')='on'
          AND NOT pg_is_in_recovery() AS allowed
        FROM pg_roles WHERE rolname=current_user`);
      requireGate(access?.allowed);
      return await maintainKek(db,{action,root,vault,issuer,operation},checkpoint);
    } finally { db.removeListener('error',failed); db.removeListener('end',failed); db.release(true); }
  } finally {
    try { await pool.end(); }
    finally {
      if (fd!==undefined) fs.closeSync(fd);
      if (host!==undefined) fs.closeSync(host);
    }
  }
}
