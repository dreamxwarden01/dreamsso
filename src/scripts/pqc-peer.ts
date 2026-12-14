import pg from 'pg';
import { createOperatorEnvironment } from '../pqcOperatorEnvironment.js';
import { existingOperatorEnv } from '../pqc/operatorApplication.js';
import { safeOperatorError } from '../pqc/operatorCli.js';
import { readOperatorInput } from '../pqc/operatorMain.js';
import { stopStateWriters } from '../pqc/stateFile.js';
import { requirePqc } from '../pqc/errors.js';
import { applyPeerChange, parsePeerRequest } from '../ops/peerLifecycle.js';

async function main() {
  requirePqc(process.argv.length === 2, 'operator_arguments_invalid');
  const request = parsePeerRequest(await readOperatorInput());
  const env = existingOperatorEnv(['ACCOUNT_CLIENT_ID','DATABASE_URL','SSO_BACKCHANNEL_V2_CLIENTS'], process.env, true);
  requirePqc(env.DATABASE_URL && request.peer !== (env.ACCOUNT_CLIENT_ID ?? 'account') &&
    env.SSO_BACKCHANNEL_V2_CLIENTS?.split(',').map(v=>v.trim()).includes(request.peer),'operator_peer_configuration');
  const app = await createOperatorEnvironment();
  try {
    app.assertQuiesced(request.operationId);
    const db = new pg.Client({connectionString:env.DATABASE_URL,connectionTimeoutMillis:5000,statement_timeout:5000});
    db.on('error',()=>{});
    try {
      await db.connect();
      await db.query('BEGIN READ ONLY');
      const {rows:[identity]}=await db.query('SELECT current_database() AS db,current_schema() AS schema');
      requirePqc(identity.schema==='public'&&identity.db===decodeURIComponent(new URL(env.DATABASE_URL).pathname.slice(1)), 'operator_database_target');
      const {rows:[client]} = await db.query('SELECT is_system,disabled_at,redirect_uris FROM oauth_clients WHERE client_id=$1',[request.peer]);
      requirePqc(!client || (!client.is_system && client.disabled_at &&
        (request.change !== 'add' || client.redirect_uris.every((uri:string)=>new URL(uri).origin===request.origin))), 'operator_disable_client_first');
      await db.query('ROLLBACK');
    } finally { await db.end(); }
    return await applyPeerChange(app,request);
  } finally { try {await stopStateWriters();} finally {await app.close();} }
}
try { const result = await main(); process.stdout.write(JSON.stringify({ok:true,result})+'\n'); }
catch (error) { process.stdout.write(JSON.stringify({ok:false,error:safeOperatorError(error)})+'\n');process.exitCode=1; }
