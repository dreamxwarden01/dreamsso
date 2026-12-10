// Require explicit DATABASE_URL and a non-secret AUDIT_TARGET_LABEL in the process
// environment. Never load .env automatically or derive the label from a URL.
// This command never bootstraps the app, fetches remote JWKS or writes key state.
import pg from 'pg';
import {auditPublicKeyBoundaries} from '../src/publicKeyPreflight.js';
import {publicKeyAuditContext} from '../src/publicKeyPreflightPolicy.js';

const context=publicKeyAuditContext(process.env.AUDIT_TARGET_LABEL);
if(context.error_code||!process.env.DATABASE_URL){
  process.stdout.write(JSON.stringify({...context,status:'unavailable',error_code:context.error_code??'database_url_required'})+'\n');process.exitCode=2;
}else{
  let pool:pg.Pool|undefined;
  try{
    pool=new pg.Pool({connectionString:process.env.DATABASE_URL,max:1,connectionTimeoutMillis:5000,
      query_timeout:15000,application_name:'dreamsso-public-key-preflight'});
    // An idle connection error must not print pg's raw URL/query context.
    pool.on('error',()=>{});
    const result=await auditPublicKeyBoundaries(pool,context.target_label);
    process.stdout.write(JSON.stringify(result)+'\n');
    process.exitCode=result.status==='pass'?0:result.status==='blocked'?1:2;
  }catch{
    await pool?.end().catch(()=>{});
    process.stdout.write(JSON.stringify({...context,status:'unavailable',error_code:'audit_unavailable'})+'\n');process.exitCode=2;
  }
}
