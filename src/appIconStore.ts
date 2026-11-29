import { createHash,randomUUID } from 'node:crypto';
import type pg from 'pg';
import { pool } from './db.js';
import { iconSource } from './appDisplay.js';
import { fetchAppIcon } from './appIconFetch.js';
import { AppIconError,iconFailure,type IconFailure } from './appIconErrors.js';
const UUID=/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
export class AppIconOperationError extends Error {
 constructor(readonly status:number,readonly code:string){super(code);}
}
export interface IconOperation {id:string;status:'pending'|'running'|'complete';results:Array<{client_id:string;name:string;status:string;error:IconFailure|null}>}
type Client={client_id:string;name:string;app_icon_url:string|null;launch_uri:string|null;redirect_uris:string[]};
type Job={operation_id:string;client_id:string;generation:string;source_url:string;source_custom:boolean};
function requestId(value:unknown):string{if(typeof value!=='string'||!UUID.test(value))throw new AppIconOperationError(400,'invalid_request_id');return value.toLowerCase();}
async function transaction<T>(db:pg.Pool,work:(client:pg.PoolClient)=>Promise<T>):Promise<T>{
 const client=await db.connect();let commit=false,reusable=true;
 try{await client.query('BEGIN');await client.query("SET LOCAL lock_timeout='2s'");const result=await work(client);commit=true;await client.query('COMMIT');return result;}
 catch(error){if(commit){reusable=false;client.release(true);}else{try{await client.query('ROLLBACK');}catch{reusable=false;client.release(true);}}throw error;}
 finally{if(reusable)client.release();}
}
/** Configuration changes and explicit removal fence all older queued/in-flight
 * results. They never fetch a replacement icon by themselves. */
export async function invalidateIconFetch(db:Pick<pg.PoolClient,'query'>,clientId:string,remove=false):Promise<void>{
 await db.query(`UPDATE oauth_clients SET icon_generation=gen_random_uuid(),icon_asset=CASE WHEN $2 THEN NULL ELSE icon_asset END,
 icon_status=CASE WHEN $2 OR icon_asset IS NULL THEN 'idle' ELSE 'ready' END,icon_error=NULL,
 icon_updated_at=CASE WHEN $2 THEN now() ELSE icon_updated_at END WHERE client_id=$1`,[clientId,remove]);
 await db.query(`UPDATE app_icon_jobs SET state='superseded',error=NULL,finished_at=now()
 WHERE client_id=$1 AND state IN('queued','running')`,[clientId]);
}
export function sameIconSource(a:Client,b:Client):boolean{
 try{const x=iconSource(a),y=iconSource(b);return x.url===y.url&&x.custom===y.custom;}catch{return false;}
}
export function createAppIconStore(database:()=>pg.Pool,fetchIcon=fetchAppIcon){
 let stopping=false,pump:Promise<void>|null=null,kicked=false;
 const active=new Set<AbortController>();
 async function reconcileExpired(id:string|null,includeQueued:boolean):Promise<void>{
  // Metadata only: abandoned jobs are failed, never silently refetched by a
  // later unrelated manual refresh. A live pump keeps its legitimate queue.
  await transaction(database(),async client=>{
   const {rows:expired}=await client.query(`SELECT j.operation_id,j.client_id,j.generation FROM app_icon_jobs j
    JOIN app_icon_operations o ON o.request_id=j.operation_id WHERE ($1::uuid IS NULL OR j.operation_id=$1)
    AND ((j.state='running' AND j.started_at<now()-interval '1 minute')
      OR ($2 AND j.state='queued' AND o.created_at<now()-interval '1 minute'
       AND NOT EXISTS(SELECT 1 FROM app_icon_jobs live WHERE live.state='running' AND live.started_at>=now()-interval '1 minute')))
    ORDER BY j.client_id COLLATE "C",j.operation_id`,[id,includeQueued]);
   for(const row of expired){
    await client.query('SELECT client_id FROM oauth_clients WHERE client_id=$1 FOR NO KEY UPDATE',[row.client_id]);
    const failure=JSON.stringify(iconFailure(new AppIconError('fetch_interrupted')));
    const changed=await client.query(`UPDATE app_icon_jobs SET state='failed',error=$3::jsonb,finished_at=now()
     WHERE operation_id=$1 AND client_id=$2 AND ((state='running' AND started_at<now()-interval '1 minute')
      OR ($4 AND state='queued' AND EXISTS(SELECT 1 FROM app_icon_operations o WHERE o.request_id=$1 AND o.created_at<now()-interval '1 minute')
       AND NOT EXISTS(SELECT 1 FROM app_icon_jobs live WHERE live.state='running' AND live.started_at>=now()-interval '1 minute')))`,[row.operation_id,row.client_id,failure,includeQueued]);
    if(changed.rowCount)await client.query(`UPDATE oauth_clients SET icon_status='failed',icon_error=$3::jsonb
     WHERE client_id=$1 AND icon_generation=$2`,[row.client_id,row.generation,failure]);
   }
  });
 }
 async function operation(id:string):Promise<IconOperation>{
  id=requestId(id);const db=database();
  await reconcileExpired(id,pump===null);
  const {rows:[op]}=await db.query('SELECT request_id FROM app_icon_operations WHERE request_id=$1',[id]);
  if(!op)throw new AppIconOperationError(404,'operation_not_found');
  const {rows}=await db.query('SELECT client_id,client_name,state,error FROM app_icon_jobs WHERE operation_id=$1 ORDER BY client_id',[id]);
  const status=rows.some(r=>r.state==='running')?'running':rows.some(r=>r.state==='queued')?'pending':'complete';
  return{id,status,results:rows.map(row=>({client_id:row.client_id,name:row.client_name,status:row.state,error:row.error}))};
 }
 async function begin(kind:'single'|'all'|'remove',actor:string,id:string,clientId:string|null=null):Promise<void>{
  id=requestId(id);if(!UUID.test(actor))throw new AppIconOperationError(401,'unauthenticated');
  await transaction(database(),async db=>{
   const inserted=await db.query(`INSERT INTO app_icon_operations(request_id,actor_sub,kind,target_client)
    VALUES($1,$2,$3,$4) ON CONFLICT DO NOTHING RETURNING request_id`,[id,actor,kind,clientId]);
   const {rows:[existing]}=await db.query('SELECT actor_sub,kind,target_client FROM app_icon_operations WHERE request_id=$1 FOR UPDATE',[id]);
   if(existing.actor_sub!==actor||existing.kind!==kind||existing.target_client!==clientId)throw new AppIconOperationError(409,'operation_conflict');
   if(!inserted.rowCount)return;
   const {rows:clients}=await db.query<Client>(`SELECT client_id,name,app_icon_url,launch_uri,redirect_uris FROM oauth_clients
    WHERE ${kind==='all'?'TRUE':'client_id=$1'} ORDER BY client_id COLLATE "C" FOR NO KEY UPDATE`,kind==='all'?[]:[clientId]);
   if(kind!=='all'&&!clients.length)throw new AppIconOperationError(404,'client_not_found');
   if(clients.length>500)throw new AppIconOperationError(413,'too_many_clients');
   for(const client of clients){
    await invalidateIconFetch(db,client.client_id,kind==='remove');
    if(kind==='remove')continue;
    let source:{url:string;custom:boolean}|null=null,error:IconFailure|null=null;
    try{source=iconSource(client);}catch{error=iconFailure(new AppIconError('url_invalid'));}
    const generation=randomUUID();
    await db.query(`UPDATE oauth_clients SET icon_generation=$2,icon_status=$3,icon_error=$4::jsonb,icon_last_attempt_at=now()
      WHERE client_id=$1`,[client.client_id,generation,error?'failed':'refreshing',error?JSON.stringify(error):null]);
    await db.query(`INSERT INTO app_icon_jobs(operation_id,client_id,client_name,generation,source_url,source_custom,state,error,finished_at)
      VALUES($1,$2,$3,$4,$5,$6,$7,$8::jsonb,CASE WHEN $7='failed' THEN now() ELSE NULL END)`,
      [id,client.client_id,client.name,generation,source?.url||null,source?.custom||false,error?'failed':'queued',error?JSON.stringify(error):null]);
   }
   await db.query('UPDATE app_icon_operations SET created_at=clock_timestamp() WHERE request_id=$1',[id]);
  });
 }
 async function refresh(kind:'single'|'all',actor:string,id:string,clientId:string|null=null):Promise<IconOperation>{
  await begin(kind,actor,id,clientId);kick();return operation(id);
 }
 async function remove(actor:string,id:string,clientId:string):Promise<void>{await begin('remove',actor,id,clientId);}
 async function claim():Promise<Job|null>{
  const {rows}=await database().query<Job>(`UPDATE app_icon_jobs j SET state='running',started_at=now()
   WHERE(j.operation_id,j.client_id)=(SELECT q.operation_id,q.client_id FROM app_icon_jobs q
    JOIN app_icon_operations o ON o.request_id=q.operation_id WHERE q.state='queued'
    ORDER BY o.created_at,q.client_id FOR UPDATE OF q SKIP LOCKED LIMIT 1)
   RETURNING j.operation_id,j.client_id,j.generation,j.source_url,j.source_custom`);
  return rows[0]||null;
 }
 async function finish(job:Job,bytes:Buffer|null,failure:IconFailure|null):Promise<void>{
  const asset=bytes?createHash('sha256').update(bytes).digest('hex')+'.webp':null;
  for(let attempt=0;attempt<3;attempt++){
   try{
    await transaction(database(),async db=>{
     const {rows:[client]}=await db.query('SELECT icon_generation FROM oauth_clients WHERE client_id=$1 FOR NO KEY UPDATE',[job.client_id]);
     const {rows:[current]}=await db.query('SELECT state FROM app_icon_jobs WHERE operation_id=$1 AND client_id=$2 FOR UPDATE',[job.operation_id,job.client_id]);
     if(!current||!['queued','running'].includes(current.state))return;
     if(!client||client.icon_generation!==job.generation){await db.query("UPDATE app_icon_jobs SET state='superseded',error=NULL,finished_at=now() WHERE operation_id=$1 AND client_id=$2",[job.operation_id,job.client_id]);return;}
     if(bytes&&asset){
      if(bytes.length>262144)throw new AppIconError('image_too_large');
      await db.query('INSERT INTO app_icon_assets(asset_key,content) VALUES($1,$2) ON CONFLICT DO NOTHING',[asset,bytes]);
      await db.query("UPDATE oauth_clients SET icon_asset=$2,icon_status='ready',icon_error=NULL,icon_updated_at=now() WHERE client_id=$1",[job.client_id,asset]);
     }else await db.query("UPDATE oauth_clients SET icon_status='failed',icon_error=$2::jsonb WHERE client_id=$1",[job.client_id,JSON.stringify(failure)]);
     await db.query('UPDATE app_icon_jobs SET state=$3,error=$4::jsonb,finished_at=now() WHERE operation_id=$1 AND client_id=$2',[job.operation_id,job.client_id,bytes?'ready':'failed',failure?JSON.stringify(failure):null]);
    });return;
   }catch(error){if(attempt===2)throw error;await new Promise(resolve=>setTimeout(resolve,100*(attempt+1)));}
  }
 }
 async function worker():Promise<void>{
  while(!stopping){
   const job=await claim();if(!job)return;
   const controller=new AbortController();active.add(controller);
   let bytes:Buffer|null=null,failure:IconFailure|null=null;
   try{bytes=await fetchIcon(job.source_url,job.source_custom,controller.signal);if(bytes.length>262144)throw new AppIconError('image_too_large');}
   catch(error){bytes=null;failure=iconFailure(error);}
   finally{active.delete(controller);}
   await finish(job,bytes,failure);
  }
 }
 function kick():void{
  if(stopping)return;kicked=true;if(pump)return;
  pump=(async()=>{kicked=false;await reconcileExpired(null,true);do{kicked=false;const results=await Promise.allSettled([worker(),worker(),worker()]);if(results.some(result=>result.status==='rejected'))console.warn('App icon refresh settlement unavailable.');}while(kicked&&!stopping);})()
   .catch(()=>console.warn('App icon refresh settlement unavailable.'))
   .finally(()=>{pump=null;if(kicked&&!stopping)kick();});
 }
 async function initialize():Promise<void>{
  await transaction(database(),async db=>{
   const failure=JSON.stringify(iconFailure(new AppIconError('fetch_interrupted')));
   const {rows}=await db.query(`SELECT operation_id,client_id,generation FROM app_icon_jobs WHERE state IN('queued','running') ORDER BY client_id COLLATE "C",operation_id`);
   for(const row of rows){
    await db.query('SELECT client_id FROM oauth_clients WHERE client_id=$1 FOR NO KEY UPDATE',[row.client_id]);
    const changed=await db.query("UPDATE app_icon_jobs SET state='failed',error=$3::jsonb,finished_at=now() WHERE operation_id=$1 AND client_id=$2 AND state IN('queued','running')",[row.operation_id,row.client_id,failure]);
    if(changed.rowCount)await db.query("UPDATE oauth_clients SET icon_status='failed',icon_error=$3::jsonb WHERE client_id=$1 AND icon_generation=$2",[row.client_id,row.generation,failure]);
   }
  });
 }
 function stop():void{stopping=true;for(const controller of active)controller.abort();}
 async function settle():Promise<void>{if(pump)await pump;}
 return{refresh,remove,operation,initialize,stop,settle};
}
export const appIcons=createAppIconStore(()=>pool);
