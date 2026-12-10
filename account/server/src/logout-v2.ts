import {Redis} from 'ioredis';
import {canonicalJson,sha256,type WireEvent} from './backchannel-v2.js';
export class LogoutV2Error extends Error{constructor(readonly code:'event_conflict'|'binding_unavailable'|'durability_unavailable'){super('Event processing is unavailable.');}}
export const LOGOUT_V2_LUA=`
local jobs=cjson.decode(ARGV[1])
local clock=redis.call('TIME')
if tonumber(clock[1]) >= tonumber(ARGV[2])+10 then return -3 end
local owners={}
for i,job in ipairs(jobs) do
  local base=(i-1)*3
  local et=redis.call('TYPE',KEYS[base+1]).ok
  if et~='none' and et~='string' then return -3 end
  local prior=redis.call('GET',KEYS[base+1])
  if prior and (string.len(prior)~=64 or not string.match(prior,'^[0-9a-f]+$')) then return -3 end
  if prior and prior~=job.digest then return -1 end
  if job.kind=='logout' then
  local it=redis.call('TYPE',KEYS[base+2]).ok
  local rt=redis.call('TYPE',KEYS[base+3]).ok
  if (it~='none' and it~='set') or (rt~='none' and rt~='string') then return -3 end
  if owners[job.sid] and owners[job.sid]~=job.sub then return -2 end
  owners[job.sid]=job.sub
  local revoked=redis.call('GET',KEYS[base+3])
  if revoked and revoked~=job.sub then return -2 end
  local sessions=redis.call('SMEMBERS',KEYS[base+2])
  for _,sid in ipairs(sessions) do
    local st=redis.call('TYPE',ARGV[3]..sid).ok
    if st~='none' and st~='string' then return -3 end
    local raw=redis.call('GET',ARGV[3]..sid)
    if raw then
      local ok,record=pcall(cjson.decode,raw)
      if not ok or type(record)~='table' or record.sub~=job.sub or record.ssoSid~=job.sid then return -2 end
    end
  end
  elseif job.kind~='noop' then return -3 end
end
for i,job in ipairs(jobs) do
  local base=(i-1)*3
  if job.kind=='logout' then
  redis.call('SET',KEYS[base+3],job.sub)
  local sessions=redis.call('SMEMBERS',KEYS[base+2])
  for _,sid in ipairs(sessions) do redis.call('DEL',ARGV[3]..sid) end
  redis.call('DEL',KEYS[base+2])
  end
  -- Write even on an exact duplicate: WAITAOF on this connection must cover
  -- the record/fence's AOF offset after an uncertain previous connection.
  redis.call('SET',KEYS[base+1],job.digest)
end
return 1
`;
// These metadata/catalog notifications have no Account-local projection. v1
// already handled them as no-ops; v2 records their content identity durably.
export const ACCOUNT_V2_NOOP_TYPES=Object.freeze(['account.profile_change','org.settings','account.roles_change','roles.sync_request']);
const UUID=/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i;
export function logoutV2Jobs(events:readonly WireEvent[],issuer:string){
 if(!events.length||events.length>100)throw new LogoutV2Error('binding_unavailable');
 const keys:string[]=[],jobs:{digest:string;kind:'logout'|'noop';sid?:string;sub?:string}[]=[];
 for(const event of events){
  const p=event.payload;
  if(!UUID.test(event.id))throw new LogoutV2Error('binding_unavailable');
  const receipt=`acct:evt:receipt:v2:${sha256(issuer)}:${event.id.toLowerCase()}`;
  const digest=sha256(canonicalJson({type:event.type,payload:p}));
  if(ACCOUNT_V2_NOOP_TYPES.includes(event.type)){
    keys.push(receipt,receipt,receipt);jobs.push({digest,kind:'noop'});continue;
  }
  if(event.type!=='logout'||typeof p.sid!=='string'||!UUID.test(p.sid)||typeof p.sub!=='string'||!UUID.test(p.sub))throw new LogoutV2Error('binding_unavailable');
  const sid=p.sid.toLowerCase(),sub=p.sub.toLowerCase();
  keys.push(receipt,`acct:ssosid:${sid}`,`acct:ssorevoked:${sid}`);
  jobs.push({digest,kind:'logout',sid,sub});
 }
 return{keys,jobs};
}
const connection=(redisUrl:string)=>new Redis(redisUrl,{
 lazyConnect:true,enableOfflineQueue:false,maxRetriesPerRequest:0,retryStrategy:()=>null,connectTimeout:2000,commandTimeout:2500,
});
async function durabilityReady(client:Redis){
  await client.connect();
  const id=await client.call('CLIENT','ID');
  const persistence=await client.info('persistence');
  const policy=await client.config('GET','maxmemory-policy');
  if(!/^aof_enabled:1\r?$/m.test(persistence)||!Array.isArray(policy)||policy[1]!=='noeviction')throw Error();
  // Test support before effects. Never issue an unsigned success when the
  // configured Redis cannot confirm persistence or can evict terminal fences.
  const ready=await client.call('WAITAOF',1,0,1500);
  if(!Array.isArray(ready)||Number(ready[0])<1||await client.call('CLIENT','ID')!==id)throw Error();
  return id;
}
/** Health/readiness only: configuration reads and a persistence barrier, with
 * no application-key writes, session mutation or Redis configuration changes. */
export function createLogoutReadinessCache(probe:(url:string)=>Promise<void>,now=()=>performance.now(),ttl=5000){
 let cached:{url:string;at:number;ok:boolean}|undefined,flight:{url:string;promise:Promise<void>}|undefined;
 return async(url:string)=>{
  if(cached?.url===url&&now()-cached.at<ttl){if(!cached.ok)throw new LogoutV2Error('durability_unavailable');return;}
  if(flight?.url===url)return flight.promise;
  const owned={url,promise:Promise.resolve() as Promise<void>};flight=owned;
  owned.promise=(async()=>{try{await probe(url);if(flight===owned)cached={url,at:now(),ok:true};}
    catch{if(flight===owned)cached={url,at:now(),ok:false};throw new LogoutV2Error('durability_unavailable');}
    finally{if(flight===owned)flight=undefined;}})();
  return owned.promise;
 };
}
async function readinessProbe(redisUrl:string,connect=()=>connection(redisUrl)){
 const client=connect();client.on('error',()=>{});
 try{await durabilityReady(client);}catch{throw new LogoutV2Error('durability_unavailable');}
 finally{client.disconnect();}
}
const cachedReadiness=createLogoutReadinessCache(url=>readinessProbe(url));
export async function checkLogoutV2Readiness(redisUrl:string,connect?:()=>Redis):Promise<void>{
 // The injected test/diagnostic connection requests a fresh check; public
 // health requests use the bounded single-flight cache. Processing NEVER caches.
 return connect?readinessProbe(redisUrl,connect):cachedReadiness(redisUrl);
}
export async function processLogoutV2(events:readonly WireEvent[],issuer:string,exp:number,redisUrl:string,connect=()=>connection(redisUrl)):Promise<void>{
 const {keys,jobs}=logoutV2Jobs(events,issuer);const client=connect();client.on('error',()=>{});
 try{
  const id=await durabilityReady(client);
  const result=Number(await client.eval(LOGOUT_V2_LUA,keys.length,...keys,JSON.stringify(jobs),exp,'acct:sess:'));
  if(result===-1)throw new LogoutV2Error('event_conflict');
  if(result===-2)throw new LogoutV2Error('binding_unavailable');
  if(result!==1)throw Error();
  const persisted=await client.call('WAITAOF',1,0,1500);
  if(!Array.isArray(persisted)||Number(persisted[0])<1||await client.call('CLIENT','ID')!==id)throw Error();
 }catch(error){if(error instanceof LogoutV2Error)throw error;throw new LogoutV2Error('durability_unavailable');}
 finally{client.disconnect();}
}
