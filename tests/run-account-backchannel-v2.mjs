import {randomUUID} from 'node:crypto';
import {execFile} from 'node:child_process';
import {promisify} from 'node:util';
const exec=promisify(execFile),context=process.env.DREAMSSO_TEST_DOCKER_CONTEXT||'orbstack';
const docker=(...args)=>exec('docker',['--context',context,...args]);
const created=[];
try{
  const env={...process.env,DOTENV_CONFIG_PATH:'/dev/null',DREAMSSO_ACCOUNT_V2_TEST_ONLY:'owned'};
  for(const [kind,aof,policy] of [['AOF','yes','noeviction'],['NOAOF','no','noeviction'],['EVICT','yes','allkeys-lru']]){
    const name='sso-account-v2-'+randomUUID();
    await docker('run','--detach','--name',name,'--label','dreamsso.scope=account-v2-local-test','--cpus','0.5','--memory','128m',
      '--publish','127.0.0.1::6379','--tmpfs','/data:rw,size=32m','redis:7.4-alpine','redis-server','--save','',
      '--appendonly',aof,'--appendfsync','everysec','--maxmemory','32mb','--maxmemory-policy',policy);created.push(name);
    let ready=false;
    for(let attempt=0;attempt<80;attempt++){try{await docker('exec',name,'redis-cli','ping');ready=true;break;}catch{await new Promise(resolve=>setTimeout(resolve,100));}}
    if(!ready)throw Error('Owned Redis fixture did not become ready.');
    const port=/^127\.0\.0\.1:(\d+)\s*$/.exec((await docker('port',name,'6379/tcp')).stdout);
    if(!port)throw Error('Unexpected local Redis binding.');
    const info=(await docker('exec',name,'redis-cli','INFO','server')).stdout;
    const runId=/^run_id:([a-f0-9]{40})\r?$/m.exec(info)?.[1],version=/^redis_version:([^\r\n]+)\r?$/m.exec(info)?.[1];
    if(!runId||!version?.startsWith('7.4.'))throw Error('Unexpected fixture runtime.');
    env['ACCOUNT_V2_'+kind+'_URL']='redis://127.0.0.1:'+port[1]+'/15';env['ACCOUNT_V2_'+kind+'_RUN_ID']=runId;
    console.log('Owned '+kind+' fixture ready, Redis '+version+'.');
  }
  const result=await exec(process.execPath,['--import','tsx','--test','--test-concurrency=1','tests/account-backchannel-v2.redis.test.ts'],{env,maxBuffer:8*1024*1024});
  process.stdout.write(result.stdout);process.stderr.write(result.stderr);
}catch(error){console.error('Isolated Account v2 tests failed.');if(error.stdout)process.stdout.write(error.stdout);if(error.stderr)process.stderr.write(error.stderr);process.exitCode=1;}
finally{for(const name of created.reverse()){try{await docker('rm','--force',name);console.log('Owned Redis fixture removed.');}catch{console.error('Owned Redis fixture cleanup failed.');process.exitCode=1;}}}
