import {checkAccountBinding} from './setup/installBinding.js';
import path from 'node:path';
import {s2sFetch} from './s2sFetch.js';
import type {IncomingMessage,ServerResponse} from 'node:http';
import {configuredTrustPaths} from './pqc/runtimeConfig.js';
import {openPqRuntime,type PqRuntime} from './pqc/runtime.js';
import {createDirectoryHttpHandler} from './pqc/http.js';
import {createRotationScheduler} from './pqc/rotationScheduler.js';
import {selectedClientKeyFile} from './client-key-store.js';
import {assertPrivateClientLegacyOnly} from './client-private-key-state.js';
import {createAccountPqTrust,installAccountApplicationTrust,type AccountApplicationTrust} from './account-trust.js';
import {installSessionSignaturePolicy} from './session-signature-runtime.js';
export interface AccountPqConfig {pqFreshInstall?:boolean;clientId:string;issuer:string;publicUrl:string;redirectUri:string;backchannelProtocol:1|2;clientKeyFile:string;clientPrivateStoreFile?:string}
export interface AccountPqHandle {runtime:PqRuntime;http:(req:IncomingMessage,res:ServerResponse)=>Promise<boolean>;
 startRotations():void;quiesceRotations():void;settleRotations():Promise<void>}
/** Required-profile admission runs before any setup wizard or listener. The
 * shared opener reads only existing local state and never waits for a peer. */
export async function startAccountPq(config:AccountPqConfig,legacy:AccountApplicationTrust,env:NodeJS.ProcessEnv=process.env):Promise<AccountPqHandle|null>{
 checkAccountBinding(config,env);
 const paths=configuredTrustPaths(env);if(!paths)return null;
 if(config.backchannelProtocol!==2||!config.issuer||!config.clientId||!config.redirectUri||!config.publicUrl)throw Error('pq_configuration_unavailable');
 selectedClientKeyFile(config.clientKeyFile,path.join(paths.stateDirectory,'purpose.bin'));
 if(config.clientPrivateStoreFile!==undefined){
  selectedClientKeyFile(config.clientPrivateStoreFile,path.join(paths.stateDirectory,'purpose.bin'));
  await assertPrivateClientLegacyOnly(config.clientPrivateStoreFile,path.resolve(config.clientKeyFile));
 }
 const runtime=await openPqRuntime({serviceProfile:'account',paths,expectedIssuer:config.clientId,origin:config.publicUrl,build:env.PQC_BUILD_ID??'',
  privateSealing:{mode:'os-protected'},transport:(url,init)=>s2sFetch(url,init),channelForPurpose:purpose=>purpose==='key-readiness'?'readiness'
   :['oidc-id-token','oidc-access-token','client-assertion','verdict','key-control'].includes(purpose)?'oidc':'backchannel-v2'});
 try{
  if(!runtime.hasPeer(config.issuer))throw Error('pq_peer_unavailable');
  installAccountApplicationTrust(createAccountPqTrust(runtime,config.issuer,legacy,config.pqFreshInstall));
  installSessionSignaturePolicy(()=>runtime.sessionPolicy(config.issuer));
  const scheduler=createRotationScheduler(runtime);
  return{runtime,http:createDirectoryHttpHandler({runtime}),startRotations:()=>scheduler.start(),
   quiesceRotations:()=>scheduler.quiesce(),settleRotations:()=>scheduler.settle()};
 }catch(error){await runtime.close();throw error;}
}
