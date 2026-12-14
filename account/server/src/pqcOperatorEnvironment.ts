import path from 'node:path';
import {createOperatorApplication,existingOperatorEnv,operatorOrigin,readOperatorFile} from './pqc/operatorApplication.js';
import {lazyOperatorTransport} from './pqc/operatorTransport.js';
import {loadRuntimeTrustConfig} from './pqc/runtimeConfig.js';
import {requirePqc} from './pqc/errors.js';
import type {OperatorApplication} from './pqc/operatorCli.js';
/** Existing local identity only; neither the normal account app nor its mTLS
 * provisioning module is imported, and construction performs no network I/O. */
export async function createOperatorEnvironment():Promise<OperatorApplication>{
 const env=existingOperatorEnv(['PQC_FRESH_INSTALL','OIDC_CLIENT_ID','SSO_ISSUER','PUBLIC_URL','SSO_BACKCHANNEL_PROTOCOL','MTLS_STATE_FILE','OIDC_CLIENT_PRIVATE_STORE_FILE'],process.env,true);
 requirePqc(env.PQC_FRESH_INSTALL===undefined||env.PQC_FRESH_INSTALL==='1'&&env.PQC_REQUIRED==='1','operator_configuration_unavailable');
 requirePqc(env.SSO_BACKCHANNEL_PROTOCOL==='2'&&env.SSO_ISSUER&&env.PUBLIC_URL,'operator_configuration_unavailable');
 // The independent PQ store must be the only ML private-key authority.
 requirePqc(!env.OIDC_CLIENT_PRIVATE_STORE_FILE,'operator_legacy_private_store_configured');
 let app:OperatorApplication;
 const transport=lazyOperatorTransport(async()=>{
  const pins=loadRuntimeTrustConfig(app.paths.file);requirePqc(pins.peers.length===1&&pins.peers[0]!.issuer===env.SSO_ISSUER,'operator_identity_mismatch');
  const bytes=readOperatorFile(env.MTLS_STATE_FILE??path.resolve(process.cwd(),'.mtls.json'),128*1024);
  try{const state=JSON.parse(new TextDecoder('utf8',{fatal:true}).decode(bytes));
   requirePqc(state&&state.enforce===true&&typeof state.cert==='string'&&typeof state.key==='string','operator_mtls_unavailable');
   const key=Buffer.from(state.key);return{cert:state.cert,key,origins:pins.peers.map(peer=>peer.origin),dispose:()=>key.fill(0)};
  }finally{bytes.fill(0);}
 });
 try{app=createOperatorApplication({requirePqOnly:env.PQC_FRESH_INSTALL==='1',service:'account',env,origin:operatorOrigin(env.PUBLIC_URL),expectedIssuer:env.OIDC_CLIENT_ID||'account',sealing:{mode:'os-protected'},transport:transport.request,close:()=>transport.close()});return app;}catch(error){await transport.close();throw error;}
}
