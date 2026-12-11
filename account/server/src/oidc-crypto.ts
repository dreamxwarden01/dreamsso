import crypto from 'node:crypto';
import {SignJWT,jwtVerify,errors,type JWTPayload} from 'jose';
import {signReceiptV2,type EventBinding,type RejectCode} from './backchannel-v2.js';
import {selectedAlgorithm,verificationPolicy,verificationEvidence,verifiedArtifactEvidence,type VerificationEvidence,type AccountSigner,type AccountVerificationProvider} from './signature-policy.js';

export interface AccountOidcCryptoDependencies {
  context:()=>{issuer:string;clientId:string};
  selectSigner:(purpose:'client-assertion'|'event-receipt')=>AccountSigner|Promise<AccountSigner>;
  verification:AccountVerificationProvider;
}
/** No environment, key store, network or token-driven policy selection here.
 * The root trust-manager adapter can inject these dependencies explicitly. */
export function createAccountOidcCrypto(deps:AccountOidcCryptoDependencies) {
  if(!deps||typeof deps.context!=='function'||typeof deps.selectSigner!=='function'||typeof deps.verification!=='function')throw new Error('invalid_signature_dependencies');
  async function verifyIdTokenWithEvidence(idToken:string,expectedNonce:string):Promise<{payload:JWTPayload;evidence:VerificationEvidence|null}>{
    if(typeof expectedNonce!=='string'||!expectedNonce)throw new Error('nonce_mismatch');
    const {issuer,clientId}=deps.context(),policy=verificationPolicy(await deps.verification('id_token'));
    const validateClaims=(payload:Readonly<JWTPayload>,protectedHeader:{alg?:string})=>{
      if(payload.nonce!==expectedNonce)throw new Error('nonce_mismatch');
    // This is the owned SSO ML profile, evaluated only after cryptographic
    // verification. Historical Ed tokens keep their existing compatibility.
      if(protectedHeader.alg==='ML-DSA-65') {
      const now=Math.floor(Date.now()/1000),uuid=/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
      const issued=payload.iat,expires=payload.exp;
      if(typeof issued!=='number'||typeof expires!=='number'||!Number.isSafeInteger(issued)||!Number.isSafeInteger(expires)
        ||issued<0||expires<0||Object.is(issued,-0)||Object.is(expires,-0)||expires<=issued||expires<=now||expires-issued>600
        ||issued>now+10||now-issued>610||payload.aud!==clientId||payload.azp!==clientId
        ||typeof payload.sub!=='string'||!uuid.test(payload.sub)||typeof payload.sid!=='string'||!uuid.test(payload.sid))
        throw new errors.JWTClaimValidationFailed('invalid_id_token_profile',payload,'profile','check_failed');
      }
    };
    if(policy.verifyArtifact){
      const artifact=await policy.verifyArtifact(idToken,{audience:clientId,typ:'JWT'},validateClaims);
      return{payload:artifact.payload,evidence:verifiedArtifactEvidence(artifact,issuer,clientId)};
    }
    // Explicit compatibility providers keep their complete original JOSE and
    // flow checks. A failing installed PQ verifier is never caught/fallen back.
    const {payload,protectedHeader}=await jwtVerify(idToken,policy.keys,{issuer,audience:clientId,algorithms:policy.algorithms,typ:'JWT'});
    await policy.assertCurrent(protectedHeader);validateClaims(payload,protectedHeader);
    const metadata=policy.metadataFor?await policy.metadataFor(protectedHeader):policy.metadata;
    await policy.assertCurrent(protectedHeader);validateClaims(payload,protectedHeader);
    return{payload,evidence:verificationEvidence(metadata?{metadata}:{},protectedHeader,issuer)};
  }
  return {
    verifyIdTokenWithEvidence,
    async s2sAssertion(path:string):Promise<string> {
      if(!/^\/[A-Za-z0-9_/-]+$/.test(path)||path.includes('//'))throw new Error('invalid_assertion_path');
      const {issuer,clientId}=deps.context(),signer=await deps.selectSigner('client-assertion'),algorithm=selectedAlgorithm(signer.algorithm);
      const current=signer.assertCurrent;if(typeof current!=='function')throw new Error('invalid_signature_dependencies');
      const now=Math.floor(Date.now()/1000);
      const token=await new SignJWT({method:'POST',path}).setProtectedHeader({alg:algorithm,kid:signer.kid,typ:'client-assertion+jwt'})
        .setIssuer(clientId).setSubject(clientId).setAudience(issuer).setIssuedAt(now).setExpirationTime(now+60)
        .setJti(crypto.randomUUID()).sign(signer.key);
      await current.call(signer);return token;
    },
    async verifyIdToken(idToken:string,expectedNonce:string):Promise<JWTPayload> {
      return(await verifyIdTokenWithEvidence(idToken,expectedNonce)).payload;
    },
    async signEventReceipt(request:EventBinding,result:'completed'|'rejected',code?:RejectCode):Promise<string> {
      const {clientId}=deps.context(),signer=await deps.selectSigner('event-receipt');
      const current=signer.assertCurrent;if(typeof current!=='function')throw new Error('invalid_signature_dependencies');
      const token=await signReceiptV2(request,{issuer:clientId,kid:signer.kid,key:signer.key,algorithm:selectedAlgorithm(signer.algorithm)},result,code);
      await current.call(signer);return token;
    },
  };
}
