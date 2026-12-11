import {Router} from 'express';
import {jwtVerify,decodeProtectedHeader} from 'jose';
import type {ClientKeyStatus} from '../client-key-state.js';
import {verificationPolicy,type AccountVerificationProvider} from '../signature-policy.js';
import {verifyKeyControlRequest,signKeyControlResponse,assertKeyControlRequestCurrent,type KeyControlSigner} from '../pqc/keyControl.js';
import type {PqRuntime} from '../pqc/runtime.js';

export function createClientKeyRouter(deps:{
  issuer:()=>string;audience:()=>string;
  verification:AccountVerificationProvider;
  claimNonce:(key:string)=>Promise<boolean>;
  schedule:()=>Promise<ClientKeyStatus>;status:()=>Promise<ClientKeyStatus>;
  pq?:()=>{runtime:Pick<PqRuntime,'keyStatus'|'startRotation'>;signer:()=>Promise<KeyControlSigner>}|null;
}){
  if(!deps||typeof deps.verification!=='function')throw new Error('invalid_signature_dependencies');
  const router=Router(),path='/internal/rotate-client-key';
  router.all(path,async(req,res)=>{
    res.set('Cache-Control','no-store');
    if(req.method!=='GET'&&req.method!=='POST')return res.set('Allow','GET, POST').status(405).json({error:'method_not_allowed'});
    const reading=req.method==='GET',header=req.get('authorization')??'';
    const token=reading?(header.startsWith('Bearer ')?header.slice(7):''):req.body?.token;
    const pq=deps.pq?.();
    if(pq){
      let request:Awaited<ReturnType<typeof verifyKeyControlRequest>>,trusted:ReturnType<typeof verificationPolicy>;
      try{
        if(typeof token!=='string')throw Error('invalid_token');
        trusted=verificationPolicy(await deps.verification(reading?'client-key-status':'client-key-rotate'));
        request=await verifyKeyControlRequest(token,{issuer:deps.issuer(),audience:deps.audience(),path,method:req.method,policy:trusted});
      }catch{return res.status(401).json({error:'invalid_token'});}
      try{if(!await deps.claimNonce('acct:key-control:jti:'+request.jti))return res.status(401).json({error:'invalid_token'});}
      catch{return res.status(503).json({error:'replay_guard_unavailable'});}
      try{
        await trusted.assertCurrent(decodeProtectedHeader(token));assertKeyControlRequestCurrent(request);
        if(!reading)await pq.runtime.startRotation(request.operationId!);
        const value=await pq.runtime.keyStatus(request.operationId??undefined);
        await trusted.assertCurrent(decodeProtectedHeader(token));assertKeyControlRequestCurrent(request);
        const reply=await signKeyControlResponse(request,value,await pq.signer());
        return res.status(reading?200:202).type('application/jose').send(reply);
      }catch{return res.status(503).json({error:'client_key_unavailable'});}
    }
    let jti:string;
    try{
      if(typeof token!=='string'||token.length===0||token.length>16384)throw Error('bad_token');
      const trusted=verificationPolicy(await deps.verification(reading?'client-key-status':'client-key-rotate'));
      const {payload,protectedHeader}=await jwtVerify(token,trusted.keys,{
        issuer:deps.issuer(),audience:deps.audience(),algorithms:trusted.algorithms,maxTokenAge:90,
        requiredClaims:['iat','exp','jti'],
      });
      await trusted.assertCurrent(protectedHeader);
      if(typeof payload.jti!=='string'||payload.jti.length===0||payload.jti.length>256)throw Error('bad_token');
      if(reading){
        if(protectedHeader.typ!=='client-key-status+jwt'||payload.method!=='GET'||payload.path!==path)throw Error('bad_token');
      }else if(protectedHeader.typ!=='rotate+jwt')throw Error('bad_token');
      jti=payload.jti;
    }catch{return res.status(401).json({error:'invalid_token'});}
    let fresh:boolean;
    try{fresh=await deps.claimNonce((reading?'acct:key-status:jti:':'acct:rotate:jti:')+jti);}
    catch{return res.status(503).json({error:'replay_guard_unavailable'});}
    if(!fresh)return res.status(401).json({error:'invalid_token'});
    try{
      const value=await(reading?deps.status():deps.schedule());
      return res.status(!reading&&value.state==='pending'?202:200).json(value);
    }catch{return res.status(503).json({error:'client_key_unavailable'});}
  });
  return router;
}
