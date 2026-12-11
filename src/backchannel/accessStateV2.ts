import express,{Router,type RequestHandler} from 'express';
import {decodeJwt,decodeProtectedHeader,errors,type JWTVerifyGetKey} from 'jose';
import type {RegisteredClient,AccessStateDependencies} from './accessState.js';
import {checkVerificationPolicy} from '../signaturePolicy.js';
import {ACCESS_V2_PATH,ACCESS_V2_QUERY_MAX_BYTES,verifyAccessQueryV2,type AccessBinding} from './protocolV2.js';
export {ACCESS_V2_PATH};
const parse=express.text({type:'application/jwt',limit:ACCESS_V2_QUERY_MAX_BYTES,inflate:false});
export const accessV2Body:RequestHandler=(req,res,next)=>{
 res.set('Cache-Control','no-store');
 if(req.method!=='POST')return next();
 if(!req.is('application/jwt')){res.status(415).json({error:'unsupported_media_type'});return;}
 parse(req,res,error=>{if(error){res.status(error.status===413?413:400).json({error:'invalid_query_body'});return;}next();});
};
export interface V2AccessDependencies<C extends RegisteredClient> extends AccessStateDependencies<C>{
 protocol(clientId:string):1|2;
 signReply(request:AccessBinding,snapshot:Record<string,unknown>):Promise<string>;
}
export function createAccessStateV2Router<C extends RegisteredClient>(deps:V2AccessDependencies<C>){
 const router=Router();
 router.all(ACCESS_V2_PATH,async(req,res)=>{
  res.set({'Cache-Control':'no-store',Pragma:'no-cache','Referrer-Policy':'no-referrer'});
  if(req.method!=='POST')return res.status(405).set('Allow','POST').json({error:'method_not_allowed'});
  if(Object.keys(req.query).length||req.headers.authorization!==undefined)return res.status(400).json({error:'invalid_query'});
  if(typeof req.body!=='string'||Buffer.byteLength(req.body)>ACCESS_V2_QUERY_MAX_BYTES)return res.status(400).json({error:'invalid_query'});
  const token=req.body;let clientId:string;
  try{const p=decodeJwt(token);if(typeof p.iss!=='string'||!p.iss||p.iss.length>200)throw Error();clientId=p.iss;}
  catch{return res.status(401).json({error:'invalid_signature'});}
  let client:C|null;
  try{client=await deps.loadClient(clientId);}catch{return res.status(503).json({error:'access_state_unavailable'});}
  if(!client||client.disabled_at)return res.status(401).json({error:'invalid_client'});
  let request:AccessBinding,unavailable=false;
  try{
   let policy;try{const selected=await deps.verification(client,{operation:'access_state'});policy=selected?checkVerificationPolicy(selected):null;}catch(error){unavailable=true;throw error;}
   if(!policy){unavailable=true;throw Error();}const keys=policy.keys;
   const resolver:JWTVerifyGetKey=async(h,p)=>{try{return await keys(h,p);}catch(e){if(!(e instanceof errors.JWKSNoMatchingKey)&&!(e instanceof errors.JWKSMultipleMatchingKeys))unavailable=true;throw e;}};
   request=await verifyAccessQueryV2(token,resolver,{issuer:clientId,audience:deps.issuer().replace(/\/$/,'')+ACCESS_V2_PATH,now:deps.now?.().getTime(),algorithms:policy.algorithms});
   unavailable=true;await policy.assertCurrent(decodeProtectedHeader(token));unavailable=false;
  }catch{return res.status(unavailable?503:401).json({error:unavailable?'access_state_unavailable':'invalid_signature'});}
  if(deps.protocol(clientId)!==2)return res.status(409).json({error:'protocol_unavailable'});
  try{
   if(!deps.readSnapshot)throw Error();
   const snapshot=await deps.readSnapshot(clientId,request.subjects);
   const body={client_id:clientId,request_id:request.requestJti,checked_at:(deps.now?.()??new Date()).toISOString(),complete:true,
    subjects:snapshot.states,authority:snapshot.authority};
   const signed=await deps.signReply(request,body);
   return res.status(200).type('application/jwt').send(signed);
  }catch{return res.status(503).json({error:'access_state_unavailable'});}
 });
 return router;
}
