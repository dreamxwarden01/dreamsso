import {Router,type RequestHandler} from 'express';

function publicKeys(raw:string) {
  if(Buffer.byteLength(raw)>262144)throw Error('Invalid public key state.');
  const value:unknown=JSON.parse(raw);
  if(!value||typeof value!=='object'||Array.isArray(value))throw Error('Invalid public key state.');
  const state=value as Record<string,unknown>;
  // Recognize only the existing single JWK, overlap set and v2 state. A future
  // private container must never be mistaken for a publishable single key.
  if(state.version!==undefined&&state.version!==2)throw Error('Unsupported public key state.');
  if(state.version===2&&!Array.isArray(state.keys))throw Error('Invalid public key state.');
  if('keys' in state&&!Array.isArray(state.keys))throw Error('Invalid public key state.');
  const keys=('keys' in state?state.keys:[state]) as unknown[];
  if(!keys.length||keys.length>514)throw Error('Invalid public key count.');
  const result=keys.map(value=>{
    if(!value||typeof value!=='object'||Array.isArray(value))throw Error('Invalid public key.');
    const key=value as Record<string,unknown>;
    if(key.kty!=='OKP'||key.crv!=='Ed25519'||typeof key.x!=='string'||!/^[A-Za-z0-9_-]{43}$/.test(key.x)
      ||typeof key.kid!=='string'||!key.kid||key.kid.length>200||/[\x00-\x20\x7f]/.test(key.kid)
      ||key.alg!==undefined&&key.alg!=='EdDSA'||key.use!==undefined&&key.use!=='sig')throw Error('Invalid public key.');
    // Legacy files may contain a private d member. Explicit projection also
    // excludes future/private fields such as priv, instead of naming a blacklist.
    return{kty:'OKP',crv:'Ed25519',x:key.x,kid:key.kid,alg:'EdDSA',use:'sig'};
  });
  if(new Set(result.map(key=>key.kid)).size!==result.length)throw Error('Duplicate public key.');
  return{keys:result};
}

/** Keep the setup gate ahead of key reads while handling methods before body parsing. */
export function createAccountJwksRouter(readKeyFile:()=>string|Promise<string>,setupGate:RequestHandler):Router {
  const router=Router();
  router.all('/.well-known/jwks.json',setupGate,async(req,res)=>{
    res.set('Cache-Control','no-store');
    if(req.method!=='GET'){
      res.set('Allow','GET').status(405).json({error:'method_not_allowed'});return;
    }
    try{
      const value=publicKeys(await readKeyFile());
      res.set('Cache-Control','public, max-age=120, must-revalidate').status(200).json(value);
    }catch{
      res.set('Cache-Control','no-store').status(500).json({error:'keys_unavailable'});
    }
  });
  return router;
}
