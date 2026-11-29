import { Router } from 'express';
import { pool } from '../db.js';
import { requireScope,type AuthedRequest } from '../resourceAuth.js';
import { authorizedApps } from '../appDirectory.js';
import { ICON_ASSET_RE } from '../appDisplay.js';
import { config } from '../config.js';
export const appDirectoryRouter=Router();
appDirectoryRouter.get('/account/apps',requireScope('profile'),async(req:AuthedRequest,res)=>{
 try{
  const apps=await authorizedApps(pool,req.auth!.sub);
  const {rows:[preference]}=await pool.query('SELECT apps_welcome_dismissed FROM identities WHERE sub=$1 AND status=\'active\' AND deleted_at IS NULL',[req.auth!.sub]);
  if(!preference)return res.status(403).json({error:'access_denied'});
  res.set('Cache-Control','no-store').json({apps,welcome_dismissed:preference.apps_welcome_dismissed});
 }catch{res.status(503).json({error:'apps_unavailable'});}
});
appDirectoryRouter.put('/account/apps/welcome',requireScope('profile'),async(req:AuthedRequest,res)=>{
 if(typeof req.body?.dismissed!=='boolean')return res.status(400).json({error:'invalid_preference'});
 try{const {rowCount}=await pool.query('UPDATE identities SET apps_welcome_dismissed=$2 WHERE sub=$1 AND status=\'active\' AND deleted_at IS NULL',[req.auth!.sub,req.body.dismissed]);
  if(!rowCount)return res.status(403).json({error:'access_denied'});res.json({welcome_dismissed:req.body.dismissed});
 }catch{res.status(503).json({error:'apps_unavailable'});}
});
appDirectoryRouter.get('/account/apps/:clientId/launch',requireScope('profile'),async(req:AuthedRequest,res)=>{
 res.set({'Cache-Control':'no-store','Referrer-Policy':'no-referrer'});
 try{const clientId=String(req.params.clientId);if(clientId===config.accountClientId)return res.status(404).json({error:'app_not_found'});
  const app=(await authorizedApps(pool,req.auth!.sub)).find(value=>value.client_id===clientId);
  if(app)return res.json({launch_uri:app.launch_uri});
  return res.status(404).json({error:'app_unavailable'});
 }catch{return res.status(503).json({error:'apps_unavailable'});}
});
appDirectoryRouter.get('/account/app-icons/:asset',requireScope('profile'),async(req:AuthedRequest,res)=>{
 const key=String(req.params.asset);if(!ICON_ASSET_RE.test(key))return res.status(404).end();
 try{const {rows:[asset]}=await pool.query('SELECT content FROM app_icon_assets WHERE asset_key=$1',[key]);if(!asset)return res.status(404).end();
  res.set({'Cache-Control':'private, max-age=31536000, immutable','X-Content-Type-Options':'nosniff'}).type('image/webp').send(asset.content);
 }catch{res.status(503).end();}
});
