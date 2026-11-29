import { isIP } from 'node:net';
import { AppIconError } from './appIconErrors.js';
export const ICON_ASSET_RE=/^[0-9a-f]{64}\.webp$/;
export function publicHttpsUrl(input: unknown): URL {
  if(typeof input!=='string'||!input.trim()||input.length>2048||/[\u0000-\u0020\u007f\\]/.test(input))throw new AppIconError('url_invalid');
  let url: URL;try{url=new URL(input);}catch{throw new AppIconError('url_invalid');}
  const host=url.hostname.replace(/^\[|\]$/g,'');
  if(url.protocol!=='https:'||url.username||url.password||url.port||url.hash||isIP(host)||!host.includes('.')
    ||host.endsWith('.')||host==='localhost'||host.endsWith('.localhost')||host.endsWith('.local'))throw new AppIconError('url_invalid');
  return url;
}
export function normalizeAppDisplay(hostname:string,body:Record<string,unknown>) {
  const errors:Record<string,string>={};
  let launch_uri:string|null=null,app_icon_url:string|null=null,description:string|null=null;
  if(body.launch_uri!=null && body.launch_uri!=='') {
    try {const url=publicHttpsUrl(body.launch_uri);if(url.hostname.toLowerCase()!==hostname.toLowerCase())throw Error();launch_uri=url.href;}
    catch{errors.launch_uri='Use an HTTPS application homepage on the registered hostname, without credentials, a port or a fragment.';}
  }
  if(body.app_icon_url!=null && body.app_icon_url!=='') {
    try{app_icon_url=publicHttpsUrl(body.app_icon_url).href;}catch{errors.app_icon_url='Use a public HTTPS icon URL without credentials, a port or a fragment.';}
  }
  if(body.description!=null && body.description!=='') {
    if(typeof body.description!=='string'||Array.from(body.description.trim()).length>240||/[\u0000-\u001f\u007f]/.test(body.description))errors.description='Use at most 240 characters.';
    else description=body.description.trim()||null;
  }
  return {errors,launch_uri,app_icon_url,description};
}
export function registeredLaunchUri(client:{launch_uri:string|null;redirect_uris:string[]}):string|null {
  if(!client.launch_uri)return null;
  try{const url=publicHttpsUrl(client.launch_uri),registered=new URL(client.redirect_uris[0]);return url.origin===registered.origin?url.href:null;}catch{return null;}
}
export function iconSource(client:{app_icon_url:string|null;launch_uri:string|null;redirect_uris:string[]}):{url:string;custom:boolean} {
  if(client.app_icon_url)return{url:publicHttpsUrl(client.app_icon_url).href,custom:true};
  const launch=registeredLaunchUri(client);if(launch)return{url:launch,custom:false};
  const callback=new URL(client.redirect_uris[0]);return{url:publicHttpsUrl(callback.origin+'/').href,custom:false};
}
