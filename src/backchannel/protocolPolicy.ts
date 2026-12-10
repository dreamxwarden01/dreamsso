// Deployment-owned compatibility selection. No negotiation or response-driven fallback.
const raw=process.env.SSO_BACKCHANNEL_V2_CLIENTS;
const ids=raw===undefined||raw===''?[]:raw.split(',').map(value=>value.trim());
if(ids.some(id=>!id||!/^[A-Za-z0-9_.:-]{1,200}$/.test(id))||new Set(ids).size!==ids.length)throw Error('Invalid backchannel protocol configuration.');
const peers=new Set(ids);
export const backchannelProtocol=(clientId:string):1|2=>peers.has(clientId)?2:1;
export const backchannelReadiness=()=>({default:1,v2_client_count:peers.size});
