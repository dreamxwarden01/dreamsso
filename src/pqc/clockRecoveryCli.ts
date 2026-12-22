import {inspectClockRecovery,resetClockFloor,type ClockRecoveryInput} from './clockRecovery.js';

/** Server-local operator entry. No environment credential/config loading, no
 * arbitrary targets, OS-clock writes or service actions. */
export async function clockRecoveryCommand(argv:readonly string[]){
 const[action,...rest]=argv;
 if(action==='--help'&&rest.length===0)return{usage:'inspect --trust-file PATH --state-directory PATH | reset --trust-file PATH --state-directory PATH --operation-id UUID --expected-generation N --expected-digest SHA256 --reason ntp-step|operator-clock-repair --business-quiesced --operator-time-confirmed'};
 if(action!=='inspect'&&action!=='reset')throw Error('clock_recovery_arguments');
 // An offline clock repair has no database lease. It must never write into
 // a managed generation during maintenance.
 if(action==='reset'&&process.env.DREAMSSO_KEK_CONTROL!==undefined)throw Error('clock_recovery_maintenance');
 const values=new Map<string,string>(),flags=new Set<string>();
 const allowed=new Set(action==='inspect'?['--trust-file','--state-directory']:['--trust-file','--state-directory','--operation-id','--expected-generation','--expected-digest','--reason']);
 for(let i=0;i<rest.length;i++){
  const name=rest[i]!;
  if(action==='reset'&&['--business-quiesced','--operator-time-confirmed'].includes(name)){if(flags.has(name))throw Error('clock_recovery_arguments');flags.add(name);continue;}
  if(!allowed.has(name)||values.has(name)||!rest[i+1]||rest[i+1]!.startsWith('--'))throw Error('clock_recovery_arguments');values.set(name,rest[++i]!);
 }
 if(values.size!==allowed.size)throw Error('clock_recovery_arguments');
 const trustFile=values.get('--trust-file')!,stateDirectory=values.get('--state-directory')!;
 if(action==='inspect')return{ok:true,...inspectClockRecovery(trustFile,stateDirectory)};
 if(flags.size!==2)throw Error('clock_recovery_operator_required');
 return{ok:true,...await resetClockFloor({trustFile,stateDirectory,operationId:values.get('--operation-id')!,expectedGeneration:values.get('--expected-generation')!,expectedDigest:values.get('--expected-digest')!,
  reason:values.get('--reason') as ClockRecoveryInput['reason'],businessQuiesced:true,operatorTimeConfirmed:true})};
}
