import {clockRecoveryCommand} from './clockRecoveryCli.js';
// Built into the runtime image, but never imported by application startup.
try{process.stdout.write(JSON.stringify(await clockRecoveryCommand(process.argv.slice(2)))+'\n');}
catch(error){const value=error as {code?:unknown;message?:unknown};
 const candidate=typeof value?.code==='string'?value.code:typeof value?.message==='string'?value.message:'';
 const code=/^(clock_recovery_[a-z_]+|state_io_fault|state_unavailable|state_conflict|state_invalid)$/.test(candidate)?candidate:'clock_recovery_unavailable';
 process.stdout.write(JSON.stringify({ok:false,error:code})+'\n');process.exitCode=1;
}
