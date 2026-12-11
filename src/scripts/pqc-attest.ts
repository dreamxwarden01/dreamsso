import {runAttestationCli} from '../ops/attestationCli.js';
import {createSsoAttestationEnvironment} from '../ops/attestationEnvironment.js';
// Private stdin/stdout protocol only; bounded supervisor is required as well.
const deadline=setTimeout(()=>process.exit(1),115000);deadline.unref();
void runAttestationCli('sso',createSsoAttestationEnvironment).then(ok=>{clearTimeout(deadline);process.exitCode=ok?0:1;},()=>{clearTimeout(deadline);process.exitCode=1;});
